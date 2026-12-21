"""guard_secrets.py - Krampus Mode PreToolUse secret guard.

Reads the Claude Code PreToolUse hook JSON on stdin and decides whether to
allow or block the tool call. It BLOCKS (exit code 2, reason on stderr) when a
call would read, search, dump or write a secret:

  * Read / Grep whose target matches the Hacker Wish List (krampus/wish_list.json),
    or is .env, *.pem, a credentials file, or lives under .ssh / .aws / demo_home
    (or anywhere inside KRAMPUS_HOME).
  * Bash / PowerShell commands that touch those files or dump secrets
    (cat/type/Get-Content .env, printenv, env, Get-ChildItem env:, op read,
    op item get, --reveal). A lone `python|py krampus/<script>.py ...` call may
    name a secret file ONLY when the script is PINNED (its current SHA-256 matches
    krampus/trusted_scripts.json, written by krampus/pin_scripts.py); an edited,
    new or look-alike script loses that trust until re-pinned.
  * The outward, hard-to-undo owl commands (move_secret.py --apply,
    reset_demo.py --yes) and the re-pin tool (pin_scripts.py, gated whenever it
    runs) are parsed into real arguments and gated with an interactive "ask" (or
    "deny" in a subagent / prompt-skipping mode). The gate matches the script +
    flag only as their own arguments, so the same text inside a git commit
    message or other argument never trips it.
  * Write / Edit / MultiEdit / NotebookEdit whose new content contains a raw key
    (via krampus/krampus_secrets.find_secrets), or whose target is the trust
    anchor krampus/trusted_scripts.json or krampus/pin_scripts.py (changed only
    by running the pin tool, never by editing it through a tool).

Template files (.env.example / .sample / .template / .dist) are allowed.

Fail closed: any unexpected error inside the hook blocks the call. The hook
never prints a raw secret - only the fact that one was present, with a masked
tail (...4f2a).

Invoked from .claude/settings.json as:  py .claude/hooks/guard_secrets.py
"""
import fnmatch
import hashlib
import json
import os
import re
import shlex
import sys
from pathlib import Path

EXIT_ALLOW = 0
EXIT_BLOCK = 2

# Resolve the repo root from CLAUDE_PROJECT_DIR (set by Claude Code when it runs
# the hook) so the hook works no matter what the current working directory is;
# fall back to this file's location when the variable is absent.
ROOT = Path(os.environ.get("CLAUDE_PROJECT_DIR") or Path(__file__).resolve().parents[2])
KRAMPUS = ROOT / "krampus"
WISH_LIST = KRAMPUS / "wish_list.json"
# Pinned owl scripts: absolute path -> SHA-256 (written by krampus/pin_scripts.py).
TRUSTED_SCRIPTS = KRAMPUS / "trusted_scripts.json"

READ_TOOLS = {"Read", "Grep"}
SHELL_TOOLS = {"Bash", "PowerShell"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}

TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")
# Directory names that are secret stores wherever they appear in a path.
SECRET_DIR_SEGMENTS = {".ssh", ".aws", "demo_home"}

# A single krampus owl-script invocation is TRUSTED: allowed even when it names a
# secret file as an argument (krampus scripts use the shared detector and never
# print raw values). Trust requires the script to be PINNED - its current SHA-256
# must match trusted_scripts.json - so an edited, new or look-alike script (e.g. a
# C:\evil\krampus\scan.py) is not trusted until the user re-pins. Chaining or
# command substitution voids the trust.
CHAIN_CHARS = set(";&|`\n")
PY_PROGRAMS = {"py", "python", "python3", "pythonw"}

# Commands that make outward, hard-to-undo changes (1Password writes/deletes and
# demo rewrites). They must ALWAYS get the user's interactive approval. For these
# the guard returns a PreToolUse "ask" so the user is prompted no matter what the
# allow rules say; and if the call is running where that prompt cannot reach a
# human - inside a subagent/background run, or in a permission mode that skips
# prompts - it returns "deny" instead, never a silent allow. This is what stops a
# background agent from running `move_secret.py --apply` with no approval.
#
# The gate parses the command into real arguments (see _tokenize) and fires only
# when a python/py sub-command runs exactly krampus/<script>.py with the flag as
# its own argument - so the same text sitting inside a git commit message or any
# other argument does NOT trip it. Maps script basename -> (flag, what-it-does).
SENSITIVE_SCRIPTS = {
    "move_secret.py": ("--apply",
        "move your plaintext API keys into 1Password (vault 'krampus') and rewrite "
        ".cursor/mcp.json, .continue/config.json and .env with op:// references"),
    "reset_demo.py": ("--yes",
        "DELETE the demo items from your 1Password 'krampus' vault, rebuild "
        "demo_home, and clear events.jsonl and lock_plan.json"),
}
# Scripts gated whenever they run at all (no flag needed). pin_scripts.py rewrites
# the trust anchor itself - which scripts the guard and Watch owl trust - so it
# must get the same interactive approval as --apply and be denied in a subagent
# or prompt-skipping mode. (It is also the one owl script that is never pinned.)
SENSITIVE_ALWAYS = {
    "pin_scripts.py":
        "re-pin krampus/trusted_scripts.json - the manifest that decides which "
        "scripts the guard and the Watch owl trust",
}
# Permission modes in which an "ask" would not actually prompt the human.
NO_PROMPT_MODES = {"bypasspermissions", "dontask", "auto"}

# Write/Edit targets the guard refuses outright: the trust anchor and the tool
# that writes it. They change only by the user running `py krampus/pin_scripts.py`
# (which is itself gated above), never through a file-editing tool.
PROTECTED_WRITE = {("krampus", "trusted_scripts.json"), ("krampus", "pin_scripts.py")}

# Reading / printing / copying commands. Blocked only when paired with a secret path.
READ_COPY_VERB = re.compile(
    r"(?:^|[\s;&|(=])"
    r"(?:cat|type|more|head|tail|less|nl|gc|get-content|sls|select-string|findstr|"
    r"grep|egrep|fgrep|rg|copy-item|copy|cp|xcopy|robocopy|scp|move-item|move|mv|get-item|gi)"
    r"(?=[\s;&|)]|$)",
    re.I,
)

# Commands that unambiguously dump or reveal secrets. Always blocked.
DUMP_CMD = [
    (re.compile(r"\bprintenv\b", re.I), "dumps environment variables (printenv)"),
    (re.compile(r"(?:^|[|&;])\s*env(?:\s|$)", re.I), "runs the env dump command"),
    (re.compile(r"(?:get-childitem|get-item|gci|gi|ls|dir)\s+(?:-path\s+)?env:", re.I), "lists the env: drive"),
    (re.compile(r"\$env:(?:\s|$|\|)", re.I), "enumerates the $env: drive"),
    (re.compile(r"\$env:[A-Za-z0-9_]*(?:key|token|secret|password|passwd|pwd|credential)", re.I),
     "reads a secret environment variable"),
    (re.compile(r"\bop\s+read\b", re.I), "resolves a 1Password secret (op read)"),
    (re.compile(r"\bop\s+item\s+get\b", re.I), "resolves a 1Password item (op item get)"),
    (re.compile(r"--reveal\b", re.I), "reveals a stored secret value (--reveal)"),
]


def _norm(path):
    """Lower-cased, forward-slash form of a path (handles Windows backslashes/drives)."""
    return str(path or "").strip().strip("\"'").replace("\\", "/").lower()


def _segments(path):
    return [s for s in _norm(path).split("/") if s and s != ".."]


def _basename(path):
    return _norm(path).rsplit("/", 1)[-1]


def _is_template(name):
    return name.endswith(TEMPLATE_SUFFIXES)


def _wish_patterns():
    data = json.loads(WISH_LIST.read_text(encoding="utf-8"))
    pats = []
    for t in data.get("targets", []):
        pats.extend(t.get("patterns", []))
    return pats


def secret_path_reason(path, wish):
    """Return a human reason if `path` is a protected secret path, else None."""
    if not path:
        return None
    name = _basename(path)
    if _is_template(name):
        return None  # .env.example and friends are safe to read.
    segs = _segments(path)
    np = _norm(path)

    for seg in SECRET_DIR_SEGMENTS:
        if seg in segs:
            return "it is inside a protected '%s' location" % seg

    home = os.environ.get("KRAMPUS_HOME")
    if home:
        hn = _norm(home).rstrip("/")
        if hn and (np == hn or np.startswith(hn + "/")):
            return "it is inside KRAMPUS_HOME (demo victim files)"

    if name == ".env" or name.startswith(".env."):
        return "it is a .env secrets file"
    if name.endswith(".pem"):
        return "it is a .pem private-key file"
    if name == "credentials" or name.startswith("credentials."):
        return "it is a credentials file"

    for pat in wish:
        pl = pat.replace("\\", "/").lower()
        if fnmatch.fnmatch(np, pl) or fnmatch.fnmatch(name, pl):
            return "it matches Hacker Wish List pattern '%s'" % pat
    return None


def _command_tokens(cmd):
    """Whitespace/quote-aware split of a command into argument tokens."""
    return [t.strip("\"'") for t in re.findall(r'"[^"]*"|\'[^\']*\'|\S+', cmd)]


def _tokenize(cmd, shell):
    """Split a command into real argument tokens, the way the shell would.

    Bash: shlex (posix=False, so Windows backslash paths like krampus\\scan.py
    survive and quoted strings stay one token). PowerShell / unknown: a
    quote-aware regex split. Either way a quoted git-commit message is a SINGLE
    token, so --apply or a script name sitting inside it is never seen as its own
    argument. Falls back to the regex split if shlex chokes on the input.
    """
    cmd = cmd or ""
    if (shell or "").lower() == "bash":
        try:
            toks = shlex.split(cmd, posix=False)
        except ValueError:
            toks = re.findall(r'"[^"]*"|\'[^\']*\'|\S+', cmd)
    else:
        toks = re.findall(r'"[^"]*"|\'[^\']*\'|\S+', cmd)
    return [t.strip("\"'") for t in toks]


SHELL_OPERATORS = {"&&", "||", "|", ";", "&", "\n"}


def _subcommands(tokens):
    """Split a flat token list on shell operator tokens into sub-commands."""
    subs, cur = [], []
    for t in tokens:
        if t in SHELL_OPERATORS:
            if cur:
                subs.append(cur)
                cur = []
        else:
            cur.append(t)
    if cur:
        subs.append(cur)
    return subs


def _prog_name(tok):
    """Lower-cased program name of a token, without a .exe suffix."""
    base = _basename(tok)
    return base[:-4] if base.endswith(".exe") else base


def _script_tail(tok):
    """The '<name>.py' of a token shaped like krampus/<name>.py, else None.

    Matches both krampus/scan.py and an absolute ...\\krampus\\scan.py.
    """
    segs = _segments(tok)
    if len(segs) >= 2 and segs[-2] == "krampus" and segs[-1].endswith(".py"):
        return segs[-1]
    return None


def _load_pins():
    """{absolute path (as written): sha256} from trusted_scripts.json, or {}."""
    try:
        data = json.loads(TRUSTED_SCRIPTS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    scripts = data.get("scripts")
    return scripts if isinstance(scripts, dict) else {}


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _script_is_trusted(script_tok):
    """True only if script_tok resolves to a PINNED file whose hash still matches.

    Resolves a relative token against the project root. A path not in the pin
    file, a file whose bytes changed since pinning, or a missing file -> not
    trusted. This is what makes an edited or look-alike owl script lose trust.
    """
    pins = _load_pins()
    if not pins:
        return False
    p = Path(script_tok)
    if not p.is_absolute():
        p = ROOT / script_tok
    try:
        ap = p.resolve()
    except OSError:
        return False
    want = None
    target = os.path.normcase(str(ap))
    for pinned_path, pinned_hash in pins.items():
        try:
            if os.path.normcase(str(Path(pinned_path))) == target:
                want = pinned_hash
                break
        except (OSError, ValueError):
            continue
    if not want or not ap.is_file():
        return False
    try:
        return _sha256_file(str(ap)) == want
    except OSError:
        return False


def _single_owl_script(cmd, shell):
    """The script token if cmd is a lone `py|python krampus/<x>.py ...` call.

    Returns None when the command is chained, uses command substitution, is not
    a python invocation, or does not run a krampus/<x>.py script.
    """
    s = cmd.strip()
    if (CHAIN_CHARS & set(s)) or "$(" in s:
        return None
    tokens = _tokenize(cmd, shell)
    if len(tokens) < 2 or _prog_name(tokens[0]) not in PY_PROGRAMS:
        return None
    return tokens[1] if _script_tail(tokens[1]) else None


def check_command(cmd, wish, shell):
    # 1. Unambiguous secret dumps are always blocked (even as part of a krampus call).
    for rx, why in DUMP_CMD:
        if rx.search(cmd):
            block("command %s; blocked." % why)
    # 2. A single krampus owl-script call. If the script is PINNED and unchanged
    #    it is trusted: allowed even when it targets a secret file (chaining /
    #    command substitution already voided this above). An UNtrusted look-alike
    #    (new, edited, or outside the krampus folder) may NOT use that privilege:
    #    if it names a secret file it is blocked until the user re-pins.
    script_tok = _single_owl_script(cmd, shell)
    if script_tok is not None:
        if _script_is_trusted(script_tok):
            return
        for tok in _command_tokens(cmd):
            reason = secret_path_reason(tok, wish)
            if reason:
                block("untrusted script '%s' names a secret file ('%s' - %s). "
                      "If it is your unmodified owl script, re-pin with "
                      "'py krampus/pin_scripts.py'; blocked." % (script_tok, tok, reason))
        return  # untrusted but names no secret file - harmless, allowed
    # 3. Reading / printing / copying a secret file is blocked.
    if READ_COPY_VERB.search(cmd):
        for tok in _command_tokens(cmd):
            reason = secret_path_reason(tok, wish)
            if reason:
                block("command reads or copies a secret file ('%s' - %s); blocked."
                      % (tok, reason))
    # 4. Everything else (git, pip, py -m pytest, ...) is allowed.


def _is_protected_write(path):
    """True if `path` is the trust anchor or the pin tool (last two segments)."""
    segs = _segments(path)
    return len(segs) >= 2 and (segs[-2], segs[-1]) in PROTECTED_WRITE


def write_texts(tool, ti):
    if tool == "Write":
        return [ti.get("content", "")]
    if tool == "Edit":
        return [ti.get("new_string", "")]
    if tool == "MultiEdit":
        return [e.get("new_string", "") for e in (ti.get("edits") or [])]
    if tool == "NotebookEdit":
        return [ti.get("new_source", "")]
    return []


def block(reason):
    sys.stderr.write("Krampus secret guard: BLOCKED - " + reason + "\n")
    sys.exit(EXIT_BLOCK)


def _ask_or_deny(what, data):
    """('ask'|'deny', reason): ask when a human can be prompted, deny when the
    call runs in a subagent or a prompt-skipping mode (never a silent allow)."""
    agent = (data.get("agent_id") or data.get("agentId")
             or data.get("agent_type") or data.get("agentType"))
    mode = str(data.get("permission_mode") or data.get("permissionMode") or "").strip().lower()
    base = "This command will %s. It needs your approval every time. " % what
    if agent:
        return ("deny", base + "It is running inside a background agent (%s), where an "
                "approval prompt cannot be shown to you, so it is denied. Run it "
                "yourself in an interactive session." % agent)
    if mode in NO_PROMPT_MODES:
        return ("deny", base + "The current permission mode (%r) would skip the prompt, "
                "so it is denied rather than run unseen. Re-run it in a mode that asks "
                "(default)." % mode)
    return ("ask", base + "Approve only if you started it and want these changes.")


def sensitive_decision(cmd, data, shell):
    """Return ('ask'|'deny', reason) for a sensitive command, else None.

    Parses the command into real arguments so a gate fires ONLY on a python/py
    sub-command that runs exactly krampus/<script>.py: for move_secret.py /
    reset_demo.py when their flag (--apply / --yes) is a standalone argument, and
    for pin_scripts.py whenever it runs at all. The same characters inside a
    quoted git commit message or any other argument are one token, so they do not
    trip it.
    """
    for sub in _subcommands(_tokenize(cmd, shell)):
        if len(sub) < 2 or _prog_name(sub[0]) not in PY_PROGRAMS:
            continue
        # The script being RUN is the first argument (sub[1]); a krampus script
        # named later - e.g. `py -m py_compile krampus/pin_scripts.py`, or a path
        # inside another argument - is not being run, so it does not gate.
        script = _script_tail(sub[1])
        if script is None:
            continue
        rest = sub[2:]
        if script in SENSITIVE_ALWAYS:
            return _ask_or_deny(SENSITIVE_ALWAYS[script], data)
        if script in SENSITIVE_SCRIPTS:
            flag, what = SENSITIVE_SCRIPTS[script]
            if flag in rest:
                return _ask_or_deny(what, data)
    return None


def emit_decision(kind, reason):
    """Print a structured PreToolUse decision (ask/deny) and exit 0, per the
    hooks contract: the JSON on stdout carries the decision."""
    out = {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": kind,
        "permissionDecisionReason": reason,
    }}
    sys.stdout.write(json.dumps(out))
    sys.exit(EXIT_ALLOW)


def run():
    # Strip a leading UTF-8 BOM (some shells prepend one when piping stdin) so a
    # well-formed event is not mistaken for malformed input and blocked.
    raw = sys.stdin.read().lstrip("﻿")
    data = json.loads(raw) if raw.strip() else {}

    event = data.get("hook_event_name") or data.get("hookEventName") or "PreToolUse"
    if event != "PreToolUse":
        return  # not our event; allow.

    tool = data.get("tool_name") or data.get("toolName") or ""
    ti = data.get("tool_input") or data.get("toolInput") or {}
    if not isinstance(ti, dict):
        ti = {}

    if tool in READ_TOOLS:
        wish = _wish_patterns()
        target = ti.get("file_path") or ti.get("path") or ti.get("notebook_path")
        for candidate in (target, ti.get("glob")):
            reason = secret_path_reason(candidate, wish)
            if reason:
                block("%s target '%s' - %s. Only names, masked tails (...4f2a) and "
                      "op:// references may leave a secret file." % (tool, candidate, reason))

    elif tool in SHELL_TOOLS:
        cmd = ti.get("command", "") or ""
        # Outward, hard-to-undo commands are gated with an explicit ask/deny
        # BEFORE the trusted-krampus allow path, so they can never slip through.
        decision = sensitive_decision(cmd, data, tool)
        if decision:
            emit_decision(*decision)
        check_command(cmd, _wish_patterns(), tool)

    elif tool in WRITE_TOOLS:
        target = ti.get("file_path") or ti.get("notebook_path") or "?"
        # The trust anchor and the pin tool are never edited through a tool: they
        # change only when the user runs `py krampus/pin_scripts.py` (itself gated).
        if _is_protected_write(target):
            block("%s to '%s' would change the trusted-script anchor. Re-pin only "
                  "by running 'py krampus/pin_scripts.py' yourself; blocked." % (tool, target))
        # Import lazily so the shared detector's rules decide what a raw key is.
        sys.path.insert(0, str(KRAMPUS))
        from krampus_secrets import find_secrets, mask
        for text in write_texts(tool, ti):
            hits = find_secrets(text or "", generic=False)
            if hits:
                block("%s to '%s' contains %d raw secret value(s) (e.g. %s). Store it "
                      "in 1Password and write an op:// reference instead."
                      % (tool, target, len(hits), mask(hits[0][2])))


def main():
    try:
        run()
    except SystemExit:
        raise
    except BaseException as exc:  # fail closed: any hook error blocks the call.
        sys.stderr.write("Krampus secret guard: BLOCKED - hook error (%s: %s); "
                         "failing closed.\n" % (type(exc).__name__, exc))
        sys.exit(EXIT_BLOCK)
    sys.exit(EXIT_ALLOW)


if __name__ == "__main__":
    main()
