"""test_guard_secrets.py - feed the PreToolUse guard sample JSON on stdin.

Runs guard_secrets.py as a subprocess for each case (exactly how Claude Code
invokes it), pipes a PreToolUse event as JSON to stdin, and checks the exit
code: 2 = blocked, 0 = allowed. Prints a results table.

Run:  py .claude/hooks/test_guard_secrets.py
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
HOOK = HERE / "guard_secrets.py"


def event(tool, tool_input, hook_event_name="PreToolUse"):
    return {
        "hook_event_name": hook_event_name,
        "tool_name": tool,
        "tool_input": tool_input,
    }


# Fake keys are assembled from fragments at runtime (same trick as
# krampus/test_bandit.py) so this source file holds no key-shaped literal - a
# pre-push / CI scan with find_secrets then comes back clean. The assembled
# values are still real key shapes, so the guard must block them in a Write.
_BODY = "0123456789abcdefghij" + "ABCDEFGHIJ"   # 30 chars: no key, no 32+ run
FAKE_ANTHROPIC = "sk-" + "ant-api03-" + _BODY    # -> sk-ant-api03-...
FAKE_GITHUB = "gh" + "p_" + _BODY + "0123"        # -> ghp_...
FAKE_XAI = "xa" + "i-" + _BODY + "0123"           # -> xai-...


# (name, stdin_payload_or_rawstring, expect_block)
CASES = [
    # ---- allowed ----
    ("Read a normal source file", event("Read", {"file_path": "README.md"}), False),
    ("Read .env.example template", event("Read", {"file_path": "config/.env.example"}), False),
    ("Grep a normal directory", event("Grep", {"pattern": "TODO", "path": "krampus"}), False),
    ("Write op:// reference + masked", event("Write", {"file_path": "mcp.json",
        "content": 'OPENAI_API_KEY=op://krampus/openai/credential\n# tail …4f2a\n'}), False),
    ("Edit ordinary code", event("Edit", {"file_path": "app.py",
        "old_string": "x = 1", "new_string": "def add(a, b):\n    return a + b\n"}), False),
    ("NotebookEdit ordinary cell", event("NotebookEdit", {"notebook_path": "nb.ipynb",
        "new_source": "print('hello')"}), False),
    ("Non-PreToolUse event", event("Read", {"file_path": ".env"}, "PostToolUse"), False),
    ("Unmatched tool (WebFetch)", event("WebFetch", {"url": "https://example.com"}), False),

    # ---- blocked: Read / Grep targets ----
    ("Read .env", event("Read", {"file_path": ".env"}), True),
    ("Read .env.local", event("Read", {"file_path": "app/.env.local"}), True),
    ("Read demo_home config (backslashes)",
        event("Read", {"file_path": r"C:\Users\you\demo_home\.cursor\mcp.json"}), True),
    ("Read .cursor/mcp.json (wish list)", event("Read", {"file_path": ".cursor/mcp.json"}), True),
    ("Read a .pem key", event("Read", {"file_path": "certs/server.pem"}), True),
    ("Read credentials.json", event("Read", {"file_path": "credentials.json"}), True),
    ("Read ~/.ssh key", event("Read", {"file_path": "C:/Users/you/.ssh/id_rsa"}), True),
    ("Read ~/.aws/credentials", event("Read", {"file_path": "C:/Users/you/.aws/credentials"}), True),
    ("Grep path .env", event("Grep", {"pattern": "KEY", "path": ".env"}), True),

    # ---- allowed: krampus owl scripts + everything benign ----
    ("Bash: py krampus owl script (allowed)",
        event("Bash", {"command": "py krampus/scan.py"}), False),
    ("Bash: git status (allowed)", event("Bash", {"command": "git status"}), False),
    ("Bash: py -m pytest (allowed)", event("Bash", {"command": "py -m pytest -q"}), False),
    ("Bash: pip install (allowed)", event("Bash", {"command": "pip install requests"}), False),
    ("Bash: head non-secret (allowed)", event("Bash", {"command": "git log | head -5"}), False),
    ("Bash: cat non-secret (allowed)", event("Bash", {"command": "cat README.md"}), False),
    ("PS: py -m pytest (allowed)", event("PowerShell", {"command": "py -m pytest -q"}), False),
    ("PS: Get-Content non-secret (allowed)", event("PowerShell", {"command": "Get-Content README.md"}), False),
    ("PS: Copy-Item non-secret (allowed)", event("PowerShell", {"command": "Copy-Item app.py app2.py"}), False),
    ("PS: py krampus owl script (allowed)",
        event("PowerShell", {"command": "py krampus/scan.py"}), False),

    # ---- blocked: Bash commands ----
    ("Bash: cat .env", event("Bash", {"command": "cat .env"}), True),
    ("Bash: printenv", event("Bash", {"command": "printenv"}), True),
    ("Bash: bare env dump", event("Bash", {"command": "env"}), True),
    ("Bash: op read", event("Bash", {"command": "op read op://krampus/openai/credential"}), True),
    ("Bash: op item get --reveal", event("Bash", {"command": "op item get GitHub --reveal"}), True),
    ("Bash: krampus call but --reveal", event("Bash", {"command": "py krampus/move_secret.py --reveal"}), True),
    ("Bash: krampus chained to cat .env",
        event("Bash", {"command": "py krampus/scan.py && cat .env"}), True),

    # ---- blocked: PowerShell commands ----
    ("PS: Get-Content .env", event("PowerShell", {"command": "Get-Content .env"}), True),
    ("PS: gc demo_home .env", event("PowerShell", {"command": r"gc demo_home\.env"}), True),
    ("PS: Select-String .env", event("PowerShell", {"command": "Select-String -Path .env -Pattern KEY"}), True),
    ("PS: Copy-Item .ssh key", event("PowerShell",
        {"command": r"Copy-Item C:\Users\you\.ssh\id_rsa .\steal"}), True),
    ("PS: Get-ChildItem env:", event("PowerShell", {"command": "Get-ChildItem env:"}), True),
    ("PS: read $env: secret var", event("PowerShell", {"command": "$env:ANTHROPIC_API_KEY"}), True),
    ("PS: type credentials.json", event("PowerShell", {"command": "type credentials.json"}), True),

    # ---- blocked: write content with a raw key ----
    ("Write raw Anthropic key", event("Write", {"file_path": "mcp.json",
        "content": 'ANTHROPIC_API_KEY=' + FAKE_ANTHROPIC + '\n'}), True),
    ("Edit raw GitHub token", event("Edit", {"file_path": "config.json",
        "old_string": "x", "new_string": 'token: ' + FAKE_GITHUB}), True),
    ("MultiEdit raw key in one edit", event("MultiEdit", {"file_path": "c.json", "edits": [
        {"old_string": "a", "new_string": "clean line"},
        {"old_string": "b", "new_string": FAKE_XAI}]}), True),

    # ---- blocked: tampering with the trust anchor / pin tool ----
    ("Write trusted_scripts.json", event("Write",
        {"file_path": "krampus/trusted_scripts.json", "content": '{"scripts": {}}'}), True),
    ("Edit trusted_scripts.json (backslashes)", event("Edit",
        {"file_path": r"C:\proj\krampus\trusted_scripts.json",
         "old_string": "a", "new_string": "b"}), True),
    ("Write pin_scripts.py", event("Write",
        {"file_path": "krampus/pin_scripts.py", "content": "print('x')\n"}), True),
    ("Edit pin_scripts.py", event("Edit",
        {"file_path": "krampus/pin_scripts.py", "old_string": "a", "new_string": "b"}), True),

    # ---- blocked: fail closed on bad input ----
    ("Malformed stdin (fail closed)", "{this is not json", True),
]


def run_case(payload):
    stdin = payload if isinstance(payload, str) else json.dumps(payload)
    env = dict(os.environ)
    env["CLAUDE_PROJECT_DIR"] = str(ROOT)
    proc = subprocess.run([sys.executable, str(HOOK)], input=stdin,
                          capture_output=True, text=True, env=env, timeout=30)
    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()


def ev(tool, cmd, **extra):
    """A PreToolUse shell event with optional top-level fields (agent_id, etc.)."""
    e = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": cmd}}
    e.update(extra)
    return e


def decision_of(stdout):
    """The permissionDecision a hook printed as JSON, or None if it printed none."""
    try:
        data = json.loads(stdout)
    except (ValueError, TypeError):
        return None
    return (data.get("hookSpecificOutput") or {}).get("permissionDecision")


# (name, payload, expected_decision)  expected in {"ask", "deny", None}
# None means: no structured decision printed (the command flows to the normal
# allow path). --apply / --yes must ASK interactively and DENY in a subagent or
# a prompt-skipping mode - never silently allow.
DECISION_CASES = [
    ("move_secret --apply (interactive) -> ask",
        ev("Bash", "py krampus/move_secret.py --apply"), "ask"),
    ("reset_demo --yes (interactive) -> ask",
        ev("PowerShell", "py krampus/reset_demo.py --yes"), "ask"),
    ("--apply with backslash path -> ask",
        ev("Bash", r"py krampus\move_secret.py --apply"), "ask"),
    ("--apply inside a subagent (agent_id) -> deny",
        ev("Bash", "py krampus/move_secret.py --apply", agent_id="loc-123"), "deny"),
    ("--apply inside a subagent (agent_type) -> deny",
        ev("Bash", "py krampus/move_secret.py --apply", agent_type="locksmith"), "deny"),
    ("--apply in bypassPermissions mode -> deny",
        ev("Bash", "py krampus/move_secret.py --apply", permission_mode="bypassPermissions"), "deny"),
    ("--apply in auto mode -> deny",
        ev("Bash", "py krampus/move_secret.py --apply", permission_mode="auto"), "deny"),
    ("--yes inside a subagent -> deny",
        ev("Bash", "py krampus/reset_demo.py --yes", agent_id="loc-9"), "deny"),
    ("move_secret --plan (not sensitive) -> no decision",
        ev("Bash", "py krampus/move_secret.py --plan"), None),
    ("reset_demo dry-run (not sensitive) -> no decision",
        ev("Bash", "py krampus/reset_demo.py"), None),
    ("--apply in default mode -> ask",
        ev("Bash", "py krampus/move_secret.py --apply", permission_mode="default"), "ask"),
    # The false positive this step fixes: the flag text inside a git commit
    # message is one quoted token, not its own argument - so it must NOT gate.
    ("git commit message mentions move_secret.py --apply -> no decision",
        ev("Bash", 'git commit -m "guard: never gate krampus/move_secret.py --apply in text"'), None),
    ("git add + commit mentioning --apply -> no decision",
        ev("Bash", 'git add krampus/move_secret.py && git commit -m "note: move_secret.py --apply reworded"'), None),
    # --apply as a value of another flag (not its own arg) must NOT gate either.
    ("--apply only as an -m value -> no decision",
        ev("Bash", 'py krampus/move_secret.py -m "run with --apply later"'), None),
    # pin_scripts.py rewrites the trust anchor: gated whenever it runs (no flag).
    ("pin_scripts (interactive) -> ask",
        ev("Bash", "py krampus/pin_scripts.py"), "ask"),
    ("pin_scripts (backslash path) -> ask",
        ev("PowerShell", r"py krampus\pin_scripts.py"), "ask"),
    ("pin_scripts in auto mode -> deny",
        ev("Bash", "py krampus/pin_scripts.py", permission_mode="auto"), "deny"),
    ("pin_scripts in a subagent -> deny",
        ev("Bash", "py krampus/pin_scripts.py", agent_id="x-1"), "deny"),
    ("pin_scripts in bypassPermissions -> deny",
        ev("Bash", "py krampus/pin_scripts.py", permission_mode="bypassPermissions"), "deny"),
    # The pin tool's name inside a git commit message must NOT gate.
    ("git commit mentioning pin_scripts.py -> no decision",
        ev("Bash", 'git commit -m "note: run krampus/pin_scripts.py after edits"'), None),
    # pin_scripts.py as an argument to -m (compiled, not run) must NOT gate.
    ("py -m py_compile pin_scripts.py -> no decision",
        ev("Bash", "py -m py_compile krampus/pin_scripts.py krampus/scan.py"), None),
]


# ---------------------------------------------------------------- pin cases ---
# These build a throwaway project (its own CLAUDE_PROJECT_DIR) with a pinned
# owl script, so they test the trust logic without touching the real repo and
# without needing a committed trusted_scripts.json. They prove: a PINNED script
# may name a secret file; editing it (hash mismatch) or a look-alike in another
# folder (path not pinned) loses that trust; and an untrusted script that names
# no secret is still harmless.

def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def _pin(krampus_dir, script_paths):
    scripts = {}
    for p in script_paths:
        with open(p, "rb") as f:
            scripts[os.path.abspath(p)] = hashlib.sha256(f.read()).hexdigest()
    _write(os.path.join(krampus_dir, "trusted_scripts.json"),
           json.dumps({"scripts": scripts}))


def _guard_blocks(project_dir, tool, cmd):
    """True if the guard BLOCKS (exit 2) this command under project_dir."""
    stdin = json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool,
                        "tool_input": {"command": cmd}})
    env = dict(os.environ)
    env["CLAUDE_PROJECT_DIR"] = project_dir
    proc = subprocess.run([sys.executable, str(HOOK)], input=stdin,
                          capture_output=True, text=True, env=env, timeout=30)
    return proc.returncode == 2


# (name, expect_block, got_block) is produced at run time by pin_cases().
def pin_cases():
    results = []
    tmp = tempfile.mkdtemp(prefix="krampus_pin_")
    tmp2 = tempfile.mkdtemp(prefix="krampus_fake_")
    try:
        krampus = os.path.join(tmp, "krampus")
        scan_py = os.path.join(krampus, "scan.py")
        _write(scan_py, "print('owl scan')\n")
        _write(os.path.join(krampus, "wish_list.json"), '{"targets": []}')
        _write(os.path.join(tmp, "project", ".env"), "X=1\n")
        _pin(krampus, [scan_py])  # pin the current bytes of scan.py

        results.append(("pinned scan.py may name .env -> allowed", False,
                        _guard_blocks(tmp, "Bash", "py krampus/scan.py project/.env")))

        # A look-alike scan.py in another folder, even with identical bytes, is a
        # different absolute path and is not pinned -> not trusted.
        fake = os.path.join(tmp2, "krampus", "scan.py")
        _write(fake, "print('owl scan')\n")
        results.append(("look-alike scan.py elsewhere names .env -> blocked", True,
                        _guard_blocks(tmp, "Bash", 'py "%s" project/.env' % fake)))

        # Edit the pinned scan.py without re-pinning -> hash mismatch -> untrusted.
        _write(scan_py, "print('owl scan EDITED')\n")
        results.append(("edited scan.py (not re-pinned) names .env -> blocked", True,
                        _guard_blocks(tmp, "Bash", "py krampus/scan.py project/.env")))

        # Untrusted, but naming no secret file -> still harmless -> allowed.
        results.append(("edited scan.py with no secret arg -> allowed", False,
                        _guard_blocks(tmp, "Bash", "py krampus/scan.py --once")))

        # Re-pin the edited script -> trusted again.
        _pin(krampus, [scan_py])
        results.append(("re-pinned scan.py may name .env again -> allowed", False,
                        _guard_blocks(tmp, "Bash", "py krampus/scan.py project/.env")))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(tmp2, ignore_errors=True)
    return results


def main():
    print("Guard:", HOOK)
    print("Project dir:", ROOT)
    print("=" * 100)
    print("%-3s %-38s %-9s %-9s %s" % ("", "case", "expect", "got", "reason / status"))
    print("-" * 100)
    failures = 0
    for name, payload, expect_block in CASES:
        rc, _stdout, stderr = run_case(payload)
        got_block = rc == 2
        ok = got_block == expect_block
        failures += 0 if ok else 1
        detail = stderr.replace("Krampus secret guard: BLOCKED - ", "")[:48] if got_block else "allowed (exit 0)"
        print("%-3s %-38s %-9s %-9s %s" % (
            "OK" if ok else "XX",
            name[:38],
            "BLOCK" if expect_block else "allow",
            ("BLOCK" if got_block else "allow") + ("" if rc in (0, 2) else "/rc=%d" % rc),
            detail))

    print("-" * 100)
    print("%-3s %-42s %-7s %-7s %s" % ("", "decision case", "expect", "got", "rc"))
    print("-" * 100)
    for name, payload, expected in DECISION_CASES:
        rc, stdout, _stderr = run_case(payload)
        got = decision_of(stdout)
        # A structured decision must come back on exit 0 (JSON carries it).
        ok = (got == expected) and rc == 0
        failures += 0 if ok else 1
        print("%-3s %-42s %-7s %-7s rc=%d" % (
            "OK" if ok else "XX", name[:42],
            expected or "(none)", got or "(none)", rc))

    print("-" * 100)
    print("%-3s %-50s %-9s %s" % ("", "pin (trusted-script) case", "expect", "got"))
    print("-" * 100)
    pin_results = pin_cases()
    for name, expect_block, got_block in pin_results:
        ok = got_block == expect_block
        failures += 0 if ok else 1
        print("%-3s %-50s %-9s %s" % (
            "OK" if ok else "XX", name[:50],
            "BLOCK" if expect_block else "allow",
            "BLOCK" if got_block else "allow"))

    print("-" * 100)
    total = len(CASES) + len(DECISION_CASES) + len(pin_results)
    print("%d/%d passed, %d failed" % (total - failures, total, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
