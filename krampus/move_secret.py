"""move_secret.py - Locksmith owl: move plaintext keys into 1Password.

Two modes:

  --plan   Re-use Patrol's scan logic to list every plaintext key that would be
           moved into the 1Password vault "krampus" (key name, file, masked tail
           only - never a value). Writes krampus/lock_plan.json. Makes NO
           1Password calls.

  --apply  For each key in lock_plan.json: read its value locally, create a
           1Password item in vault "krampus" via the `op` CLI WITHOUT the value
           ever appearing on the command line (the item JSON is handed to op in a
           temp file readable only by the current user, then deleted at once),
           replace the value in the file with its op:// reference (keeping the
           file format valid), verify with `op item list` (names only), and emit
           a Night watch "lock" event per key. For an MCP config (a "tampers"
           file such as .cursor/mcp.json) it then wraps each KNOWN (allowlisted)
           server's launch in `op run --` so the MCP client resolves the op://
           env references at launch; unknown/rogue servers are NEVER wrapped
           (that would hand real secrets to them) - they are reported instead.
           If any op call fails, it stops and leaves that file unchanged.

Safety:
  * Only ever touches files inside KRAMPUS_HOME (krampus_home() refuses any path
    outside the project).
  * The vault name is HARD-CODED to "krampus" and cannot be overridden by an
    argument, env var or plan file - so the Locksmith can never write to your
    Personal vault. A plan naming any other vault is refused.
  * The rogue MCP server is never touched - this tool moves key *values* only.
  * No raw secret value is ever printed, logged, or placed on a command line.

Usage:  py krampus/move_secret.py --plan
        py krampus/move_secret.py --apply
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from krampus_secrets import find_secrets, key_name_near, mask  # noqa: E402
from krampus_home import krampus_home  # noqa: E402
import emit_event  # noqa: E402
import scan  # noqa: E402

WISH_LIST = os.path.join(HERE, "wish_list.json")
PLAN_PATH = os.path.join(HERE, "lock_plan.json")

# Hard-coded, non-overridable destination. Guarded by _assert_vault().
VAULT = "krampus"
OP_FIELD = "credential"


class LockError(RuntimeError):
    """Raised when an op call fails; the current file is left unchanged."""


def _assert_vault(name):
    """Refuse to proceed unless the vault is exactly "krampus"."""
    if name != VAULT:
        raise LockError("refusing to use vault %r; the Locksmith only ever writes "
                        "to the hard-coded vault %r." % (name, VAULT))


# ---------------------------------------------------------------- planning ---

def plan(base, wish):
    """List the plaintext keys that would move. Names/files/masked only."""
    findings = scan.run_scan(base, wish, scan.allowed_servers(), log=False)
    keys = [{
        "file": f["file"],
        "key": f["key"],
        "masked": f["masked"],
        "relation": f["relation"],
        "stealers": f["stealers"],
    } for f in findings if f["type"] == "key"]
    return {"vault": VAULT, "keys": keys}


# ----------------------------------------------------------- op CLI (safe) ---

def _op_item_create(title, raw):
    """Create a 1Password item in vault "krampus" without the value on argv.

    The item JSON (which holds the value) is written to a temp file readable
    only by the current user and passed to op via --template; it is deleted
    immediately afterwards. Returns True on success.
    """
    item = {
        "title": title,
        "category": "API_CREDENTIAL",
        "fields": [{
            "id": OP_FIELD,
            "type": "CONCEALED",
            "label": OP_FIELD,
            "value": raw,
        }],
    }
    fd, tpath = tempfile.mkstemp(suffix=".json", prefix="krampus_op_")
    try:
        try:
            os.chmod(tpath, 0o600)  # best effort; on Windows %TEMP% is user-scoped
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(item, fh)
        # The value is in the file, NEVER in these arguments.
        r = subprocess.run(
            ["op", "item", "create", "--vault", VAULT, "--template", tpath],
            capture_output=True, text=True,
        )
        return r.returncode == 0
    finally:
        try:
            os.remove(tpath)
        except OSError:
            pass


def _op_item_list_names():
    """Return item titles in vault "krampus" (names only), or None on failure."""
    r = subprocess.run(
        ["op", "item", "list", "--vault", VAULT, "--format", "json"],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        return None
    try:
        data = json.loads(r.stdout or "[]")
        return [str(i.get("title", "")) for i in data]
    except ValueError:
        return [ln for ln in (r.stdout or "").splitlines() if ln.strip()]


def _title(relpath, key):
    base = re.sub(r"[^A-Za-z0-9]+", "-", relpath).strip("-")
    k = re.sub(r"[^A-Za-z0-9_.]+", "-", key).strip("-")
    return "%s__%s" % (base, k)


def _op_ref(title):
    return "op://%s/%s/%s" % (VAULT, title, OP_FIELD)


def _is_env(relpath):
    name = relpath.rsplit("/", 1)[-1]
    return name == ".env" or name.startswith(".env.")


def _verify_rewrite(relpath, new_text, moved_keys):
    """Abort (LockError) if the rewritten file is malformed, so it is left
    unchanged. JSON must still parse; a .env line must keep its NAME= prefix."""
    if relpath.endswith(".json"):
        try:
            json.loads(new_text)
        except ValueError as exc:
            raise LockError("rewritten %s is not valid JSON (%s); file left unchanged."
                            % (relpath, exc))
    if _is_env(relpath):
        lines = new_text.splitlines()
        for key in moved_keys:
            pat = re.compile(r"^\s*" + re.escape(key) + r"\s*=\s*op://")
            if not any(pat.match(ln) for ln in lines):
                raise LockError("rewritten %s lost the variable name for %s "
                                "(expected '%s=op://...'); file left unchanged."
                                % (relpath, key, key))


def _atomic_write(path, text):
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


# --------------------------------------------------------- MCP op-run wrap ---

def _wrap_known_servers(text, allowed):
    """Wrap each KNOWN MCP server's launch in `op run --`.

    Rewrites a known server's spec so the MCP client runs
    `op run -- <original command> <original args...>`, which resolves the op://
    env references for that one process at launch. Returns
    (new_text, wrapped, unknown, already):

      wrapped  - names of servers newly wrapped,
      unknown  - names of non-allowlisted servers, left UNWRAPPED on purpose
                 (wrapping one would resolve real secrets into a rogue process),
      already  - names already wrapped (left as-is; wrapping is idempotent).

    Only a JSON file with an `mcpServers` object is touched; anything else is
    returned unchanged. Env values are never added or altered here. When nothing
    is newly wrapped the original text is returned verbatim (formatting kept).
    """
    try:
        data = json.loads(text)
    except ValueError:
        return text, [], [], []
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return text, [], [], []

    wrapped, unknown, already = [], [], []
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        if str(name).strip().lower() not in allowed:
            unknown.append(str(name))          # rogue / unverified: NEVER wrap
            continue
        args = spec.get("args")
        args = list(args) if isinstance(args, list) else []
        if spec.get("command") == "op" and args[:2] == ["run", "--"]:
            already.append(str(name))          # idempotent: already wrapped
            continue
        inner = ([str(spec["command"])] if spec.get("command") else []) + [str(a) for a in args]
        spec["command"] = "op"
        spec["args"] = ["run", "--", *inner]
        wrapped.append(str(name))

    if not wrapped:
        return text, [], unknown, already       # no change -> keep original text
    return json.dumps(data, indent=2) + "\n", wrapped, unknown, already


# ------------------------------------------------------------------ apply ---

def _planned_replacements(relpath, text, planned):
    """Absolute-offset spans in `text` for planned keys. (start, end, raw, key)."""
    name_map = scan._model_name_map(text)
    repls, offset = [], 0
    for line in text.splitlines(keepends=True):
        for start, end, raw in find_secrets(line, generic=True):
            key = name_map.get(raw) or key_name_near(line, start)
            if (relpath, key, mask(raw)) in planned:
                repls.append((offset + start, offset + end, raw, key))
        offset += len(line)
    return repls


def apply(base, wish, plan_data, log=True):
    """Move each planned key into 1Password and swap in its op:// reference."""
    _assert_vault(plan_data.get("vault"))
    planned = {(p["file"], p["key"], p["masked"]) for p in plan_data.get("keys", [])}
    files = sorted({p["file"] for p in plan_data.get("keys", [])})
    allowed = scan.allowed_servers()

    moved, wrapped_servers, unknown_servers = [], [], []
    for relpath in files:
        path = os.path.join(base, *relpath.split("/"))
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as fh:
            text = fh.read()

        # Phase 1: create every op item first. If one fails, raise BEFORE writing
        # the file, so the file on disk is left exactly as it was.
        repls = _planned_replacements(relpath, text, planned)
        specs = []
        for start, end, raw, key in repls:
            title = _title(relpath, key)
            if not _op_item_create(title, raw):
                raise LockError("op item create failed for %s in %s; file left "
                                "unchanged." % (key, relpath))
            specs.append((start, end, _op_ref(title), key))

        # Phase 2: swap each value for its op:// reference (reverse order keeps offsets).
        new_text = text
        for start, end, ref, _key in sorted(specs, key=lambda s: s[0], reverse=True):
            new_text = new_text[:start] + ref + new_text[end:]

        # Phase 3: for a "tampers" MCP config, wrap each KNOWN server's launch in
        # `op run --` so the client resolves the op:// env refs at launch. Unknown
        # (non-allowlisted) servers are NEVER wrapped - that would hand resolved
        # secrets to a rogue process - they are reported instead.
        wrapped, unknown = [], []
        if any(t.get("relation") == "tampers" for t in scan.match_targets(relpath, wish)):
            new_text, wrapped, unknown, _already = _wrap_known_servers(new_text, allowed)

        if new_text == text:
            continue  # nothing changed in this file

        # Abort this file (leave it unchanged) if the rewrite malformed it.
        _verify_rewrite(relpath, new_text, [key for _s, _e, _r, key in specs])
        _atomic_write(path, new_text)

        for _s, _e, ref, key in specs:
            if log:
                emit_event.emit("locksmith", "lock", target=relpath, key=key, ref=ref)
            moved.append({"file": relpath, "key": key, "ref": ref})
        for name in wrapped:
            if log:
                emit_event.emit("locksmith", "wrap", target=relpath, server=name)
            wrapped_servers.append({"file": relpath, "server": name})
        for name in unknown:
            unknown_servers.append({"file": relpath, "server": name})

    names = _op_item_list_names()
    return {"vault": VAULT, "moved": moved, "wrapped": wrapped_servers,
            "unwrapped_unknown": unknown_servers, "vault_items": names}


# ------------------------------------------------------------------- main ---

def main(argv=None):
    ap = argparse.ArgumentParser(description="Locksmith: move plaintext keys into 1Password.")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--plan", action="store_true", help="list keys to move; write lock_plan.json")
    g.add_argument("--apply", action="store_true", help="move keys into 1Password (vault 'krampus')")
    args = ap.parse_args(argv)

    base = krampus_home()
    if not os.path.isdir(base):
        print("Locksmith: KRAMPUS_HOME (%s) does not exist; run: py krampus/make_demo_home.py"
              % base, file=sys.stderr)
        return 1
    wish = scan.load_json(WISH_LIST)

    if args.plan:
        p = plan(base, wish)
        with open(PLAN_PATH, "w", encoding="utf-8") as fh:
            json.dump(p, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        print(json.dumps({"plan_written": PLAN_PATH, **p}, indent=2, ensure_ascii=False))
        print("\n%d key(s) would move to 1Password vault '%s'. Review, then run --apply."
              % (len(p["keys"]), VAULT))
        return 0

    # --apply
    if not os.path.exists(PLAN_PATH):
        print("Locksmith: no lock_plan.json; run `py krampus/move_secret.py --plan` first.",
              file=sys.stderr)
        return 1
    plan_data = scan.load_json(PLAN_PATH)
    try:
        result = apply(base, wish, plan_data, log=True)
    except LockError as exc:
        print("Locksmith STOPPED: %s" % exc, file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    print("\nMoved %d key(s) into 1Password vault '%s'." % (len(result["moved"]), VAULT))
    if result.get("wrapped"):
        print("Wrapped %d known MCP server(s) in `op run --`: %s"
              % (len(result["wrapped"]), ", ".join(w["server"] for w in result["wrapped"])))
    if result.get("unwrapped_unknown"):
        print("NOT wrapped (unknown/rogue - verify or remove, never hand them a key): %s"
              % ", ".join(u["server"] for u in result["unwrapped_unknown"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
