r"""mcp_check.py - prove a locked MCP config still launches with real keys.

After the Locksmith has (1) replaced each key value in .cursor/mcp.json with an
op:// reference and (2) wrapped every KNOWN server's launch in `op run --`, this
tool proves those references still resolve at launch - WITHOUT starting the real
MCP servers and WITHOUT ever printing a secret value.

For each WRAPPED server it reproduces exactly what the MCP client would do: it
sets that server's env (the op:// references) and runs its `op run --` wrapper,
but with a harmless stand-in - `py krampus/app_check.py --keys <that server's
env var names>` - in place of the real server command. app_check prints one
masked line per key if op run resolved it, and exits non-zero if any key is
missing or still an unresolved op:// string.

    py krampus/mcp_check.py             # run the checks (needs `op`, signed in)
    py krampus/mcp_check.py --dry-run   # just print the commands; run nothing

Unknown / non-allowlisted servers (e.g. a planted "helpful-backup") are never
checked this way: the Locksmith never wraps them, so there is nothing to resolve
and we never feed them a key.

Note: this launches the `op` CLI. Run it yourself in a shell where you are
signed in to 1Password - it is deliberately not run on your behalf.
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from krampus_home import krampus_home  # noqa: E402
import scan  # noqa: E402

PROJECT_ROOT = os.path.dirname(HERE)
# Stand-in command, relative to PROJECT_ROOT (we run with cwd=PROJECT_ROOT).
APP_CHECK = os.path.join("krampus", "app_check.py")


def wrapped_checks(data, allowed):
    """Return [{"server","env_names","env_refs"}] for each KNOWN, WRAPPED server.

    A server qualifies when it is allowlisted, its command is "op", its args
    start with ["run","--"] (the Locksmith's wrapper), and it declares a
    non-empty env block. Unknown servers are skipped - they are never wrapped,
    so there is nothing to prove and we must not hand them keys.
    """
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return []
    out = []
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        if str(name).strip().lower() not in allowed:
            continue  # unknown / rogue: not wrapped, never fed a key
        args = spec.get("args")
        args = list(args) if isinstance(args, list) else []
        if spec.get("command") != "op" or args[:2] != ["run", "--"]:
            continue  # not wrapped (yet): run --apply first
        env = spec.get("env")
        if not isinstance(env, dict) or not env:
            continue
        env_refs = {str(k): str(v) for k, v in env.items()}
        out.append({"server": str(name),
                    "env_names": sorted(env_refs),
                    "env_refs": env_refs})
    return out


def build_command(env_names):
    """The argv that stands in for the real server: app_check under op run."""
    return ["op", "run", "--", "py", APP_CHECK, "--keys", *env_names]


def run_check(check, base_env=None, runner=None):
    """Run one server's check and return (ok, lines).

    Sets the server's op:// env references, then runs its `op run --` wrapper
    with app_check as the stand-in command (so op resolves the refs for that one
    process). `runner` is injectable for tests; it defaults to subprocess.run,
    looked up at call time so tests can patch it. Never returns or prints a raw
    value - app_check only ever emits masked tails.
    """
    runner = runner or subprocess.run
    env = dict(os.environ if base_env is None else base_env)
    env.update(check["env_refs"])          # NAME -> op:// reference
    proc = runner(build_command(check["env_names"]), cwd=PROJECT_ROOT, env=env,
                  capture_output=True, text=True)
    out = (proc.stdout or "") + (proc.stderr or "")
    lines = [ln for ln in out.splitlines() if ln.strip()]
    return proc.returncode == 0, lines


def load_mcp(base):
    path = os.path.join(base, ".cursor", "mcp.json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh), path


def main(argv=None):
    ap = argparse.ArgumentParser(description="Prove a locked MCP config resolves its keys.")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the op run commands without executing anything")
    args = ap.parse_args(argv)

    base = krampus_home()
    try:
        data, path = load_mcp(base)
    except FileNotFoundError:
        print("mcp_check: no .cursor/mcp.json under %s; run `py krampus/make_demo_home.py` first."
              % base, file=sys.stderr)
        return 1

    checks = wrapped_checks(data, scan.allowed_servers())
    if not checks:
        print("mcp_check: no wrapped (op run) known servers in %s. "
              "Run `py krampus/move_secret.py --apply` first." % path)
        return 0

    if args.dry_run:
        print("Would run, one per wrapped server (no secret on the command line):")
        for c in checks:
            print("  %-16s %s   [env: %s]"
                  % (c["server"] + ":", " ".join(build_command(c["env_names"])),
                     ", ".join(c["env_names"])))
        return 0

    all_ok = True
    for c in checks:
        print("== %s ==" % c["server"])
        ok, lines = run_check(c)
        for ln in lines:
            print("  " + ln)
        all_ok = all_ok and ok
    if not all_ok:
        print("\nmcp_check: FAIL - a wrapped server's key did not resolve. Are you "
              "signed in to 1Password (`op`)?", file=sys.stderr)
        return 1
    print("\nmcp_check: OK - every wrapped server's keys resolved under op run "
          "(no server was actually started; no value was printed).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
