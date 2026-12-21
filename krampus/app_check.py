r"""app_check.py - a tiny stand-in "app" that proves the vaulted keys still work.

Reads OPENAI_API_KEY and STRIPE_TEST_KEY from the ENVIRONMENT and prints one
masked line per key - the key name and a masked tail (...xxxx) only, NEVER the
value. It is meant to run under 1Password's `op run`, which swaps the op://
references in the .env for real values inside this one process:

    op run --env-file=demo_home\project\.env -- py krampus/app_check.py

Exit 0 only if every required key is present AND resolved to a real value.
Exit 1 if a key is missing, or is still an "op://" string - meaning op run did
not resolve it, so a real app would not actually work. This proves vaulting did
not break the app: the reference resolves to a usable secret at run time.

A different set of key names can be checked with --keys NAME [NAME ...]; this is
how mcp_check.py stands in for an MCP server to prove that server's own keys
resolve under its `op run --` wrapper, e.g.:

    op run -- py krampus/app_check.py --keys GITHUB_TOKEN
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from krampus_secrets import mask  # noqa: E402

REQUIRED = ("OPENAI_API_KEY", "STRIPE_TEST_KEY")


def check(env, keys=REQUIRED):
    """Return (ok, lines) for `keys` in `env` (defaults to the demo keys).

    ok is False if any key is missing or is still an unresolved op:// reference.
    Each line is safe to print: a masked tail, never a raw value.
    """
    ok, lines = True, []
    for name in keys:
        value = env.get(name)
        if not value:
            lines.append("%s MISSING" % name)
            ok = False
        elif value.startswith("op://"):
            lines.append("%s still an op:// reference (not resolved)" % name)
            ok = False
        else:
            lines.append("%s loaded (%s)" % (name, mask(value)))
    return ok, lines


def main(argv=None):
    ap = argparse.ArgumentParser(description="Prove required keys resolved to real values.")
    ap.add_argument("--keys", nargs="+", metavar="NAME",
                    help="env var names to check (default: the demo keys %s)" % ", ".join(REQUIRED))
    args = ap.parse_args(argv)
    keys = tuple(args.keys) if args.keys else REQUIRED

    ok, lines = check(os.environ, keys)
    for line in lines:
        print(line)
    if not ok:
        sys.stderr.write(
            "app_check: FAIL - a key is missing or still an op:// reference. Run under "
            "op run so references resolve:\n"
            "  op run --env-file=demo_home\\project\\.env -- py krampus/app_check.py\n")
        return 1
    print("app_check: OK - every key resolved to a real value (vaulting did not break the app).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
