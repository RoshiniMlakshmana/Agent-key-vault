"""reset_demo.py - put the Krampus demo back to a clean starting state.

Three things, in order (destructive parts require --yes):

  1. Delete the 1Password items the Locksmith created, in vault "krampus" only.
     Demo items are recognised by their title shape <file-slug>__<KEY> (what
     move_secret._title produces), so a hand-made item in the vault is never
     touched. The vault name is HARD-CODED to "krampus" with the same refusal
     check move_secret uses, so this can never delete from your Personal vault.
  2. Rebuild demo_home with fresh fake keys (and the rogue helpful-backup MCP
     server) by calling make_demo_home.build().
  3. Delete events.jsonl and lock_plan.json so the Night watch dashboard and the
     Locksmith both start clean.

Without --yes it is a DRY RUN: it lists the 1Password items it would delete and
changes nothing. With --yes it performs all three steps.

Usage:  py krampus/reset_demo.py          # dry run - shows what it would delete
        py krampus/reset_demo.py --yes     # actually reset
"""
import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import make_demo_home  # noqa: E402
import move_secret  # noqa: E402
from krampus_home import project_root  # noqa: E402

# Same hard-coded vault as the Locksmith. Never overridable.
VAULT = move_secret.VAULT  # "krampus"

# Title shape produced by move_secret._title(): "<file-slug>__<KEY>".
DEMO_TITLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]*__[A-Za-z0-9_.\-]+$")


class ResetError(RuntimeError):
    pass


def _assert_vault(name):
    if name != VAULT:
        raise ResetError("refusing to touch vault %r; reset_demo only ever uses "
                         "the hard-coded vault %r." % (name, VAULT))


# ------------------------------------------------------------- op CLI -------

def op_list_items(vault=VAULT):
    _assert_vault(vault)
    r = subprocess.run(["op", "item", "list", "--vault", vault, "--format", "json"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise ResetError("op item list failed (%s)" % (r.stderr or "").strip())
    try:
        data = json.loads(r.stdout or "[]")
    except ValueError:
        return []
    return data if isinstance(data, list) else []


def op_delete_item(item_id, vault=VAULT):
    _assert_vault(vault)
    r = subprocess.run(["op", "item", "delete", item_id, "--vault", vault],
                       capture_output=True, text=True)
    return r.returncode == 0


def select_demo_items(items):
    """From an op item list, the ones whose title matches the demo shape."""
    out = []
    for i in items:
        title = i.get("title") if isinstance(i, dict) else None
        if isinstance(title, str) and DEMO_TITLE_RE.match(title):
            out.append(i)
    return out


def delete_demo_items(do_delete):
    """List (and, if do_delete, delete) demo items in vault "krampus"."""
    targets = select_demo_items(op_list_items())
    matched = [i["title"] for i in targets]
    deleted, failed = [], []
    if do_delete:
        for i in targets:
            ident = i.get("id") or i.get("title")
            (deleted if op_delete_item(ident) else failed).append(i["title"])
    return {"matched": matched, "deleted": deleted, "failed": failed}


# --------------------------------------------------------- local cleanup ----

def _log_path():
    return os.environ.get("NIGHTWATCH_LOG") or os.path.join(project_root(), "events.jsonl")


def clean_logs():
    removed = []
    for p in (_log_path(), move_secret.PLAN_PATH):
        if p and os.path.isfile(p):
            os.remove(p)
            removed.append(p)
    return removed


def rebuild_demo():
    return make_demo_home.build()


# ------------------------------------------------------------------ main ----

def main(argv=None):
    ap = argparse.ArgumentParser(description="Reset the Krampus demo to a clean state.")
    ap.add_argument("--yes", action="store_true",
                    help="actually delete vault items, rebuild demo_home, and clear logs")
    args = ap.parse_args(argv)

    try:
        targets = select_demo_items(op_list_items())
        vault_titles = [i["title"] for i in targets]
        vault_ok = True
    except ResetError as exc:
        vault_titles, vault_ok = [], False
        print("Warning: could not list 1Password items (%s); vault cleanup will be "
              "skipped." % exc, file=sys.stderr)

    print("1Password vault '%s' - demo items matching <file-slug>__<KEY>: %d"
          % (VAULT, len(vault_titles)))
    for t in vault_titles:
        print("  - %s" % t)

    if not args.yes:
        print("\nDry run - nothing changed. Re-run with --yes to delete those items, "
              "rebuild demo_home, and clear events.jsonl + lock_plan.json.")
        return 0

    result = {"matched": vault_titles, "deleted": [], "failed": []}
    if vault_ok:
        result = delete_demo_items(do_delete=True)
        print("\nDeleted %d 1Password item(s)%s."
              % (len(result["deleted"]),
                 (", %d FAILED" % len(result["failed"])) if result["failed"] else ""))

    print("Rebuilding demo_home ...")
    rebuild_demo()

    removed = clean_logs()
    print("Cleared %d log/plan file(s): %s"
          % (len(removed), ", ".join(removed) if removed else "(none present)"))

    print("\nDemo reset complete.")
    return 1 if result["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
