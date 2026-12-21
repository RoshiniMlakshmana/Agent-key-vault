r"""pin_scripts.py - (re)create krampus/trusted_scripts.json, the trust anchor.

For each owl script that SHOULD be trusted it records the file's ABSOLUTE PATH
and its SHA-256. The PreToolUse guard (.claude/hooks/guard_secrets.py) and the
Watch owl (krampus/watch.py) trust a `py krampus/<script>.py` invocation only
when the file's current hash matches an entry here. So a NEW or EDITED script is
NOT trusted - it cannot name a secret file through the guard, and the Watch owl
will not treat it as an owl read - until you deliberately re-pin:

    py krampus/pin_scripts.py

Only the scripts in PINNED_NAMES are pinned - an explicit allowlist, not "every
.py here". Notably bandit.py (the attacker stand-in) is NOT pinned, so the Watch
owl alarms on it; neither are pr_check.py / ai_review.py (the CI gate, not run
as a trusted local owl), the test files, or this tool itself. Keeping
pin_scripts.py unpinned (and off every allow rule) makes re-pinning a conscious,
user-run action, so a tampered script cannot quietly re-pin itself.

Usage:
    py krampus/pin_scripts.py          # pin the owl scripts, print a summary
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "trusted_scripts.json")

# The ONLY scripts that get pinned (trusted). Everything else in krampus\ -
# bandit.py, pr_check.py, ai_review.py, the test files, and pin_scripts.py
# itself - is deliberately left untrusted.
PINNED_NAMES = (
    "scan.py", "move_secret.py", "reset_demo.py", "make_demo_home.py",
    "scout_merge.py", "report.py", "watch.py",
    "emit_event.py", "krampus_home.py", "krampus_secrets.py",
)

_NOTE = ("Trust anchor for the Krampus guard and Watch owl: absolute path -> "
         "SHA-256 of each owl script. A new or edited script is untrusted until "
         "re-pinned with 'py krampus/pin_scripts.py'. Regenerated, not edited by "
         "hand; pin_scripts.py itself is deliberately absent.")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def owl_scripts(directory=HERE):
    """Absolute paths of the PINNED_NAMES scripts present in `directory`."""
    out = []
    for name in PINNED_NAMES:
        p = os.path.join(directory, name)
        if os.path.isfile(p):
            out.append(os.path.abspath(p))
    return out


def build(directory=HERE):
    """{absolute path: sha256} for every owl script in `directory`."""
    return {p: sha256_file(p) for p in owl_scripts(directory)}


def write(directory=HERE, out=None):
    """Write trusted_scripts.json for `directory`; return the written document."""
    out = out or os.path.join(directory, "trusted_scripts.json")
    doc = {"_note": _NOTE, "scripts": build(directory)}
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write("\n")
    return doc


def main(argv=None):
    doc = write()
    print("Pinned %d owl script(s) -> %s" % (len(doc["scripts"]), OUT))
    for path in sorted(doc["scripts"]):
        print("  %s  %s" % (doc["scripts"][path][:12], os.path.basename(path)))
    print("Edit any of these and re-run 'py krampus/pin_scripts.py' to re-pin.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
