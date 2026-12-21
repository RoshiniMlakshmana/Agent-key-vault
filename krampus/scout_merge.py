"""scout_merge.py - validate Scout's proposal and fold it into the Wish List.

Scout (the intel owl) writes proposed Hacker Wish List entries to
krampus/wish_list.candidate.json. It is never trusted to edit the real list.
This script is the gate between the two: it validates the candidate, merges
only genuinely new (pattern, stealer) pairs into krampus/wish_list.json, emits
one Night watch "intel" event per new pair, and then deletes the candidate.

Before validating, invisible and bidi-control characters are stripped from every
string in the candidate, so a hidden payload in a fetched report cannot smuggle
text into the Wish List.

Validation (any failure rejects the whole merge, nothing is written, exit 1):
  * each target has a non-empty `patterns` list of RELATIVE globs - no absolute
    paths, no drive letters, no leading '/' or '~', and no '..' segment;
  * each target has a non-empty `stealers` list of sane names;
  * each target has a `relation` of "steals" or "tampers";
  * each target has an `https://` `url` and a non-empty `source`.

Duplicates are not an error: a (pattern, stealer) pair already in the Wish List
is skipped. A target whose every pair is already known is skipped entirely.

Usage:  py krampus/scout_merge.py
        py krampus/scout_merge.py --candidate <path> --wish-list <path>
"""
import argparse
import itertools
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import emit_event  # noqa: E402  (call emit_event.emit so tests can point its log)

DEFAULT_CANDIDATE = os.path.join(HERE, "wish_list.candidate.json")
DEFAULT_WISH_LIST = os.path.join(HERE, "wish_list.json")

# A sane stealer / campaign name: starts alnum, then letters, digits, spaces and
# a few punctuation marks; <= 60 chars. Matches "Nx-style attack",
# "AI-config stealers (general)", "CallbackBeaver".
STEALER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()/+\-]{0,59}$")
DRIVE_RE = re.compile(r"^[A-Za-z]:")

# Invisible / bidi-control characters an attacker can hide inside otherwise
# innocent-looking text (zero-width spaces and joiners, directional overrides,
# BOM). We saw runs of these on a real report Scout fetched. They are stripped
# from every candidate string (and dict key) BEFORE validation, so a hidden
# payload cannot smuggle characters past the checks or into the Wish List, and
# cannot make "stealsU+200B" sneak through as a different relation value.
INVISIBLE_RE = re.compile(
    "[\u200b-\u200f"   # ZWSP, ZWNJ, ZWJ, LRM, RLM
    "\u2060-\u2064"    # word joiner, invisible operators
    "\ufeff"           # zero-width no-break space / BOM
    "\u202a-\u202e"    # bidi embeddings/overrides (LRE..RLO)
    "\u2066-\u2069]"   # bidi isolates (LRI..PDI)
)


def _strip_invisible(obj):
    """Recursively remove invisible/bidi-control chars from every string
    (and dict key) in a JSON-like structure."""
    if isinstance(obj, str):
        return INVISIBLE_RE.sub("", obj)
    if isinstance(obj, list):
        return [_strip_invisible(x) for x in obj]
    if isinstance(obj, dict):
        return {(INVISIBLE_RE.sub("", k) if isinstance(k, str) else k): _strip_invisible(v)
                for k, v in obj.items()}
    return obj


class ValidationError(ValueError):
    """Raised when the candidate is rejected; carries a list of reasons."""

    def __init__(self, reasons):
        self.reasons = list(reasons)
        super().__init__("; ".join(self.reasons))


def _bad_pattern(pat):
    """Return a reason string if `pat` is not a safe relative glob, else None."""
    if not isinstance(pat, str) or not pat.strip():
        return "pattern must be a non-empty string"
    p = pat.strip()
    norm = p.replace("\\", "/")
    if ".." in norm.split("/"):
        return "pattern %r contains a '..' segment" % p
    if ".." in p:
        return "pattern %r contains '..'" % p
    if norm.startswith("/") or p.startswith("\\"):
        return "pattern %r is an absolute path" % p
    if p.startswith("~"):
        return "pattern %r starts with '~' (home-relative)" % p
    if DRIVE_RE.match(p):
        return "pattern %r has a drive letter (absolute)" % p
    if any(ord(c) < 32 for c in p):
        return "pattern %r contains control characters" % p
    return None


def validate_target(t, i):
    """Return a list of reason strings for target at index `i` (empty if OK)."""
    errs = []
    if not isinstance(t, dict):
        return ["target[%d] is not an object" % i]

    patterns = t.get("patterns")
    if not isinstance(patterns, list) or not patterns:
        errs.append("target[%d] needs a non-empty 'patterns' list" % i)
    else:
        for pat in patterns:
            reason = _bad_pattern(pat)
            if reason:
                errs.append("target[%d]: %s" % (i, reason))

    stealers = t.get("stealers")
    if not isinstance(stealers, list) or not stealers:
        errs.append("target[%d] needs a non-empty 'stealers' list" % i)
    else:
        for s in stealers:
            if not isinstance(s, str) or not STEALER_RE.match(s.strip()):
                errs.append("target[%d]: %r is not a sane stealer name" % (i, s))

    url = t.get("url")
    if not isinstance(url, str) or not url.strip():
        errs.append("target[%d] is missing a 'url'" % i)
    elif not url.strip().lower().startswith("https://"):
        errs.append("target[%d]: url %r must start with https://" % (i, url))

    source = t.get("source")
    if not isinstance(source, str) or not source.strip():
        errs.append("target[%d] is missing a 'source'" % i)

    relation = t.get("relation")
    if relation not in ("steals", "tampers"):
        errs.append("target[%d]: 'relation' must be 'steals' (file contents are "
                    "exfiltrated) or 'tampers' (malware writes to the file), got %r"
                    % (i, relation))

    return errs


def _existing_pairs(wish):
    pairs = set()
    for t in wish.get("targets", []):
        for pat, st in itertools.product(t.get("patterns", []), t.get("stealers", [])):
            pairs.add((pat.strip(), st.strip()))
    return pairs


def merge(candidate_path=DEFAULT_CANDIDATE, wish_path=DEFAULT_WISH_LIST, log=True):
    """Validate the candidate and merge it into the wish list.

    Returns {"added": [...entries...], "skipped_pairs": [(pat, stealer), ...],
    "new_pairs": [(pat, stealer), ...]}. Raises ValidationError on rejection.
    The candidate file is deleted only on success.
    """
    with open(candidate_path, encoding="utf-8") as f:
        candidate = json.load(f)

    # Harden: drop any hidden/bidi characters before anything looks at the data.
    candidate = _strip_invisible(candidate)

    if not isinstance(candidate, dict) or not isinstance(candidate.get("targets"), list):
        raise ValidationError(["candidate must be an object with a 'targets' list"])

    targets = candidate["targets"]
    errs = []
    for i, t in enumerate(targets):
        errs.extend(validate_target(t, i))
    if errs:
        raise ValidationError(errs)

    with open(wish_path, encoding="utf-8") as f:
        wish = json.load(f)
    wish.setdefault("targets", [])

    seen = _existing_pairs(wish)
    added, new_pairs, skipped_pairs = [], [], []

    for t in targets:
        pats = [p.strip() for p in t["patterns"]]
        stealers = [s.strip() for s in t["stealers"]]
        target_new = []
        for pat, st in itertools.product(pats, stealers):
            if (pat, st) in seen:
                skipped_pairs.append((pat, st))
            else:
                seen.add((pat, st))
                target_new.append((pat, st))
                new_pairs.append((pat, st))
        if not target_new:
            continue  # every pair already known: skip this entry entirely

        entry = {
            "patterns": pats,
            "stealers": stealers,
            "relation": t["relation"],
            "source": t["source"].strip(),
            "url": t["url"].strip(),
        }
        if isinstance(t.get("evidence"), str) and t["evidence"].strip():
            entry["evidence"] = t["evidence"].strip()
        wish["targets"].append(entry)
        added.append(entry)

        if log:
            for pat, st in target_new:
                emit_event.emit("scout", "intel", target=pat, stealer=st,
                                relation=entry["relation"], source=entry["source"],
                                url=entry["url"])

    if added:
        with open(wish_path, "w", encoding="utf-8") as f:
            json.dump(wish, f, indent=2, ensure_ascii=False)
            f.write("\n")

    # Success (including an all-duplicate no-op): clear the candidate.
    try:
        os.remove(candidate_path)
    except FileNotFoundError:
        pass

    return {"added": added, "new_pairs": new_pairs, "skipped_pairs": skipped_pairs}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidate", default=DEFAULT_CANDIDATE)
    ap.add_argument("--wish-list", default=DEFAULT_WISH_LIST)
    args = ap.parse_args()

    if not os.path.exists(args.candidate):
        print("scout_merge: no candidate file at %s; nothing to merge." % args.candidate)
        return 0

    try:
        result = merge(args.candidate, args.wish_list)
    except ValidationError as exc:
        print("scout_merge: REJECTED the candidate (%d reason(s)):" % len(exc.reasons),
              file=sys.stderr)
        for r in exc.reasons:
            print("  - %s" % r, file=sys.stderr)
        print("  Nothing was merged; the candidate was left in place for review.",
              file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print("scout_merge: REJECTED - candidate is not valid JSON (%s)." % exc,
              file=sys.stderr)
        return 1

    for pat, st in result["new_pairs"]:
        print("  + added: %s  <-  %s" % (pat, st))
    for pat, st in result["skipped_pairs"]:
        print("  = skipped (already known): %s  <-  %s" % (pat, st))
    print("scout_merge: merged %d new entry/entries, %d new pair(s), %d duplicate(s) skipped."
          % (len(result["added"]), len(result["new_pairs"]), len(result["skipped_pairs"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
