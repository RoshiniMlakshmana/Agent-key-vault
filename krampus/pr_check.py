"""pr_check.py - Krampus PR gate (Project 5, stage 1).

Scans only the lines a pull request ADDS for plaintext secrets, tags each
finding with the stealer that targets that file (from wish_list.json),
checks that THREAT_MODEL.md was updated when risky files changed, and
fails the build if a key is found.

Never prints, annotates or logs a secret value: findings carry the key
name and a masked tail only.

Usage (CI):  python krampus/pr_check.py --base origin/main --pr 42
Usage (local): python krampus/pr_check.py --base main
"""
import argparse
import fnmatch
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from krampus_secrets import find_secrets, key_name_near, mask  # noqa: E402

try:
    from emit_event import emit  # noqa: E402
except Exception:  # dashboard logging is optional
    emit = None


def load_wish_list(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def match_any(path, patterns):
    return any(fnmatch.fnmatch(path, p) for p in patterns)


def stealers_for(path, wish):
    """Stealer names and sources for every wish-list target matching `path`.

    A stealer from a target with "verified": false is suffixed "(unverified)",
    exactly as scan._stealer_label does, so a PR finding is not read as confirmed
    intel when Scout found no credible report naming that stealer AND that file.
    """
    names, sources = [], []
    for t in wish.get("targets", []):
        if match_any(path, t["patterns"]):
            unverified = t.get("verified") is False
            for s in t["stealers"]:
                label = s + " (unverified)" if unverified else s
                if label not in names:
                    names.append(label)
            sources.append(t["source"])
    return names, sources


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def changed_files(base):
    out = git("diff", "--name-only", f"{base}...HEAD")
    return [l for l in out.splitlines() if l.strip()]


def added_lines(base):
    """Yield (path, line_no, text) for every added line in the PR diff."""
    diff = git("diff", "--unified=0", "--no-color", f"{base}...HEAD")
    path, line_no = None, 0
    for raw in diff.splitlines():
        if raw.startswith("+++ "):
            p = raw[4:]
            path = None if p == "/dev/null" else (p[2:] if p.startswith("b/") else p)
        elif raw.startswith("@@"):
            # @@ -a,b +c,d @@
            plus = raw.split("+", 1)[1].split(" ", 1)[0]
            line_no = int(plus.split(",")[0])
        elif raw.startswith("+") and not raw.startswith("+++") and path:
            yield path, line_no, raw[1:]
            line_no += 1


def scan(base, wish):
    findings = []
    for path, line_no, text in added_lines(base):
        stealers, sources = stealers_for(path, wish)
        generic = bool(stealers)  # only trust generic long tokens in targeted files
        for start, _end, raw in find_secrets(text, generic=generic):
            findings.append({
                "file": path,
                "line": line_no,
                "key": key_name_near(text, start),
                "masked": mask(raw),
                "stealers": stealers,
                "source": ", ".join(sorted(set(sources))),
            })
    return findings


def threat_model_status(files, wish, tm_path):
    risky = [f for f in files if match_any(f, wish.get("risky_paths", []))]
    if not risky:
        return "not_needed", risky
    return ("updated" if tm_path in files else "missing"), risky


def gh_escape(s):
    return str(s).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.environ.get("KRAMPUS_BASE", "origin/main"))
    ap.add_argument("--pr", type=int, default=0)
    ap.add_argument("--title", default=os.environ.get("PR_TITLE", ""))
    ap.add_argument("--wish-list", default=os.path.join(HERE, "wish_list.json"))
    ap.add_argument("--threat-model", default="THREAT_MODEL.md")
    ap.add_argument("--threat-model-mode", default=os.environ.get("THREAT_MODEL_MODE", "advisory"),
                    choices=["advisory", "required"])
    args = ap.parse_args()

    wish = load_wish_list(args.wish_list)
    files = changed_files(args.base)
    findings = scan(args.base, wish)
    tm_status, risky = threat_model_status(files, wish, args.threat_model)

    log = (lambda *a, **k: emit(*a, **k)) if (emit and os.environ.get("NIGHTWATCH_LOG")) else (lambda *a, **k: None)
    log("gate", "pr_open", pr=args.pr, title=args.title, files=len(files))

    for f in findings:
        who = ", ".join(f["stealers"]) or "no named stealer"
        msg = f"Plaintext secret {f['key']} ({f['masked']}) added. Wanted by: {who}. Move it to 1Password and rotate it: it is now in this branch's history."
        print(f"::error file={f['file']},line={f['line']},title=Krampus PR gate::{gh_escape(msg)}")
        log("gate", "pr_finding", pr=args.pr, target=f["file"], key=f["key"], masked=f["masked"],
            stealer=f["stealers"][0] if f["stealers"] else "", source=f["source"])

    if tm_status == "missing":
        level = "error" if args.threat_model_mode == "required" else "warning"
        print(f"::{level} title=Threat model::{gh_escape('Risky files changed (' + ', '.join(risky[:5]) + ') but ' + args.threat_model + ' was not updated in this PR.')}")
    log("gate", "threat_model", pr=args.pr, status=tm_status, files=risky[:5])

    blocked = bool(findings) or (tm_status == "missing" and args.threat_model_mode == "required")
    reason = (f"{len(findings)} plaintext key(s)" if findings else "threat model not updated") if blocked else ""
    log("gate", "pr_block" if blocked else "pr_pass", pr=args.pr, reason=reason)

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    lines = [f"## Krampus PR gate: {'BLOCKED' if blocked else 'passed'}", ""]
    if findings:
        lines += ["| File | Line | Key | Masked | Wanted by |", "|---|---|---|---|---|"]
        lines += [f"| `{f['file']}` | {f['line']} | `{f['key']}` | `{f['masked']}` | {', '.join(f['stealers']) or '-'} |" for f in findings]
        lines += ["", "Move each key into 1Password (op:// reference) and **rotate it**: pushing it put the value in git history."]
    lines += ["", f"Threat model: **{tm_status.replace('_', ' ')}**" + (f" (risky files: {', '.join('`'+r+'`' for r in risky[:5])})" if risky else "")]
    text = "\n".join(lines) + "\n"
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text)

    sys.exit(1 if blocked else 0)


if __name__ == "__main__":
    main()
