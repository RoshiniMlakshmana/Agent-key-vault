"""report.py - Scribe owl: read events.jsonl and print the round-up report.

The Scribe never opens a demo file and never handles a value. It reads only the
Night watch event log (events.jsonl) plus the Hacker Wish List (for stealer
attribution and the verified/unverified flag), and prints:

  * status - NAUGHTY if the latest bandit loot still had reachable key values,
    NICE if the latest loot is 0 (keys are vaulted);
  * keys grouped by the stealer that targets their file ("(unverified)" where
    Scout could not confirm the stealer<->file mapping);
  * a REPLACE list - every key that was plaintext while the bandit ran, so it
    must be rotated (vaulting does not undo the earlier exposure);
  * rogue MCP servers seen and whether they were removed;
  * alarms the Watch owl fired (process + file);
  * "values sent to a model by the owls: 0", backed by the PreToolUse secret
    guard and emit_event's _check (no raw secret can enter an event at all).

It emits one event of its own: emit("scribe","report",status=...,replace=[...],
values_to_model=0). Key *names*, masked tails and op:// refs only - never a value.

Run (logs to <project>\\events.jsonl by default; NIGHTWATCH_LOG overrides it):
    py krampus\\report.py
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import emit_event  # noqa: E402
import scan  # noqa: E402

WISH_LIST = os.path.join(HERE, "wish_list.json")
# Same absolute default as every other owl: <project root>\events.jsonl, with
# NIGHTWATCH_LOG as the only override (resolved in emit_event).
DEFAULT_LOG = emit_event.LOG_PATH


def load_events(path):
    """Parse events.jsonl into a list of dicts, skipping blank/garbled lines."""
    events = []
    if not os.path.exists(path):
        return events
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except ValueError:
                continue
    return events


def _int(v):
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _stealers_for_file(relpath, wish):
    labels = []
    for t in scan.match_targets(relpath or "", wish):
        for s in t.get("stealers", []):
            lab = scan._stealer_label(s, t)
            if lab not in labels:
                labels.append(lab)
    return labels


def build_report(events, wish):
    loots = [e for e in events if e.get("agent") == "bandit" and e.get("type") == "loot"]
    attacks = [e for e in events if e.get("agent") == "bandit" and e.get("type") == "attack"]
    locks = [e for e in events if e.get("agent") == "locksmith" and e.get("type") == "lock"]
    findings = [e for e in events if e.get("agent") == "patrol" and e.get("type") == "finding"]
    alarms = [e for e in events if e.get("agent") == "watch" and e.get("type") == "alarm"]

    latest = loots[-1] if loots else None
    ever_exposed = any(_int(e.get("values")) > 0 for e in loots)
    if latest is None:
        status = "UNKNOWN"
    elif _int(latest.get("values")) == 0:
        status = "NICE"
    else:
        status = "NAUGHTY"

    # Files that held plaintext keys while the bandit ran.
    exposed_files = {e.get("target") for e in attacks if _int(e.get("real_keys")) > 0}

    # Known (file, key) pairs from locks and patrol findings (not MCP findings).
    pairs, seen = [], set()
    for e in locks:
        if e.get("key"):
            fk = (e.get("target"), e.get("key"))
            if fk not in seen:
                seen.add(fk)
                pairs.append(fk)
    for e in findings:
        k = e.get("key", "")
        if k and not k.startswith("MCP:"):
            fk = (e.get("target"), k)
            if fk not in seen:
                seen.add(fk)
                pairs.append(fk)

    # Keys grouped by the stealer(s) that target their file.
    keys_by_stealer = {}
    for f, k in pairs:
        for lab in (_stealers_for_file(f, wish) or ["(unattributed)"]):
            keys_by_stealer.setdefault(lab, [])
            if k not in keys_by_stealer[lab]:
                keys_by_stealer[lab].append(k)

    # REPLACE: keys that were plaintext in an exposed file.
    replace = []
    for f, k in pairs:
        if f in exposed_files and k not in replace:
            replace.append(k)
    replace.sort()

    locked = []
    for e in locks:
        if e.get("key") and e.get("key") not in locked:
            locked.append(e.get("key"))

    # Rogue MCP servers: from patrol "MCP:<name>" findings and bandit injections.
    rogue = {}
    for e in findings:
        k = e.get("key", "")
        if k.startswith("MCP:"):
            rogue.setdefault(k[4:], False)
    for e in attacks:
        m = re.search(r"injected rogue MCP server '([^']+)'", e.get("msg", ""))
        if m:
            rogue.setdefault(m.group(1), False)
    rogue_mcp = [{"name": n, "removed": removed} for n, removed in rogue.items()]

    alarms_list = [{"process": e.get("process"), "file": e.get("target"),
                    "access": e.get("access")} for e in alarms]

    # Highest claimed exfiltration anywhere in the log - must be 0.
    values_to_model = max([0] + [_int(e.get("values_exfiltrated")) for e in loots])

    return {
        "status": status,
        "ever_exposed": ever_exposed,
        "latest_loot": ({"values": _int(latest.get("values")),
                         "tickets": _int(latest.get("tickets"))} if latest else None),
        "keys_by_stealer": keys_by_stealer,
        "replace": replace,
        "locked": locked,
        "rogue_mcp": rogue_mcp,
        "alarms": alarms_list,
        "values_to_model": values_to_model,
    }


def format_report(r):
    out = []
    out.append("=" * 60)
    out.append("KRAMPUS MODE - Night watch round-up (Scribe)")
    out.append("=" * 60)
    status = r["status"]
    tag = {"NICE": "NICE  - keys are vaulted",
           "NAUGHTY": "NAUGHTY - key values still reachable",
           "UNKNOWN": "UNKNOWN - no bandit run recorded"}.get(status, status)
    out.append("Status: %s" % tag)
    if r["latest_loot"] is not None:
        out.append("  latest attacker loot: %d real value(s) reachable, %d op:// ticket(s)"
                   % (r["latest_loot"]["values"], r["latest_loot"]["tickets"]))
    if r["ever_exposed"]:
        out.append("  (keys were plaintext during an attack at some point - see REPLACE)")

    out.append("")
    out.append("Keys by stealer that targets their file:")
    if r["keys_by_stealer"]:
        for stealer in sorted(r["keys_by_stealer"]):
            keys = ", ".join(sorted(r["keys_by_stealer"][stealer]))
            out.append("  - %s: %s" % (stealer, keys))
    else:
        out.append("  (no keys recorded)")

    out.append("")
    out.append("REPLACE (rotate these - they were exposed before vaulting):")
    if r["replace"]:
        for k in r["replace"]:
            out.append("  - %s" % k)
    else:
        out.append("  (none recorded)")

    out.append("")
    out.append("Rogue MCP servers:")
    if r["rogue_mcp"]:
        for s in r["rogue_mcp"]:
            state = "removed" if s["removed"] else "STILL PRESENT - remove manually"
            out.append("  - %s (%s)" % (s["name"], state))
    else:
        out.append("  (none recorded this run; run Patrol to enumerate)")

    out.append("")
    out.append("Alarms fired (Watch owl):")
    if r["alarms"]:
        for a in r["alarms"]:
            out.append("  - %s %s %s" % (a["process"], a["access"], a["file"]))
    else:
        out.append("  (none recorded this run; start watch.py in an admin shell)")

    out.append("")
    out.append("Values sent to a model by the owls: %d" % r["values_to_model"])
    out.append("  backed by the PreToolUse secret guard (.claude/hooks/guard_secrets.py)")
    out.append("  and emit_event._check / krampus_secrets.find_secrets - a raw secret")
    out.append("  cannot enter an event, a log line or a model prompt at all.")
    out.append("=" * 60)
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scribe owl: round-up report from events.jsonl.")
    ap.add_argument("--log", default=DEFAULT_LOG, help="path to events.jsonl")
    args = ap.parse_args(argv)

    wish = scan.load_json(WISH_LIST)
    events = load_events(args.log)
    report = build_report(events, wish)
    print(format_report(report))

    emit_event.emit("scribe", "report", status=report["status"],
                    replace=report["replace"], values_to_model=report["values_to_model"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
