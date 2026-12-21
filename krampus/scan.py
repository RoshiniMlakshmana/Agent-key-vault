"""scan.py - Patrol owl: look for trouble inside the demo victim home.

Patrol walks ONLY the files under KRAMPUS_HOME (via krampus_home(), which
refuses any path outside the project), matches each file against the Hacker
Wish List, and reports two kinds of trouble - never a raw secret value:

  * relation "steals"  -> plaintext keys (krampus_secrets.find_secrets). Each
    finding carries the key name, a masked tail (last 4 chars), and the
    stealer(s)/actor/source that want that file.
  * relation "tampers" -> for AI-config / MCP files, every MCP server entry
    (name + command); any server whose name is not in krampus/mcp_allowlist.json
    is flagged "unknown MCP server", because that is what SANDWORM_MODE injects.
    Keys found in these files are reported too.

It emits one Night watch "finding" event per key and per unknown server, and
prints the findings as JSON. It is a report, not a gate: it always exits 0.

Usage:  py krampus/scan.py
"""
import fnmatch
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from krampus_secrets import find_secrets, key_name_near, mask  # noqa: E402
from krampus_home import krampus_home  # noqa: E402
import emit_event  # noqa: E402

WISH_LIST = os.path.join(HERE, "wish_list.json")
ALLOWLIST = os.path.join(HERE, "mcp_allowlist.json")


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def allowed_servers(allowlist_path=ALLOWLIST):
    try:
        data = load_json(allowlist_path)
    except FileNotFoundError:
        return set()
    return {str(n).strip().lower() for n in data.get("allowed", [])}


def _relpath(base, path):
    return os.path.relpath(path, base).replace("\\", "/")


def match_targets(relpath, wish):
    """Every wish-list target whose patterns match this relative path."""
    out = []
    for t in wish.get("targets", []):
        for pat in t.get("patterns", []):
            p = pat.replace("\\", "/")
            if fnmatch.fnmatch(relpath, p) or fnmatch.fnmatch(os.path.basename(relpath), p):
                out.append(t)
                break
    return out


def _stealer_label(name, target):
    """Stealer name, suffixed "(unverified)" when its target is not verified.

    A target carries "verified": false when Scout could find no credible report
    naming that stealer AND that file. We keep the entry (the mapping may still
    be a real risk) but mark it so the finding is not read as confirmed intel.
    """
    return name + " (unverified)" if target.get("verified") is False else name


def _agg(targets):
    """Union the stealers/actor/source across a set of matching targets."""
    stealers, sources, actor = [], [], ""
    for t in targets:
        for s in t.get("stealers", []):
            label = _stealer_label(s, t)
            if label not in stealers:
                stealers.append(label)
        if t.get("source") and t["source"] not in sources:
            sources.append(t["source"])
        if t.get("actor") and not actor:
            actor = t["actor"]
    return stealers, actor, ", ".join(sources)


def _model_name_map(text):
    """Map a secret value -> "<provider>.<field>" for keys inside model entries.

    Config files like Continue's config.json hold keys under a generic field
    name ("apiKey"), so key_name_near would call every one of them "apiKey".
    Here we read the structure and name each by the model's provider (or title),
    e.g. "mistral.apiKey", so findings are distinct and readable.
    """
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return {}
    if not isinstance(data, dict) or not isinstance(data.get("models"), list):
        return {}
    out = {}
    for m in data["models"]:
        if not isinstance(m, dict):
            continue
        label = str(m.get("provider") or m.get("title") or "model").strip()
        label = re.sub(r"\s+", "-", label.lower()) or "model"
        for field, val in m.items():
            if isinstance(val, str) and find_secrets(val, generic=True):
                out[val] = "%s.%s" % (label, field)
    return out


def _mcp_servers(text):
    """Return [(name, command_string)] for MCP servers declared in `text`.

    Returns [] when the file is not JSON or declares no mcpServers block.
    """
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return []
    out = []
    for name, spec in servers.items():
        cmd = ""
        if isinstance(spec, dict):
            parts = [str(spec.get("command", ""))]
            args = spec.get("args")
            if isinstance(args, list):
                parts += [str(a) for a in args]
            cmd = " ".join(p for p in parts if p).strip()
        out.append((str(name), cmd))
    return out


def scan_file(relpath, text, targets, allowed):
    """Return (findings, events) for one file already matched to `targets`."""
    steals = [t for t in targets if t.get("relation") == "steals"]
    tampers = [t for t in targets if t.get("relation") == "tampers"]
    findings, events = [], []

    # --- keys -------------------------------------------------------------
    # Keys in a guarded file are a "steals" concern; if only "tampers" targets
    # match, still report them, attributed to those.
    key_targets = steals or tampers
    if key_targets:
        kstealers, kactor, ksource = _agg(key_targets)
        relation = "steals" if steals else "tampers"
        name_map = _model_name_map(text)
        for lineno, line in enumerate(text.splitlines(), 1):
            for start, _end, raw in find_secrets(line, generic=True):
                key = name_map.get(raw) or key_name_near(line, start)
                findings.append({
                    "type": "key",
                    "file": relpath,
                    "line": lineno,
                    "key": key,
                    "masked": mask(raw),
                    "relation": relation,
                    "stealers": kstealers,
                    "actor": kactor,
                    "source": ksource,
                })
                events.append(dict(target=relpath, key=key, masked=mask(raw),
                                   stealer=", ".join(kstealers)))

    # --- MCP servers (tampers targets only) -------------------------------
    if tampers:
        tstealers, tactor, tsource = _agg(tampers)
        for name, cmd in _mcp_servers(text):
            unknown = name.strip().lower() not in allowed
            findings.append({
                "type": "mcp",
                "file": relpath,
                "server": name,
                "command": cmd,
                "status": "unknown" if unknown else "known",
                "relation": "tampers",
                "stealers": tstealers,
                "actor": tactor,
                "source": tsource,
            })
            if unknown:
                events.append(dict(target=relpath, key="MCP:" + name, masked="",
                                   stealer=", ".join(tstealers)))
    return findings, events


def run_scan(base, wish, allowed, log=True):
    """Walk `base`, scan every wish-list-matched file, return all findings."""
    findings = []
    for root, _dirs, files in os.walk(base):
        for fn in files:
            path = os.path.join(root, fn)
            relpath = _relpath(base, path)
            targets = match_targets(relpath, wish)
            if not targets:
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            f, events = scan_file(relpath, text, targets, allowed)
            findings.extend(f)
            if log:
                for ev in events:
                    emit_event.emit("patrol", "finding", **ev)
    return findings


def main():
    base = krampus_home()  # refuses anything outside the project folder
    if not os.path.isdir(base):
        print(json.dumps({"base": str(base), "error": "KRAMPUS_HOME does not exist; "
                          "run: py krampus/make_demo_home.py", "findings": []}, indent=2))
        return 0
    wish = load_json(WISH_LIST)
    allowed = allowed_servers()
    findings = run_scan(base, wish, allowed, log=True)
    print(json.dumps({
        "base": str(base),
        "counts": {
            "keys": sum(1 for f in findings if f["type"] == "key"),
            "mcp_servers": sum(1 for f in findings if f["type"] == "mcp"),
            "unknown_mcp_servers": sum(1 for f in findings
                                       if f["type"] == "mcp" and f["status"] == "unknown"),
        },
        "findings": findings,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
