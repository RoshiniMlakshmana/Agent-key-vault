"""watch.py - Watch owl: sound the alarm when an unknown process touches a
guarded file. RUN IN AN ADMIN PowerShell (reading the Security log needs admin).

What it does:
  * polls the Windows Security log for Event 4663 (object access) on the demo
    files the Hacker Wish List protects, via PowerShell `Get-WinEvent`;
  * correlates each 4663 with the Event 4688 (process creation) for the same
    PID to recover the *command line* that touched the file - so the allow
    decision is "which script ran", not just "which .exe". This closes the gap
    where any python.exe read looked trusted: a stealer that shells out to
    python.exe to read your keys no longer blends in;
  * for a "steals" file: a READ is allowed ONLY if the 4688 command line runs
    one of the Krampus owl scripts (scan.py / move_secret.py / reset_demo.py /
    make_demo_home.py) at its PINNED absolute path. The script argument on the
    command line is resolved (relative to the project root) and must match an
    absolute path in krampus/trusted_scripts.json - so a stealer's own
    C:\\evil\\scan.py, or a look-alike anywhere else, is NOT an owl. Run
    `py krampus/pin_scripts.py` first; until the scripts are pinned, every read
    alarms. Anything that is not an owl alarms, and the (redacted, truncated)
    command line rides along. No 4688 for the PID -> alarm as "unknown (no 4688)"
    - fail toward alarming;
  * for a "tampers" file (AI/MCP config): alarms on ANY WRITE. The Locksmith's
    own writes are suppressed by the pause flag (below);
  * emits one Night watch event per alarm:
        emit("watch","alarm",target=<relpath>,process=<exe>,access="read"|"write",cmdline=<redacted>)
    and NEVER logs file contents. The command line is run through
    krampus_secrets.redact_text and capped at 200 chars, so a secret that an
    attacker put on the command line cannot leak into the dashboard either.

Pause flag: while krampus/.watch_pause exists, no alarm is raised, so the
Locksmith's own --apply access does not trip it. Toggle it with:
    py krampus/watch.py --pause      (create the flag)
    py krampus/watch.py --resume     (remove the flag)

SACL + 4688 auditing must be enabled first (run krampus/watch_setup.ps1 as admin).

Usage (admin PowerShell):
    py krampus/watch.py                 # poll forever
    py krampus/watch.py --once          # one poll pass, then exit
"""
import argparse
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from krampus_home import krampus_home  # noqa: E402
import emit_event  # noqa: E402
import krampus_secrets  # noqa: E402
import scan  # noqa: E402

WISH_LIST = os.path.join(HERE, "wish_list.json")
ALLOWLIST = os.path.join(HERE, "watch_allowlist.json")
TRUSTED_SCRIPTS = os.path.join(HERE, "trusted_scripts.json")
PAUSE_FLAG = os.path.join(HERE, ".watch_pause")

# The only command lines allowed to READ a guarded "steals" file: ones that run
# one of these owl scripts at its PINNED absolute path (see allowed_script_paths).
OWL_SCRIPTS_DEFAULT = ("scan.py", "move_secret.py", "reset_demo.py", "make_demo_home.py")
CMDLINE_MAX = 200

# Windows %%-codes seen in 4663 AccessList, and AccessMask bits.
READ_CODES = ("%%4416",)             # ReadData / ListDirectory
WRITE_CODES = ("%%4417", "%%4418")   # WriteData/AddFile, AppendData/AddSubdirectory
READ_BITS = 0x1                      # FILE_READ_DATA
WRITE_BITS = 0x2 | 0x4              # FILE_WRITE_DATA | FILE_APPEND_DATA


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _event_data(xml_text):
    """Return (event_id, {Data Name: text}) for a Windows event XML."""
    root = ET.fromstring(xml_text)
    event_id, data = None, {}
    for el in root.iter():
        name = _local(el.tag)
        if name == "EventID":
            event_id = (el.text or "").strip()
        elif name == "Data":
            key = el.get("Name")
            if key:
                data[key] = (el.text or "").strip()
    return event_id, data


def parse_4663(xml_text):
    """Parse a Security 4663 (object access) event, or None if not 4663."""
    event_id, data = _event_data(xml_text)
    if event_id != "4663":
        return None
    return {
        "object_name": data.get("ObjectName", ""),
        "process_name": data.get("ProcessName", ""),
        "process_id": data.get("ProcessId", ""),
        "access_mask": data.get("AccessMask", ""),
        "access_list": data.get("AccessList", ""),
        "accesses": _accesses(data.get("AccessList", ""), data.get("AccessMask", "")),
    }


def parse_4688(xml_text):
    """Parse a Security 4688 (process creation) event, or None if not 4688.

    NewProcessId is the PID a later 4663 reports as ProcessId; CommandLine is
    present only when command-line auditing is on (watch_setup.ps1 enables it).
    """
    event_id, data = _event_data(xml_text)
    if event_id != "4688":
        return None
    return {
        "new_process_id": data.get("NewProcessId", ""),
        "new_process_name": data.get("NewProcessName", ""),
        "command_line": data.get("CommandLine", ""),
    }


def _accesses(access_list, access_mask):
    acc = set()
    al = access_list or ""
    if any(code in al for code in READ_CODES):
        acc.add("read")
    if any(code in al for code in WRITE_CODES):
        acc.add("write")
    try:
        mask = int((access_mask or "0").strip(), 16)
    except ValueError:
        mask = 0
    if mask & READ_BITS:
        acc.add("read")
    if mask & WRITE_BITS:
        acc.add("write")
    return acc


def _relpath_in_home(path, home):
    """Return the path relative to home (forward slashes), or None if outside."""
    if not path:
        return None
    try:
        np = os.path.normcase(os.path.abspath(path))
        nh = os.path.normcase(os.path.abspath(home))
    except (OSError, ValueError):
        return None
    if np == nh:
        return "."
    if np.startswith(nh + os.sep):
        return os.path.relpath(np, nh).replace("\\", "/")
    return None


def classify_relations(object_name, wish, home):
    """The set of wish-list relations ('steals'/'tampers') for this file."""
    rel = set()
    relpath = _relpath_in_home(object_name, home)
    if relpath is None:
        return rel  # outside demo_home - never watched
    for t in scan.match_targets(relpath, wish):
        if t.get("relation"):
            rel.add(t["relation"])
    return rel


def _exe(process_name):
    return os.path.basename((process_name or "").replace("\\", "/")).lower()


def _norm_pid(pid):
    """Normalize a PID string ('0x1a2b' or '6699') to an int key, else the string."""
    s = (pid or "").strip()
    if not s:
        return None
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return s


def _redact_cmdline(cmd):
    """Mask any secret-looking token in the command line, then cap its length.

    An attacker may put a secret on the command line (e.g. a bearer token); we
    never let that reach the log. redact_text replaces secret spans with
    [REDACTED ...tail]; then truncate to CMDLINE_MAX chars.
    """
    red = krampus_secrets.redact_text(cmd or "", generic=True)
    if len(red) > CMDLINE_MAX:
        red = red[:CMDLINE_MAX] + "…"
    return red


def _cmdline_tokens(cmdline):
    """Quote-aware split of a Windows command line into tokens."""
    return [t.strip("\"'") for t in re.findall(r'"[^"]*"|\'[^\']*\'|\S+', cmdline or "")]


def _resolve_script(tok, root):
    """Normcased absolute form of a script token (relative -> under root)."""
    t = (tok or "").strip("\"'")
    if not t:
        return None
    if not os.path.isabs(t):
        t = os.path.join(root, t)
    try:
        return os.path.normcase(os.path.abspath(t))
    except (OSError, ValueError):
        return None


def runs_owl_script(cmdline, allowed_paths, root=PROJECT_ROOT):
    """True if the command line runs a pinned owl script by its absolute path.

    Each .py argument is resolved (a relative path against the project root, the
    form Krampus uses: `krampus\\scan.py`) and must match one of allowed_paths -
    the PINNED absolute paths from trusted_scripts.json. A scan.py anywhere else
    resolves to a different absolute path and is not an owl.
    """
    if not cmdline or not allowed_paths:
        return False
    for tok in _cmdline_tokens(cmdline):
        if not tok.lower().endswith(".py"):
            continue
        ap = _resolve_script(tok, root)
        if ap and ap in allowed_paths:
            return True
    return False


def _read_alarm(relpath, exe, cmd, allowed_paths, root=PROJECT_ROOT):
    """Decide a READ of a steals file: None if allowed, else an alarm dict."""
    if cmd is None:
        # No 4688 seen for this PID - we cannot prove it is an owl. Alarm.
        return {"target": relpath, "process": "unknown (no 4688)",
                "access": "read", "cmdline": ""}
    if runs_owl_script(cmd, allowed_paths, root):
        return None  # a pinned Krampus owl script read it - allowed
    return {"target": relpath, "process": exe, "access": "read",
            "cmdline": _redact_cmdline(cmd)}


def decide_alarms(event, wish, home, cmdlines, allowed_paths, paused=False,
                  root=PROJECT_ROOT):
    """Return a list of alarm dicts for one 4663 event (empty if no alarm).

    cmdlines: {normalized PID -> command line} built from recent 4688 events.
    allowed_paths: normcased absolute paths of the pinned owl scripts allowed to
    read a steals file (from allowed_script_paths()).
    """
    if paused:
        return []
    relations = classify_relations(event.get("object_name", ""), wish, home)
    if not relations:
        return []
    relpath = _relpath_in_home(event["object_name"], home)
    exe = _exe(event.get("process_name", ""))
    accesses = event.get("accesses") or set()
    cmd = cmdlines.get(_norm_pid(event.get("process_id", "")))  # None if no 4688
    alarms = []
    # "steals": a read is allowed only if a pinned Krampus owl script ran it.
    if "steals" in relations and "read" in accesses:
        a = _read_alarm(relpath, exe, cmd, allowed_paths, root)
        if a:
            alarms.append(a)
    # "tampers": any write is suspect (the Locksmith's writes run under the
    # pause flag, which already returned []); e.g. a SANDWORM_MODE injection.
    if "tampers" in relations and "write" in accesses:
        alarms.append({"target": relpath, "process": exe, "access": "write",
                       "cmdline": _redact_cmdline(cmd) if cmd else ""})
    return alarms


def load_allowed_scripts(path=ALLOWLIST):
    try:
        data = scan.load_json(path)
    except FileNotFoundError:
        return list(OWL_SCRIPTS_DEFAULT)
    scripts = data.get("allowed_scripts")
    if not scripts:
        return list(OWL_SCRIPTS_DEFAULT)
    return [str(s).strip() for s in scripts]


def load_pinned_paths(path=TRUSTED_SCRIPTS):
    """{absolute path: sha256} from trusted_scripts.json, or {} if unpinned."""
    try:
        data = scan.load_json(path)
    except FileNotFoundError:
        return {}
    scripts = data.get("scripts")
    return scripts if isinstance(scripts, dict) else {}


def allowed_script_paths(allowlist=ALLOWLIST, trusted=TRUSTED_SCRIPTS):
    """Normcased absolute paths of the PINNED owl scripts allowed to read a
    steals file - the pinned paths whose basename is in watch_allowlist.json.

    Empty when nothing is pinned yet (then every read alarms - fail safe). Uses
    the same trusted_scripts.json the guard pins, so the Watch owl and the guard
    agree on exactly which files count as owls.
    """
    names = set(load_allowed_scripts(allowlist))
    allowed = set()
    for p in load_pinned_paths(trusted):
        if os.path.basename(p) in names:
            try:
                allowed.add(os.path.normcase(os.path.abspath(p)))
            except (OSError, ValueError):
                continue
    return allowed


def is_paused():
    return os.path.exists(PAUSE_FLAG)


# ----------------------------------------------------- Security-log polling ---

def _fetch_events_xml(event_id, start_iso=None):
    """Best-effort: return a list of event XML strings for one Security event id.

    Shells out to PowerShell Get-WinEvent; needs an elevated session.
    """
    start = ""
    if start_iso:
        start = ";StartTime=[datetime]'%s'" % start_iso
    ps = ("Get-WinEvent -FilterHashtable @{LogName='Security';Id=%s%s} "
          "-ErrorAction SilentlyContinue | ForEach-Object { $_.ToXml() }" % (event_id, start))
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return []
    out = r.stdout or ""
    events, buf = [], []
    for line in out.splitlines():
        buf.append(line)
        if "</Event>" in line:
            events.append("\n".join(buf))
            buf = []
    return events


def _fetch_4663_xml(start_iso=None):
    return _fetch_events_xml(4663, start_iso)


def _fetch_4688_xml(start_iso=None):
    return _fetch_events_xml(4688, start_iso)


def _probe_says_readable(text):
    """Interpret the Security-log probe output: readable or access-denied.

    Readable: an explicit 'OK', or an empty-log error ("No events were found" -
    the log is accessible, just has no matching rows). Anything else (an
    unauthorized / access-denied error, or no output at all) means not readable.
    """
    t = (text or "").strip()
    low = t.lower()
    if t.startswith("OK"):
        return True
    if "no events were found" in low:
        return True
    return False


def security_log_readable():
    """True if this (elevated) session can read the Windows Security log."""
    ps = ("try { $null = Get-WinEvent -LogName Security -MaxEvents 1 "
          "-ErrorAction Stop; 'OK' } catch { 'ERR: ' + $_.Exception.Message }")
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return _probe_says_readable((r.stdout or "") + "\n" + (r.stderr or ""))


def refresh_cmdlines(cmdlines):
    """Update the PID -> command-line map from recent 4688 events."""
    for xml_text in _fetch_4688_xml():
        try:
            p = parse_4688(xml_text)
        except ET.ParseError:
            continue
        if p and p["new_process_id"]:
            cmdlines[_norm_pid(p["new_process_id"])] = p["command_line"]
    return cmdlines


def poll_once(wish, home, cmdlines, allowed_paths, seen):
    raised = 0
    paused = is_paused()
    refresh_cmdlines(cmdlines)  # learn PIDs -> command lines first
    for xml_text in _fetch_4663_xml():
        try:
            event = parse_4663(xml_text)
        except ET.ParseError:
            continue
        if not event:
            continue
        key = (event["object_name"], event["process_id"], event["access_list"], event["access_mask"])
        if key in seen:
            continue
        seen.add(key)
        for alarm in decide_alarms(event, wish, home, cmdlines, allowed_paths, paused=paused):
            emit_event.emit("watch", "alarm", **alarm)
            raised += 1
            extra = (" [%s]" % alarm["cmdline"]) if alarm.get("cmdline") else ""
            print("ALARM: %s %s on %s%s" % (alarm["process"], alarm["access"], alarm["target"], extra))
    return raised


def main(argv=None):
    ap = argparse.ArgumentParser(description="Watch owl: alarm on unknown access to guarded files.")
    ap.add_argument("--once", action="store_true", help="poll once and exit")
    ap.add_argument("--interval", type=float, default=5.0, help="seconds between polls")
    ap.add_argument("--pause", action="store_true", help="create the pause flag and exit")
    ap.add_argument("--resume", action="store_true", help="remove the pause flag and exit")
    args = ap.parse_args(argv)

    if args.pause:
        open(PAUSE_FLAG, "w").close()
        print("Watch paused (flag: %s)" % PAUSE_FLAG)
        return 0
    if args.resume:
        try:
            os.remove(PAUSE_FLAG)
        except FileNotFoundError:
            pass
        print("Watch resumed (flag removed)")
        return 0

    if not security_log_readable():
        sys.stderr.write(
            "ERROR: cannot read the Windows Security log - the Watch owl would "
            "silently see nothing.\n"
            "Reading Security 4663 events requires an elevated session. Close "
            "this window, right-click\nPowerShell and choose 'Run as "
            "administrator', then re-run:  py krampus\\watch.py\n"
            "(First-time setup also needs the admin script: "
            "powershell -ExecutionPolicy Bypass -File krampus\\watch_setup.ps1)\n")
        return 1

    home = krampus_home()
    wish = scan.load_json(WISH_LIST)
    allowed_paths = allowed_script_paths()
    if not allowed_paths:
        sys.stderr.write(
            "WARNING: no pinned owl scripts (krampus/trusted_scripts.json missing "
            "or empty). Every read of a guarded file will alarm until you run:  "
            "py krampus\\pin_scripts.py\n")
    seen = set()
    cmdlines = {}
    print("Watch owl polling Security log 4663/4688 for files under %s (Ctrl-C to stop)." % home)
    while True:
        poll_once(wish, home, cmdlines, allowed_paths, seen)
        if args.once:
            return 0
        time.sleep(max(1.0, args.interval))


if __name__ == "__main__":
    sys.exit(main())
