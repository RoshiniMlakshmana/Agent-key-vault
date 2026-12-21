"""emit_event.py - append one Night watch event to events.jsonl.

Import this from each agent:

    from emit_event import emit, mask
    emit("patrol", "finding", target=".env", key="OPENAI_API_KEY",
         masked=mask(raw_value), stealer="Nx-style attack")

Safety rule: an event must never carry a raw secret. emit() refuses any
string that looks like a key unless it is masked (starts with "..." - or the
legacy "…") or an
op:// reference, so a bug cannot leak a value into the dashboard log.
"""
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from krampus_secrets import find_secrets, mask  # noqa: E402

# Always log to <project root>\events.jsonl, resolved from this file's location,
# so the log never depends on the current working directory. (The old relative
# "events.jsonl" default silently wrote to wherever a script happened to run,
# which split events across stray files.) NIGHTWATCH_LOG only overrides where.
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _default_log_path():
    return os.environ.get("NIGHTWATCH_LOG") or os.path.join(_PROJECT_ROOT, "events.jsonl")


LOG_PATH = _default_log_path()

AGENTS = {"scout", "patrol", "locksmith", "watch", "scribe", "bandit", "gate", "you"}


class RawSecretError(ValueError):
    pass


def _check(obj, path="event"):
    if isinstance(obj, str):
        if obj.startswith(("...", "…")) or obj.startswith("op://"):
            return
        if find_secrets(obj, generic=True):
            raise RawSecretError(f"{path} looks like a raw secret; mask it before emitting")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _check(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _check(v, f"{path}[{i}]")


def emit(agent: str, type: str, **fields) -> dict:
    if agent not in AGENTS:
        raise ValueError(f"unknown agent {agent!r}; use one of {sorted(AGENTS)}")
    event = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "agent": agent,
        "type": type,
        **fields,
    }
    _check(event)
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")
    return event


__all__ = ["emit", "mask", "RawSecretError"]

if __name__ == "__main__":
    # A fake key, assembled from fragments so this file holds no key-shaped
    # literal (find_secrets scans the source text). The right way: mask() it to
    # a tail before it goes in an event.
    raw_value = "sk-" + "test-" + "0" * 24 + "4f2a"
    emit("patrol", "finding", target=".env", key="OPENAI_API_KEY",
         masked=mask(raw_value), stealer="Nx-style attack")
    try:
        # The wrong way: a raw value - _check must reject it.
        emit("patrol", "finding", target=".env", key="OPENAI_API_KEY",
             masked=raw_value)
    except RawSecretError as e:
        print("Blocked as expected:", e)
        sys.exit(0)
    print("ERROR: raw secret was not blocked")
    sys.exit(1)
