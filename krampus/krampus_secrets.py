"""krampus_secrets.py - shared secret detection and masking for Krampus Mode.

Used by emit_event.py, pr_check.py and ai_review.py so every part of the
system agrees on what a raw secret looks like and how to hide it.
"""
import re

# Known key shapes. Each is specific enough to use on any file.
KNOWN_PATTERNS = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}"),
    re.compile(r"xai-[A-Za-z0-9]{20,}"),
    re.compile(r"xox[abprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}"),
    re.compile(r"lin_api_[A-Za-z0-9]{20,}"),
    re.compile(r"ntn_[A-Za-z0-9]{20,}"),
]

# Generic long token: only trusted inside files a stealer targets
# (config files), where long opaque strings are almost always keys.
# It deliberately keeps "=" only as optional TRAILING base64 padding, never as
# an interior character, and excludes ":" entirely - so a generic match covers a
# padded value whole ("<b64>==") but can never span an assignment like
# NAME=value or "NAME": "value" (the 32+ run before any "=" can't start at a
# short NAME). Allowing "=" freely once let it swallow "OPENAI_API_KEY=sk-..."
# whole, so the Locksmith replaced the variable name too.
GENERIC_PATTERN = re.compile(r"[A-Za-z0-9_\-+/]{32,}={0,2}")

# KEY_NAME = value / "KEY_NAME": "value"
ASSIGN = re.compile(r"""["']?([A-Za-z][A-Za-z0-9_]{2,})["']?\s*[:=]\s*["']?([^"'\s,}]+)""")

SAFE_PREFIXES = ("op://", "${", "$(", "<", "your_", "YOUR_", "changeme", "xxx", "...", "…")


def is_safe_value(value: str) -> bool:
    v = value.strip().strip("\"'")
    return (not v) or v.startswith(SAFE_PREFIXES)


def _overlaps(a, b):
    return not (a[1] <= b[0] or a[0] >= b[1])


def find_secrets(text: str, generic: bool = False):
    """Return [(start, end, raw)] for secret-looking spans in text.

    Known key shapes always win over the generic long-token match: a generic
    hit that overlaps a known hit is dropped, so "sk-..." (known) is preferred
    over a looser generic span covering the same text.
    """
    known = []
    for pat in KNOWN_PATTERNS:
        for m in pat.finditer(text):
            raw = m.group(0)
            if is_safe_value(raw) or raw.startswith("op://"):
                continue
            known.append((m.start(), m.end(), raw))

    generic_hits = []
    if generic:
        for m in GENERIC_PATTERN.finditer(text):
            raw = m.group(0)
            if is_safe_value(raw) or raw.startswith("op://"):
                continue
            # Skip a generic match that is only a path or identifier with no digits.
            if not re.search(r"\d", raw) or ("/" in raw and raw.count("/") > 2):
                continue
            # Prefer a known match over a generic one when they overlap.
            if any(_overlaps(m.span(), (k[0], k[1])) for k in known):
                continue
            generic_hits.append((m.start(), m.end(), raw))

    hits = sorted(known + generic_hits)
    merged = []
    for h in hits:
        if merged and h[0] < merged[-1][1]:
            continue
        merged.append(h)
    return merged


def mask(value: str, keep: int = 4) -> str:
    # ASCII "..." (not the Unicode ellipsis "…"), so masked tails print cleanly
    # on a Windows console (cp1252/cp437) instead of raising UnicodeEncodeError
    # or showing mojibake. is_safe_value() and emit_event._check still accept the
    # legacy "…" prefix too, so older stored events stay valid.
    value = value or ""
    return "..." + value[-keep:] if len(value) > keep else "..."


def redact_text(text: str, generic: bool = True) -> str:
    """Replace every secret-looking span with [REDACTED ...tail]."""
    out, last = [], 0
    for start, end, raw in find_secrets(text, generic=generic):
        out.append(text[last:start])
        out.append(f"[REDACTED {mask(raw)}]")
        last = end
    out.append(text[last:])
    return "".join(out)


def key_name_near(line: str, start: int) -> str:
    """Best guess at the variable name holding the secret on this line."""
    best = None
    for m in ASSIGN.finditer(line):
        if m.start() <= start:
            best = m.group(1)
    return best or "UNNAMED_SECRET"
