"""test_scout_merge.py - prove the Scout -> Wish List gate is strict and safe.

Run: py -m unittest krampus/test_scout_merge.py
No real secrets appear here; these are threat-intel entries, not keys.
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import emit_event  # noqa: E402
import scout_merge  # noqa: E402

BASE_WISH = {
    "_note": "test wish list",
    "targets": [
        {"patterns": ["*.cursor/mcp.json"], "stealers": ["CallbackBeaver"],
         "source": "Gen Digital, Sep 2026"},
    ],
    "risky_paths": ["*mcp.json"],
}


class ScoutMergeTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        d = self.dir.name
        self.wish = os.path.join(d, "wish_list.json")
        self.cand = os.path.join(d, "wish_list.candidate.json")
        self.log = os.path.join(d, "events.jsonl")
        self._write(self.wish, BASE_WISH)
        # Point emit's log at a throwaway file so events don't touch the repo.
        self._saved_log = emit_event.LOG_PATH
        emit_event.LOG_PATH = self.log
        self.addCleanup(setattr, emit_event, "LOG_PATH", self._saved_log)

    def _write(self, path, obj):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f)

    def _read(self, path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def _candidate(self, **over):
        t = {
            "patterns": ["*.codex/config.toml"],
            "stealers": ["Djinn"],
            "relation": "steals",
            "source": "Gen Digital, Sep 2026",
            "url": "https://example.com/report",
            "evidence": "The stealer reads Codex CLI config files for API keys.",
        }
        t.update(over)
        return {"targets": [t]}

    # 1. A valid candidate is merged, an event is emitted, candidate is deleted.
    def test_valid_merge(self):
        self._write(self.cand, self._candidate())
        result = scout_merge.merge(self.cand, self.wish)

        self.assertEqual(len(result["added"]), 1)
        self.assertIn(("*.codex/config.toml", "Djinn"), result["new_pairs"])

        wish = self._read(self.wish)
        pats = [p for t in wish["targets"] for p in t["patterns"]]
        self.assertIn("*.codex/config.toml", pats)

        # Pre-existing entries are preserved.
        self.assertIn("*.cursor/mcp.json", pats)

        # One "intel" event was emitted for the new pair.
        with open(self.log, encoding="utf-8") as f:
            events = [json.loads(l) for l in f if l.strip()]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["agent"], "scout")
        self.assertEqual(events[0]["type"], "intel")
        self.assertEqual(events[0]["target"], "*.codex/config.toml")
        self.assertEqual(events[0]["stealer"], "Djinn")
        self.assertEqual(events[0]["relation"], "steals")

        # The merged entry records the relation.
        added = [t for t in wish["targets"] if t.get("url")]
        self.assertEqual(added[0]["relation"], "steals")

        # Candidate is cleared on success.
        self.assertFalse(os.path.exists(self.cand))

    # 2. A target missing its url is rejected; nothing is written.
    def test_missing_url_rejected(self):
        c = self._candidate()
        del c["targets"][0]["url"]
        self._write(self.cand, c)

        with self.assertRaises(scout_merge.ValidationError) as ctx:
            scout_merge.merge(self.cand, self.wish)
        self.assertTrue(any("url" in r for r in ctx.exception.reasons))

        # Wish list untouched, candidate kept for review, no events written.
        self.assertEqual(self._read(self.wish), BASE_WISH)
        self.assertTrue(os.path.exists(self.cand))
        self.assertFalse(os.path.exists(self.log))

    # 2b. A non-https url is rejected too.
    def test_non_https_url_rejected(self):
        self._write(self.cand, self._candidate(url="http://example.com/report"))
        with self.assertRaises(scout_merge.ValidationError) as ctx:
            scout_merge.merge(self.cand, self.wish)
        self.assertTrue(any("https" in r for r in ctx.exception.reasons))

    # 2c. A missing or invalid relation is rejected.
    def test_missing_relation_rejected(self):
        c = self._candidate()
        del c["targets"][0]["relation"]
        self._write(self.cand, c)
        with self.assertRaises(scout_merge.ValidationError) as ctx:
            scout_merge.merge(self.cand, self.wish)
        self.assertTrue(any("relation" in r for r in ctx.exception.reasons))
        self.assertEqual(self._read(self.wish), BASE_WISH)

    def test_bad_relation_value_rejected(self):
        self._write(self.cand, self._candidate(relation="exfiltrates"))
        with self.assertRaises(scout_merge.ValidationError) as ctx:
            scout_merge.merge(self.cand, self.wish)
        self.assertTrue(any("relation" in r for r in ctx.exception.reasons))

    # 2d. Hidden zero-width / bidi characters are stripped before validation,
    #     so a payload cannot smuggle text in - and cannot even break fields that
    #     would otherwise fail validation (relation here carries a hidden BOM).
    def test_zero_width_stripped(self):
        c = self._candidate(
            patterns=["*.continue/conf\u200big.yaml"],       # ZWSP inside pattern
            stealers=["ACR\ufeffStealer\u2069"],              # BOM + isolate
            relation="steals\u200b",                           # would fail without stripping
            url="https://example.com/\u202ereport",            # bidi override
        )
        self._write(self.cand, c)
        result = scout_merge.merge(self.cand, self.wish)

        self.assertEqual(len(result["added"]), 1)
        entry = result["added"][0]
        self.assertEqual(entry["patterns"], ["*.continue/config.yaml"])
        self.assertEqual(entry["stealers"], ["ACRStealer"])
        self.assertEqual(entry["relation"], "steals")
        self.assertEqual(entry["url"], "https://example.com/report")

        # Not one invisible character survives anywhere in the written list.
        with open(self.wish, encoding="utf-8") as f:
            written = f.read()
        for ch in ("\u200b", "\ufeff", "\u2069", "\u202e"):
            self.assertNotIn(ch, written)

    # 3. A pattern containing ".." is rejected.
    def test_dotdot_pattern_rejected(self):
        self._write(self.cand, self._candidate(patterns=["../../etc/passwd"]))
        with self.assertRaises(scout_merge.ValidationError) as ctx:
            scout_merge.merge(self.cand, self.wish)
        self.assertTrue(any(".." in r for r in ctx.exception.reasons))
        self.assertEqual(self._read(self.wish), BASE_WISH)

    # 3b. An absolute pattern is rejected.
    def test_absolute_pattern_rejected(self):
        self._write(self.cand, self._candidate(patterns=["C:/Users/me/.env"]))
        with self.assertRaises(scout_merge.ValidationError):
            scout_merge.merge(self.cand, self.wish)

    # 4. A duplicate (pattern, stealer) pair is skipped, not added or re-logged.
    def test_duplicate_skipped(self):
        self._write(self.cand, self._candidate(
            patterns=["*.cursor/mcp.json"], stealers=["CallbackBeaver"]))
        result = scout_merge.merge(self.cand, self.wish)

        self.assertEqual(result["added"], [])
        self.assertIn(("*.cursor/mcp.json", "CallbackBeaver"), result["skipped_pairs"])

        # No new target appended, and no event emitted for a known pair.
        self.assertEqual(len(self._read(self.wish)["targets"]), len(BASE_WISH["targets"]))
        self.assertFalse(os.path.exists(self.log))
        # A clean (all-duplicate) run still clears the candidate.
        self.assertFalse(os.path.exists(self.cand))

    # 4b. A target with one new and one duplicate pair adds only the new pair.
    def test_partial_duplicate_adds_only_new(self):
        self._write(self.cand, self._candidate(
            patterns=["*.cursor/mcp.json", "*/.env"], stealers=["CallbackBeaver"]))
        result = scout_merge.merge(self.cand, self.wish)
        self.assertIn(("*/.env", "CallbackBeaver"), result["new_pairs"])
        self.assertIn(("*.cursor/mcp.json", "CallbackBeaver"), result["skipped_pairs"])


if __name__ == "__main__":
    unittest.main()
