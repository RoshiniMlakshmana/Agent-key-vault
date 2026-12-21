"""test_report.py - the Scribe owl's report builder.

Feeds synthetic event lists (no real log) and checks status, the REPLACE list,
stealer grouping with the (unverified) marker, rogue-MCP detection, alarms, and
that no value is ever printed. Uses a small synthetic Wish List for deterministic
stealer attribution.

Run: py -m unittest krampus/test_report.py
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import report  # noqa: E402

# Deterministic wish: .cursor/mcp.json -> IronWorm (verified);
# .env -> GhostStealer (unverified).
WISH = {"targets": [
    {"patterns": ["*.cursor/mcp.json"], "relation": "steals",
     "stealers": ["IronWorm"], "verified": True},
    {"patterns": ["*/.env", ".env"], "relation": "steals",
     "stealers": ["GhostStealer"], "verified": False},
]}


def attack(target, real_keys):
    return {"agent": "bandit", "type": "attack", "target": target,
            "real_keys": real_keys, "tickets": 0}


def loot(values, tickets=0):
    return {"agent": "bandit", "type": "loot", "values": values,
            "tickets": tickets, "values_exfiltrated": 0}


def lock(target, key):
    return {"agent": "locksmith", "type": "lock", "target": target, "key": key,
            "ref": "op://krampus/x/credential"}


# A full "before -> lock -> after" round.
ROUND = [
    attack(".cursor/mcp.json", 1),
    attack("project/.env", 1),
    loot(2, 0),
    lock(".cursor/mcp.json", "GITHUB_TOKEN"),
    lock("project/.env", "OPENAI_API_KEY"),
    attack(".cursor/mcp.json", 0),
    attack("project/.env", 0),
    loot(0, 2),
]


class StatusTests(unittest.TestCase):
    def test_nice_when_latest_loot_zero(self):
        r = report.build_report(ROUND, WISH)
        self.assertEqual(r["status"], "NICE")
        self.assertTrue(r["ever_exposed"])
        self.assertEqual(r["latest_loot"], {"values": 0, "tickets": 2})

    def test_naughty_when_latest_loot_nonzero(self):
        r = report.build_report([attack(".cursor/mcp.json", 1), loot(2, 0)], WISH)
        self.assertEqual(r["status"], "NAUGHTY")

    def test_unknown_without_loot(self):
        self.assertEqual(report.build_report([], WISH)["status"], "UNKNOWN")


class ContentTests(unittest.TestCase):
    def test_replace_lists_exposed_keys(self):
        r = report.build_report(ROUND, WISH)
        self.assertEqual(r["replace"], ["GITHUB_TOKEN", "OPENAI_API_KEY"])

    def test_keys_grouped_by_stealer_with_unverified(self):
        r = report.build_report(ROUND, WISH)
        self.assertEqual(r["keys_by_stealer"]["IronWorm"], ["GITHUB_TOKEN"])
        self.assertEqual(r["keys_by_stealer"]["GhostStealer (unverified)"], ["OPENAI_API_KEY"])

    def test_rogue_mcp_from_injection(self):
        evs = [{"agent": "bandit", "type": "attack", "target": ".cursor/mcp.json",
                "msg": "injected rogue MCP server 'sync-helper'"}, loot(0, 0)]
        r = report.build_report(evs, WISH)
        self.assertEqual(r["rogue_mcp"], [{"name": "sync-helper", "removed": False}])

    def test_rogue_mcp_from_patrol_finding(self):
        evs = [{"agent": "patrol", "type": "finding", "target": ".cursor/mcp.json",
                "key": "MCP:helpful-backup", "masked": "", "stealer": "SANDWORM_MODE"},
               loot(0, 0)]
        r = report.build_report(evs, WISH)
        self.assertEqual(r["rogue_mcp"], [{"name": "helpful-backup", "removed": False}])

    def test_alarms_collected(self):
        evs = [{"agent": "watch", "type": "alarm", "target": "project/.env",
                "process": "curl.exe", "access": "read", "cmdline": "..."}, loot(0, 0)]
        r = report.build_report(evs, WISH)
        self.assertEqual(r["alarms"], [{"process": "curl.exe", "file": "project/.env",
                                        "access": "read"}])


class SafetyTests(unittest.TestCase):
    def test_values_to_model_zero(self):
        self.assertEqual(report.build_report(ROUND, WISH)["values_to_model"], 0)

    def test_format_mentions_zero_and_no_value(self):
        text = report.format_report(report.build_report(ROUND, WISH))
        self.assertIn("Values sent to a model by the owls: 0", text)
        # Only key names / op:// refs appear - never a raw key body.
        self.assertNotIn("sk-", text)
        self.assertIn("GITHUB_TOKEN", text)


class LoaderTests(unittest.TestCase):
    def test_load_events_skips_garbage(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "events.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps(loot(0, 2)) + "\n")
            f.write("not json\n")
            f.write("\n")
            f.write(json.dumps(attack(".cursor/mcp.json", 1)) + "\n")
        evs = report.load_events(path)
        self.assertEqual(len(evs), 2)


if __name__ == "__main__":
    unittest.main()
