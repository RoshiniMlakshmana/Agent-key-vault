"""test_pr_check.py - the Krampus PR gate's stealer labeling.

Verifies pr_check.stealers_for marks a stealer from a "verified": false wish-list
target with "(unverified)", exactly as scan._stealer_label does, and leaves
verified targets unmarked.

Run: py -m unittest krampus/test_pr_check.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import pr_check  # noqa: E402
import scan  # noqa: E402

SYNTH = {"targets": [
    {"patterns": [".cursor/mcp.json", "mcp.json"], "stealers": ["SANDWORM_MODE"],
     "verified": True, "source": "Endor Labs"},
    {"patterns": [".cursor/mcp.json", "mcp.json"], "stealers": ["CallbackBeaver", "Remus"],
     "verified": False, "source": "Gen Digital"},
]}


class StealerLabelTests(unittest.TestCase):
    def test_unverified_target_is_marked(self):
        names, _ = pr_check.stealers_for(".cursor/mcp.json", SYNTH)
        self.assertIn("CallbackBeaver (unverified)", names)
        self.assertIn("Remus (unverified)", names)
        self.assertNotIn("CallbackBeaver", names)  # the bare name must not appear

    def test_verified_target_is_not_marked(self):
        names, _ = pr_check.stealers_for(".cursor/mcp.json", SYNTH)
        self.assertIn("SANDWORM_MODE", names)
        self.assertNotIn("SANDWORM_MODE (unverified)", names)

    def test_missing_verified_defaults_to_not_marked(self):
        # Absent "verified" is treated as verified (scan uses `is False`).
        wish = {"targets": [{"patterns": ["mcp.json"], "stealers": ["Ghost"], "source": "s"}]}
        names, _ = pr_check.stealers_for("mcp.json", wish)
        self.assertEqual(names, ["Ghost"])

    def test_names_are_deduped(self):
        wish = {"targets": [
            {"patterns": ["mcp.json"], "stealers": ["Dup"], "verified": True, "source": "a"},
            {"patterns": ["mcp.json"], "stealers": ["Dup"], "verified": True, "source": "b"},
        ]}
        names, _ = pr_check.stealers_for("mcp.json", wish)
        self.assertEqual(names, ["Dup"])


class ParityWithScanTests(unittest.TestCase):
    # On the real wish list, the PR gate and scan.py must label .cursor/mcp.json
    # the same way: the same stealers carry the "(unverified)" suffix.
    def setUp(self):
        self.wish = pr_check.load_wish_list(os.path.join(HERE, "wish_list.json"))

    def test_real_cursor_mcp_has_both_kinds(self):
        names, _ = pr_check.stealers_for(".cursor/mcp.json", self.wish)
        self.assertTrue(any(n.endswith("(unverified)") for n in names),
                        "expected at least one unverified stealer on .cursor/mcp.json")
        self.assertTrue(any(not n.endswith("(unverified)") for n in names),
                        "expected at least one verified stealer on .cursor/mcp.json")

    def test_matches_scan_labels(self):
        pr_names = set(pr_check.stealers_for(".cursor/mcp.json", self.wish)[0])
        scan_names, _actor, _src = scan._agg(scan.match_targets(".cursor/mcp.json", self.wish))
        self.assertEqual(pr_names, set(scan_names))


if __name__ == "__main__":
    unittest.main()
