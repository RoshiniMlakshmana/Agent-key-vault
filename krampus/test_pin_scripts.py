"""test_pin_scripts.py - pin_scripts.py builds a correct trust manifest.

Runs against throwaway directories so it never rewrites the real
krampus/trusted_scripts.json. Checks that every owl script is pinned with its
true SHA-256, that test files and pin_scripts.py itself are excluded, and that a
changed file produces a different hash (so an edit makes it untrusted).

Run: py -m unittest krampus/test_pin_scripts.py
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import pin_scripts  # noqa: E402


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class PinScriptsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="krampus_pinscripts_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        # Two trusted owl scripts, plus things that must NOT be pinned: the
        # attacker stand-in, the CI gate, a test file, and the pin tool itself.
        self._write("scan.py", "print('scan')\n")
        self._write("emit_event.py", "VALUE = 1\n")
        self._write("bandit.py", "print('attacker')\n")
        self._write("pr_check.py", "print('gate')\n")
        self._write("test_scan.py", "assert True\n")
        self._write("pin_scripts.py", "# pretend copy\n")

    def _write(self, name, text):
        with open(os.path.join(self.tmp, name), "w", encoding="utf-8") as f:
            f.write(text)

    def test_pins_owl_scripts_only(self):
        scripts = pin_scripts.build(self.tmp)
        names = {os.path.basename(p) for p in scripts}
        self.assertEqual(names, {"scan.py", "emit_event.py"})
        self.assertNotIn("bandit.py", names)      # the attacker is never trusted
        self.assertNotIn("pr_check.py", names)    # CI gate, not a local owl
        self.assertNotIn("test_scan.py", names)   # test files excluded
        self.assertNotIn("pin_scripts.py", names)  # the trust anchor excludes itself

    def test_bandit_is_not_in_the_allowlist(self):
        self.assertNotIn("bandit.py", pin_scripts.PINNED_NAMES)
        self.assertNotIn("pr_check.py", pin_scripts.PINNED_NAMES)
        self.assertNotIn("ai_review.py", pin_scripts.PINNED_NAMES)

    def test_hashes_are_correct_and_paths_absolute(self):
        scripts = pin_scripts.build(self.tmp)
        for path, digest in scripts.items():
            self.assertTrue(os.path.isabs(path))
            self.assertEqual(digest, sha256(path))

    def test_edit_changes_the_hash(self):
        before = pin_scripts.build(self.tmp)[os.path.join(self.tmp, "scan.py")]
        self._write("scan.py", "print('scan EDITED')\n")
        after = pin_scripts.build(self.tmp)[os.path.join(self.tmp, "scan.py")]
        self.assertNotEqual(before, after)

    def test_write_produces_readable_manifest(self):
        out = os.path.join(self.tmp, "trusted_scripts.json")
        doc = pin_scripts.write(self.tmp, out=out)
        with open(out, encoding="utf-8") as f:
            on_disk = json.load(f)
        self.assertEqual(on_disk["scripts"], doc["scripts"])
        self.assertIn("_note", on_disk)


if __name__ == "__main__":
    unittest.main()
