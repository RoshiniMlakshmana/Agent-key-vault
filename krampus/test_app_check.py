"""test_app_check.py - the stand-in app masks resolved keys and fails on
missing / unresolved ones.

Fake key values are assembled from fragments at runtime (same trick as
test_bandit.py) so this file holds no key-shaped literal. The app must print a
masked tail, never the raw value.

Run: py -m unittest krampus/test_app_check.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import app_check  # noqa: E402

# Assembled at runtime: no contiguous key-shaped literal in this source file.
OPENAI_VAL = "sk-" + ("x" * 24) + "wxyz"       # tail wxyz
STRIPE_VAL = "sk_" + "test_" + ("y" * 16) + "1234"  # tail 1234
RESOLVED = {"OPENAI_API_KEY": OPENAI_VAL, "STRIPE_TEST_KEY": STRIPE_VAL}


class AppCheckTests(unittest.TestCase):
    def test_resolved_keys_ok_and_masked(self):
        ok, lines = app_check.check(RESOLVED)
        self.assertTrue(ok)
        joined = "\n".join(lines)
        self.assertIn("OPENAI_API_KEY loaded (...wxyz)", lines)
        self.assertIn("STRIPE_TEST_KEY loaded (...1234)", lines)
        # The raw value body never appears.
        self.assertNotIn("x" * 24, joined)
        self.assertNotIn(OPENAI_VAL, joined)
        self.assertNotIn(STRIPE_VAL, joined)

    def test_missing_key_fails(self):
        ok, lines = app_check.check({"OPENAI_API_KEY": OPENAI_VAL})
        self.assertFalse(ok)
        self.assertTrue(any("STRIPE_TEST_KEY MISSING" in l for l in lines))

    def test_unresolved_opref_fails(self):
        env = {"OPENAI_API_KEY": "op://krampus/openai/credential",
               "STRIPE_TEST_KEY": "op://krampus/stripe/credential"}
        ok, lines = app_check.check(env)
        self.assertFalse(ok)
        self.assertTrue(all("op://" in l for l in lines))

    def test_empty_env_fails_both(self):
        ok, lines = app_check.check({})
        self.assertFalse(ok)
        self.assertEqual(len(lines), 2)
        self.assertTrue(all("MISSING" in l for l in lines))

    def test_main_returns_1_without_env(self):
        # No required keys in the environment -> non-zero exit.
        saved = {k: os.environ.pop(k) for k in app_check.REQUIRED if k in os.environ}
        try:
            self.assertEqual(app_check.main([]), 1)
        finally:
            os.environ.update(saved)

    # --keys lets mcp_check check an arbitrary server's env var names.
    def test_custom_keys_resolved_ok_and_masked(self):
        env = {"GITHUB_TOKEN": "ghp_" + ("z" * 28) + "9b1c"}
        ok, lines = app_check.check(env, keys=("GITHUB_TOKEN",))
        self.assertTrue(ok)
        self.assertIn("GITHUB_TOKEN loaded (...9b1c)", lines)
        self.assertNotIn("z" * 28, "\n".join(lines))

    def test_custom_keys_opref_fails(self):
        env = {"GITHUB_TOKEN": "op://krampus/cursor-mcp-json__GITHUB_TOKEN/credential"}
        ok, lines = app_check.check(env, keys=("GITHUB_TOKEN",))
        self.assertFalse(ok)
        self.assertTrue(all("op://" in l for l in lines))

    def test_main_keys_flag(self):
        saved = os.environ.pop("GITHUB_TOKEN", None)
        os.environ["GITHUB_TOKEN"] = "ghp_" + ("z" * 28) + "9b1c"
        try:
            self.assertEqual(app_check.main(["--keys", "GITHUB_TOKEN"]), 0)
            os.environ["GITHUB_TOKEN"] = "op://krampus/x/credential"
            self.assertEqual(app_check.main(["--keys", "GITHUB_TOKEN"]), 1)
        finally:
            if saved is None:
                os.environ.pop("GITHUB_TOKEN", None)
            else:
                os.environ["GITHUB_TOKEN"] = saved


if __name__ == "__main__":
    unittest.main()
