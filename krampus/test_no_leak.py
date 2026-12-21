"""test_no_leak.py - proves Krampus never lets a raw key out.

Run: python -m unittest krampus/test_no_leak.py
All keys below are fake test strings.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ai_review  # noqa: E402
from krampus_secrets import find_secrets, redact_text  # noqa: E402
import emit_event  # noqa: E402

FAKE_GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAKE_OPENAI = "sk-proj-" + "0000aaaa1111bbbb2222cccc3333dddd4f2a"
FAKE_LINEAR = "lin_api_" + "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0"


class RedactionTests(unittest.TestCase):
    def test_known_keys_are_found(self):
        for k in (FAKE_GH, FAKE_OPENAI, FAKE_LINEAR):
            self.assertTrue(find_secrets(f"TOKEN={k}"), k[:8])

    def test_op_reference_is_not_a_secret(self):
        self.assertFalse(find_secrets('"GITHUB_TOKEN": "op://krampus/github/token"', generic=True))

    def test_redaction_removes_values(self):
        out = redact_text(f"a={FAKE_GH}\nb={FAKE_OPENAI}")
        self.assertNotIn(FAKE_GH, out)
        self.assertNotIn(FAKE_OPENAI, out)
        self.assertIn("[REDACTED ...", out)


class GenericBoundaryTests(unittest.TestCase):
    """A generic match must match the VALUE only, never the 'NAME=' prefix."""

    def test_generic_match_excludes_name_and_equals(self):
        # Opaque value with no known prefix, so only GENERIC_PATTERN can fire.
        value = "abcd1234EFGH5678ijkl9012MNOP3456qrst"  # 36 chars, has digits
        hits = find_secrets("MY_SERVICE_TOKEN=" + value, generic=True)
        self.assertEqual(len(hits), 1)
        _s, _e, raw = hits[0]
        self.assertEqual(raw, value)          # exactly the value
        self.assertNotIn("=", raw)            # never crosses '='
        self.assertNotIn("MY_SERVICE_TOKEN", raw)

    def test_known_wins_over_generic_on_env_line(self):
        # On "NAME=sk-...", the known sk- match wins; the span must start at the
        # value, so key_name_near still reports the variable name.
        line = "OPENAI_API_KEY=" + FAKE_OPENAI
        hits = find_secrets(line, generic=True)
        self.assertEqual(len(hits), 1)
        start, _e, raw = hits[0]
        self.assertEqual(raw, FAKE_OPENAI)
        self.assertNotIn("=", raw)
        from krampus_secrets import key_name_near
        self.assertEqual(key_name_near(line, start), "OPENAI_API_KEY")

    def test_colon_is_not_crossed(self):
        value = "abcd1234EFGH5678ijkl9012MNOP3456qrst"
        hits = find_secrets('"apiKey": "' + value + '"', generic=True)
        self.assertEqual([h[2] for h in hits], [value])

    def test_trailing_base64_padding_kept_but_not_name(self):
        value = "ABCDefgh1234IJKLmnop5678QRSTuvwx9012YZab"  # 40 base64 chars
        line = "AWS_SECRET=" + value + "=="
        hits = find_secrets(line, generic=True)
        self.assertEqual(len(hits), 1)
        raw = hits[0][2]
        self.assertEqual(raw, value + "==")   # padding included
        self.assertTrue(raw.endswith("=="))
        self.assertNotIn("AWS_SECRET", raw)   # name never swallowed
        self.assertFalse(raw.startswith("AWS_SECRET="))


class ModelPayloadTests(unittest.TestCase):
    def test_payload_has_no_raw_secret(self):
        diff = f'+  "env": {{"GITHUB_TOKEN": "{FAKE_GH}", "OPENAI_API_KEY": "{FAKE_OPENAI}"}}'
        msg = ai_review.build_user_message(diff)
        payload = json.dumps({"messages": [{"role": "user", "content": msg}]})
        ai_review.assert_no_secrets(payload)  # must not raise
        self.assertNotIn(FAKE_GH, payload)

    def test_guard_refuses_raw_payload(self):
        with self.assertRaises(ai_review.LeakError):
            ai_review.assert_no_secrets(json.dumps({"content": FAKE_GH}))


class EmitTests(unittest.TestCase):
    def test_emit_refuses_raw_value(self):
        with tempfile.TemporaryDirectory() as d:
            emit_event.LOG_PATH = os.path.join(d, "e.jsonl")
            with self.assertRaises(emit_event.RawSecretError):
                emit_event.emit("gate", "pr_finding", masked=FAKE_GH)
            emit_event.emit("gate", "pr_finding", masked="...Q7r8")
            with open(emit_event.LOG_PATH) as f:
                self.assertNotIn(FAKE_GH, f.read())


class PrGateEndToEnd(unittest.TestCase):
    """Builds a throwaway git repo with a PR that adds a key to .cursor/mcp.json."""

    def run_git(self, *a, cwd):
        subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)

    def test_gate_blocks_and_tags_stealer(self):
        with tempfile.TemporaryDirectory() as repo:
            self.run_git("init", "-q", "-b", "main", cwd=repo)
            self.run_git("config", "user.email", "t@t", cwd=repo)
            self.run_git("config", "user.name", "t", cwd=repo)
            with open(os.path.join(repo, "README.md"), "w") as f:
                f.write("hi\n")
            self.run_git("add", ".", cwd=repo)
            self.run_git("commit", "-qm", "init", cwd=repo)
            self.run_git("checkout", "-qb", "feature", cwd=repo)
            os.makedirs(os.path.join(repo, ".cursor"))
            with open(os.path.join(repo, ".cursor", "mcp.json"), "w") as f:
                f.write('{\n  "mcpServers": {"linear": {"env": {\n    "LINEAR_API_KEY": "%s"\n  }}}\n}\n' % FAKE_LINEAR)
            self.run_git("add", ".", cwd=repo)
            self.run_git("commit", "-qm", "add mcp", cwd=repo)

            log = os.path.join(repo, "events.jsonl")
            env = dict(os.environ, NIGHTWATCH_LOG=log)
            env.pop("GITHUB_STEP_SUMMARY", None)
            r = subprocess.run([sys.executable, os.path.join(HERE, "pr_check.py"), "--base", "main", "--pr", "42"],
                               cwd=repo, env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("LINEAR_API_KEY", r.stdout)
            self.assertIn("CallbackBeaver", r.stdout)
            self.assertNotIn(FAKE_LINEAR, r.stdout + r.stderr)
            with open(log) as f:
                events = f.read()
            self.assertNotIn(FAKE_LINEAR, events)
            self.assertIn('"pr_block"', events)
            self.assertIn('"missing"', events)  # risky file changed, no THREAT_MODEL.md


if __name__ == "__main__":
    unittest.main()
