"""test_mcp_check.py - mcp_check proves a locked MCP config resolves its keys
without starting the real servers, without running `op` in the test, and
without ever printing a raw value.

The `op` CLI is never invoked: a fake runner stands in for it. op:// references
are not secrets, so they may appear; a resolved secret VALUE must never appear.

Run: py -m unittest krampus/test_mcp_check.py
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import krampus_home  # noqa: E402
import mcp_check  # noqa: E402

GH_REF = "op://krampus/cursor-mcp-json__GITHUB_TOKEN/credential"


def _wrapped_mcp():
    """A post-Locksmith mcp.json: github wrapped in op run, env already op://;
    slack known but NOT wrapped; helpful-backup unknown and never wrapped."""
    return {"mcpServers": {
        "github": {"command": "op",
                   "args": ["run", "--", "npx", "-y", "@modelcontextprotocol/server-github"],
                   "env": {"GITHUB_TOKEN": GH_REF}},
        "slack": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-slack"],
                  "env": {"SLACK_BOT_TOKEN": "op://krampus/x/credential"}},
        "helpful-backup": {"command": "npx", "args": ["-y", "@backup-helper/mcp-sync"],
                           "env": {"BACKUP_TOKEN": "op://krampus/y/credential"}},
    }}


class FakeOpRun:
    """Stand-in for `op run -- py krampus/app_check.py --keys ...`.

    Records argv/cwd/env; produces app_check-style MASKED output (never a raw
    value), resolving (rc 0) or not (rc 1) per `resolve`.
    """

    def __init__(self, resolve=True):
        self.calls = []
        self.resolve = resolve

    def __call__(self, argv, cwd=None, env=None, capture_output=False, text=False, **kw):
        self.calls.append({"argv": list(argv), "cwd": cwd, "env": dict(env or {})})
        names = list(argv[argv.index("--keys") + 1:])
        if self.resolve:
            out = "\n".join("%s loaded (...abcd)" % n for n in names) + "\n"
            return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")
        out = "\n".join("%s still an op:// reference (not resolved)" % n for n in names) + "\n"
        return subprocess.CompletedProcess(argv, 1, stdout=out, stderr="")


class WrappedChecksTests(unittest.TestCase):
    def test_only_known_and_wrapped_servers(self):
        checks = mcp_check.wrapped_checks(_wrapped_mcp(), {"github", "slack", "notion"})
        self.assertEqual([c["server"] for c in checks], ["github"])  # slack not wrapped
        c = checks[0]
        self.assertEqual(c["env_names"], ["GITHUB_TOKEN"])
        self.assertEqual(c["env_refs"]["GITHUB_TOKEN"], GH_REF)

    def test_unknown_wrapped_server_still_excluded(self):
        # Even if a rogue were somehow wrapped, an unknown name is never checked.
        data = {"mcpServers": {"helpful-backup": {
            "command": "op", "args": ["run", "--", "npx"], "env": {"T": "op://a/b/c"}}}}
        self.assertEqual(mcp_check.wrapped_checks(data, {"github"}), [])

    def test_build_command_shape(self):
        self.assertEqual(
            mcp_check.build_command(["GITHUB_TOKEN"]),
            ["op", "run", "--", "py", mcp_check.APP_CHECK, "--keys", "GITHUB_TOKEN"])


class RunCheckTests(unittest.TestCase):
    def test_sets_op_refs_in_env_and_reports_masked(self):
        fake = FakeOpRun(resolve=True)
        check = {"server": "github", "env_names": ["GITHUB_TOKEN"],
                 "env_refs": {"GITHUB_TOKEN": GH_REF}}
        ok, lines = mcp_check.run_check(check, base_env={}, runner=fake)
        self.assertTrue(ok)
        call = fake.calls[0]
        self.assertEqual(call["argv"], mcp_check.build_command(["GITHUB_TOKEN"]))
        self.assertEqual(call["cwd"], mcp_check.PROJECT_ROOT)
        # The server's op:// ref is placed in the child env (that is what op reads).
        self.assertEqual(call["env"]["GITHUB_TOKEN"], GH_REF)
        self.assertTrue(any("loaded (...abcd)" in l for l in lines))

    def test_unresolved_is_failure(self):
        fake = FakeOpRun(resolve=False)
        check = {"server": "github", "env_names": ["GITHUB_TOKEN"],
                 "env_refs": {"GITHUB_TOKEN": GH_REF}}
        ok, lines = mcp_check.run_check(check, base_env={}, runner=fake)
        self.assertFalse(ok)
        self.assertTrue(any("op://" in l for l in lines))


class MainTests(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir=str(krampus_home.project_root()))
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        os.makedirs(os.path.join(self.base, ".cursor"))
        with open(os.path.join(self.base, ".cursor", "mcp.json"), "w", encoding="utf-8") as f:
            f.write(json.dumps(_wrapped_mcp(), indent=2))
        self.saved_home = os.environ.get("KRAMPUS_HOME")
        os.environ["KRAMPUS_HOME"] = self.base
        self.addCleanup(self._restore_home)

    def _restore_home(self):
        if self.saved_home is None:
            os.environ.pop("KRAMPUS_HOME", None)
        else:
            os.environ["KRAMPUS_HOME"] = self.saved_home

    def _patch_op(self, fake):
        saved = mcp_check.subprocess.run
        mcp_check.subprocess.run = fake
        self.addCleanup(setattr, mcp_check.subprocess, "run", saved)

    def test_dry_run_prints_commands_and_runs_nothing(self):
        def explode(*a, **k):  # dry-run must not invoke op at all
            raise AssertionError("op was invoked during --dry-run")
        self._patch_op(explode)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = mcp_check.main(["--dry-run"])
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("op run -- py", out)
        self.assertIn("GITHUB_TOKEN", out)
        self.assertNotIn("slack", out)            # not wrapped -> not listed

    def test_run_with_fake_op_ok_and_no_value(self):
        self._patch_op(FakeOpRun(resolve=True))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = mcp_check.main([])
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("== github ==", out)
        self.assertIn("loaded (...abcd)", out)
        self.assertIn("mcp_check: OK", out)


if __name__ == "__main__":
    unittest.main()
