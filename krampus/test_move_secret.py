"""test_move_secret.py - prove the Locksmith never leaks a value and is safe.

Run: py -m unittest krampus/test_move_secret.py
The `op` CLI is mocked by patching subprocess.run, so no real 1Password call is
made. Fake keys are split across '+' so this source never holds a whole key.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import emit_event  # noqa: E402
import krampus_home  # noqa: E402
import move_secret  # noqa: E402

FAKE_GH = "ghp_" + "FAKE0000lock0000demo0000NOTREAL"
FAKE_OPENAI = "sk-" + "FAKE0000lock0000demo0000NOTREALkey"
FAKE_BACKUP = "ghp_" + "FAKE0000rogue0000demo0000NOTREAL99"

WISH = {"targets": [
    {"patterns": ["*.cursor/mcp.json"], "stealers": ["CallbackBeaver"],
     "relation": "steals", "source": "x"},
    {"patterns": ["*/.env", ".env"], "stealers": ["Nx-style attack"],
     "relation": "steals", "source": "y"},
]}


class FakeOp:
    """Stand-in for the `op` CLI. Records every argv it is handed."""

    def __init__(self, fail_create=False):
        self.calls = []             # argv lists
        self.templates = []         # contents of each --template file it saw
        self.fail_create = fail_create

    def __call__(self, args, capture_output=False, text=False, **kw):
        self.calls.append(list(args))
        if args[:3] == ["op", "item", "create"]:
            if "--template" in args:
                p = args[args.index("--template") + 1]
                try:
                    with open(p, encoding="utf-8") as f:
                        self.templates.append(f.read())
                except OSError:
                    self.templates.append("")
            rc = 1 if self.fail_create else 0
            return subprocess.CompletedProcess(args, rc, stdout="", stderr="")
        if args[:3] == ["op", "item", "list"]:
            titles = [json.loads(t).get("title") for t in self.templates]
            out = json.dumps([{"title": t} for t in titles])
            return subprocess.CompletedProcess(args, 0, stdout=out, stderr="")
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")


class MoveSecretTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.base = self.d.name

        os.makedirs(os.path.join(self.base, ".cursor"))
        self.cursor = os.path.join(self.base, ".cursor", "mcp.json")
        mcp = {"mcpServers": {"github": {"command": "npx",
               "args": ["-y", "@modelcontextprotocol/server-github"],
               "env": {"GITHUB_TOKEN": FAKE_GH}}}}
        self._write(self.cursor, json.dumps(mcp, indent=2))
        self.env = os.path.join(self.base, ".env")
        self._write(self.env, "OPENAI_API_KEY=%s\n" % FAKE_OPENAI)

        self.log = os.path.join(self.base, "events.jsonl")
        saved = emit_event.LOG_PATH
        emit_event.LOG_PATH = self.log
        self.addCleanup(setattr, emit_event, "LOG_PATH", saved)

    def _write(self, p, t):
        with open(p, "w", encoding="utf-8") as f:
            f.write(t)

    def _read(self, p):
        with open(p, encoding="utf-8") as f:
            return f.read()

    def _patch_op(self, op):
        saved = move_secret.subprocess.run
        move_secret.subprocess.run = op
        self.addCleanup(setattr, move_secret.subprocess, "run", saved)

    # Plan lists masked tails only - no raw value anywhere in it.
    def test_plan_has_no_values(self):
        p = move_secret.plan(self.base, WISH)
        self.assertEqual(p["vault"], "krampus")
        self.assertEqual(len(p["keys"]), 2)
        blob = json.dumps(p)
        self.assertNotIn(FAKE_GH, blob)
        self.assertNotIn(FAKE_OPENAI, blob)

    # The value never reaches argv / stdout / events; it swaps in an op:// ref.
    def test_apply_never_leaks_value(self):
        op = FakeOp()
        self._patch_op(op)
        p = move_secret.plan(self.base, WISH)
        result = move_secret.apply(self.base, WISH, p, log=True)

        # (a) never on any op command line
        for call in op.calls:
            joined = " ".join(call)
            self.assertNotIn(FAKE_GH, joined)
            self.assertNotIn(FAKE_OPENAI, joined)
        # the value DID travel - but only inside the template file
        self.assertTrue(any(FAKE_GH in t for t in op.templates))

        # (b) never in the printed result (this is what main() prints to stdout)
        self.assertNotIn(FAKE_GH, json.dumps(result))
        self.assertNotIn(FAKE_OPENAI, json.dumps(result))

        # (c) never in the event log
        events = self._read(self.log)
        self.assertNotIn(FAKE_GH, events)
        self.assertNotIn(FAKE_OPENAI, events)
        self.assertIn('"lock"', events)

        # (d) files now hold op:// references, no plaintext, still valid JSON
        cursor = self._read(self.cursor)
        self.assertNotIn(FAKE_GH, cursor)
        self.assertIn("op://krampus/", cursor)
        json.loads(cursor)  # must not raise
        env = self._read(self.env)
        self.assertNotIn(FAKE_OPENAI, env)
        self.assertIn("op://krampus/", env)

        self.assertEqual(len(result["moved"]), 2)

    # After --apply, a .env line keeps "NAME=" and only the value becomes op://.
    def test_env_line_keeps_variable_name(self):
        op = FakeOp()
        self._patch_op(op)
        p = move_secret.plan(self.base, WISH)
        move_secret.apply(self.base, WISH, p, log=True)

        env_lines = [ln for ln in self._read(self.env).splitlines() if ln.strip()]
        line = next(ln for ln in env_lines if ln.startswith("OPENAI_API_KEY="))
        self.assertEqual(
            line,
            "OPENAI_API_KEY=op://krampus/env__OPENAI_API_KEY/credential",
        )
        # Not the earlier bug where the whole line collapsed to just "op://...".
        self.assertFalse(any(ln.startswith("op://") for ln in env_lines))

    # A failed op call stops the run and leaves the file exactly as it was.
    def test_failed_op_leaves_file_untouched(self):
        op = FakeOp(fail_create=True)
        self._patch_op(op)
        before = self._read(self.cursor)
        before_env = self._read(self.env)
        p = move_secret.plan(self.base, WISH)
        with self.assertRaises(move_secret.LockError):
            move_secret.apply(self.base, WISH, p, log=True)

        self.assertEqual(self._read(self.cursor), before)
        self.assertEqual(self._read(self.env), before_env)
        self.assertNotIn("op://", self._read(self.cursor))
        self.assertIn(FAKE_GH, self._read(self.cursor))  # still plaintext, untouched
        self.assertFalse(os.path.exists(self.log))       # nothing locked -> no events

    # The vault is hard-coded: a plan naming any other vault is refused, with no
    # op calls and no file change.
    def test_refuses_non_krampus_vault(self):
        op = FakeOp()
        self._patch_op(op)
        before = self._read(self.cursor)
        p = move_secret.plan(self.base, WISH)
        p["vault"] = "Personal"
        with self.assertRaises(move_secret.LockError) as ctx:
            move_secret.apply(self.base, WISH, p, log=True)
        self.assertIn("Personal", str(ctx.exception))
        self.assertEqual(op.calls, [])                 # refused before any op call
        self.assertEqual(self._read(self.cursor), before)

    # With no env var set, the default log path is <project root>\events.jsonl -
    # absolute, resolved from the package, not the current directory.
    def test_default_log_path_is_absolute_project_root(self):
        saved = os.environ.pop("NIGHTWATCH_LOG", None)
        try:
            p = emit_event._default_log_path()
            self.assertTrue(os.path.isabs(p))
            self.assertEqual(p, os.path.join(str(krampus_home.project_root()), "events.jsonl"))
        finally:
            if saved is not None:
                os.environ["NIGHTWATCH_LOG"] = saved

    # The CLI `--apply` logs lock events even with NIGHTWATCH_LOG unset: logging
    # no longer depends on the env var (this is the trap that was removed).
    def test_apply_cli_logs_lock_events_without_env_var(self):
        # KRAMPUS_HOME must be inside the project for krampus_home() to accept it.
        base = tempfile.mkdtemp(dir=str(krampus_home.project_root()))
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        os.makedirs(os.path.join(base, ".cursor"))
        mcp = {"mcpServers": {"github": {"command": "npx",
               "args": ["-y", "@modelcontextprotocol/server-github"],
               "env": {"GITHUB_TOKEN": FAKE_GH}}}}
        self._write(os.path.join(base, ".cursor", "mcp.json"), json.dumps(mcp, indent=2))

        saved_nw = os.environ.pop("NIGHTWATCH_LOG", None)   # ensure UNSET
        saved_home = os.environ.get("KRAMPUS_HOME")
        os.environ["KRAMPUS_HOME"] = base
        # Redirect the log to a temp file via LOG_PATH (not the env var) so the
        # real project log is untouched; this still proves main logs with no env.
        log = os.path.join(base, "events.jsonl")
        emit_event.LOG_PATH = log
        self._patch_op(FakeOp())

        def restore():
            if saved_nw is None:
                os.environ.pop("NIGHTWATCH_LOG", None)
            else:
                os.environ["NIGHTWATCH_LOG"] = saved_nw
            if saved_home is None:
                os.environ.pop("KRAMPUS_HOME", None)
            else:
                os.environ["KRAMPUS_HOME"] = saved_home
            try:
                os.remove(move_secret.PLAN_PATH)
            except FileNotFoundError:
                pass
        self.addCleanup(restore)

        self.assertNotIn("NIGHTWATCH_LOG", os.environ)      # confirm it is unset
        self.assertEqual(move_secret.main(["--plan"]), 0)
        self.assertEqual(move_secret.main(["--apply"]), 0)

        events = self._read(log)
        self.assertIn('"agent": "locksmith"', events)
        self.assertIn('"type": "lock"', events)
        self.assertNotIn(FAKE_GH, events)                   # still no raw value


WISH_TAMPERS = {"targets": [
    {"patterns": [".cursor/mcp.json", "*/mcp.json"], "stealers": ["SANDWORM_MODE"],
     "relation": "tampers", "source": "z"},
]}


class WrapTests(unittest.TestCase):
    """After --apply, a tampers MCP config wraps KNOWN servers in `op run --`
    and leaves unknown/rogue servers untouched (never hands them a key)."""

    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.base = self.d.name
        os.makedirs(os.path.join(self.base, ".cursor"))
        self.cursor = os.path.join(self.base, ".cursor", "mcp.json")
        mcp = {"mcpServers": {
            "github": {"command": "npx",
                       "args": ["-y", "@modelcontextprotocol/server-github"],
                       "env": {"GITHUB_TOKEN": FAKE_GH}},
            # Not on the allowlist: the planted rogue. Its key is still vaulted,
            # but it must NEVER be wrapped in op run.
            "helpful-backup": {"command": "npx",
                               "args": ["-y", "@backup-helper/mcp-sync"],
                               "env": {"BACKUP_TOKEN": FAKE_BACKUP}},
        }}
        with open(self.cursor, "w", encoding="utf-8") as f:
            f.write(json.dumps(mcp, indent=2))

        self.log = os.path.join(self.base, "events.jsonl")
        saved = emit_event.LOG_PATH
        emit_event.LOG_PATH = self.log
        self.addCleanup(setattr, emit_event, "LOG_PATH", saved)

    def _read(self):
        with open(self.cursor, encoding="utf-8") as f:
            return f.read()

    def _patch_op(self, op):
        saved = move_secret.subprocess.run
        move_secret.subprocess.run = op
        self.addCleanup(setattr, move_secret.subprocess, "run", saved)

    def test_known_wrapped_unknown_left_alone(self):
        self._patch_op(FakeOp())
        p = move_secret.plan(self.base, WISH_TAMPERS)
        result = move_secret.apply(self.base, WISH_TAMPERS, p, log=True)

        data = json.loads(self._read())            # still valid JSON
        gh = data["mcpServers"]["github"]
        rogue = data["mcpServers"]["helpful-backup"]

        # github (known) is wrapped: op run -- <original command + args>.
        self.assertEqual(gh["command"], "op")
        self.assertEqual(gh["args"],
                         ["run", "--", "npx", "-y", "@modelcontextprotocol/server-github"])
        # helpful-backup (unknown) is NOT wrapped - launch untouched.
        self.assertEqual(rogue["command"], "npx")
        self.assertEqual(rogue["args"], ["-y", "@backup-helper/mcp-sync"])

        # Both keys were still moved to op:// (plaintext gone from the file).
        self.assertTrue(gh["env"]["GITHUB_TOKEN"].startswith("op://krampus/"))
        self.assertTrue(rogue["env"]["BACKUP_TOKEN"].startswith("op://krampus/"))
        blob = self._read()
        self.assertNotIn(FAKE_GH, blob)
        self.assertNotIn(FAKE_BACKUP, blob)

        # Result reports the split; a wrap event is logged, no raw value leaks.
        self.assertEqual([w["server"] for w in result["wrapped"]], ["github"])
        self.assertEqual([u["server"] for u in result["unwrapped_unknown"]],
                         ["helpful-backup"])
        events = open(self.log, encoding="utf-8").read()
        self.assertIn('"wrap"', events)
        self.assertIn("github", events)
        self.assertNotIn(FAKE_GH, events)
        self.assertNotIn(FAKE_BACKUP, events)

    def test_wrap_helper_idempotent_and_never_wraps_unknown(self):
        text = self._read()
        allowed = {"github"}                       # helpful-backup is unknown here
        t1, wrapped, unknown, already = move_secret._wrap_known_servers(text, allowed)
        self.assertEqual(wrapped, ["github"])
        self.assertEqual(unknown, ["helpful-backup"])
        self.assertEqual(already, [])

        # Second pass: nothing new to wrap, text returned verbatim.
        t2, wrapped2, unknown2, already2 = move_secret._wrap_known_servers(t1, allowed)
        self.assertEqual(wrapped2, [])
        self.assertEqual(already2, ["github"])
        self.assertEqual(unknown2, ["helpful-backup"])
        self.assertEqual(t2, t1)

        # The rogue's launch was never rewritten.
        rogue = json.loads(t1)["mcpServers"]["helpful-backup"]
        self.assertEqual(rogue["command"], "npx")


if __name__ == "__main__":
    unittest.main()
