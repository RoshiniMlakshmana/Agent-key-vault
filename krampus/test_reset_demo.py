"""test_reset_demo.py - reset_demo only deletes demo items, only from "krampus",
and only with --yes. The `op` CLI is mocked by patching subprocess.run.

Run: py -m unittest krampus/test_reset_demo.py
"""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import move_secret  # noqa: E402
import reset_demo  # noqa: E402

# A vault listing: three demo items + two hand-made items that must be spared.
VAULT_ITEMS = [
    {"id": "id1", "title": "cursor-mcp-json__GITHUB_TOKEN"},
    {"id": "id2", "title": "project-env__OPENAI_API_KEY"},
    {"id": "id3", "title": "continue-config-json__mistral.apiKey"},
    {"id": "id4", "title": "Personal Bank Login"},
    {"id": "id5", "title": "My GitHub"},
]


class FakeOp:
    def __init__(self, items, fail_delete=False):
        self.items = items
        self.fail_delete = fail_delete
        self.calls = []

    def __call__(self, args, capture_output=False, text=False, **kw):
        self.calls.append(list(args))
        if args[:3] == ["op", "item", "list"]:
            import json
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps(self.items), stderr="")
        if args[:3] == ["op", "item", "delete"]:
            rc = 1 if self.fail_delete else 0
            return subprocess.CompletedProcess(args, rc, stdout="", stderr="")
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    def delete_ids(self):
        return [c[3] for c in self.calls if c[:3] == ["op", "item", "delete"]]


class ResetDemoTests(unittest.TestCase):
    def _patch_op(self, op):
        saved = reset_demo.subprocess.run
        reset_demo.subprocess.run = op
        self.addCleanup(setattr, reset_demo.subprocess, "run", saved)

    # Only the <slug>__<KEY> items are selected; hand-made items are spared.
    def test_selects_only_demo_items(self):
        picked = {i["title"] for i in reset_demo.select_demo_items(VAULT_ITEMS)}
        self.assertEqual(picked, {
            "cursor-mcp-json__GITHUB_TOKEN",
            "project-env__OPENAI_API_KEY",
            "continue-config-json__mistral.apiKey",
        })
        self.assertNotIn("Personal Bank Login", picked)
        self.assertNotIn("My GitHub", picked)

    # Dry run (do_delete=False) lists matches but issues no op delete call.
    def test_dry_run_deletes_nothing(self):
        op = FakeOp(VAULT_ITEMS)
        self._patch_op(op)
        res = reset_demo.delete_demo_items(do_delete=False)
        self.assertEqual(len(res["matched"]), 3)
        self.assertEqual(res["deleted"], [])
        self.assertEqual(op.delete_ids(), [])  # nothing deleted

    # With deletion on, exactly the three demo ids are deleted - never id4/id5.
    def test_apply_deletes_only_demo_items(self):
        op = FakeOp(VAULT_ITEMS)
        self._patch_op(op)
        res = reset_demo.delete_demo_items(do_delete=True)
        self.assertEqual(sorted(op.delete_ids()), ["id1", "id2", "id3"])
        self.assertNotIn("id4", op.delete_ids())
        self.assertNotIn("id5", op.delete_ids())
        self.assertEqual(len(res["deleted"]), 3)
        self.assertEqual(res["failed"], [])

    # A failed op delete is reported, not swallowed.
    def test_failed_delete_reported(self):
        op = FakeOp(VAULT_ITEMS, fail_delete=True)
        self._patch_op(op)
        res = reset_demo.delete_demo_items(do_delete=True)
        self.assertEqual(res["deleted"], [])
        self.assertEqual(len(res["failed"]), 3)

    # The vault name is hard-coded: any other vault is refused, no op call.
    def test_refuses_non_krampus_vault(self):
        op = FakeOp(VAULT_ITEMS)
        self._patch_op(op)
        with self.assertRaises(reset_demo.ResetError):
            reset_demo.op_list_items(vault="Personal")
        with self.assertRaises(reset_demo.ResetError):
            reset_demo.op_delete_item("id1", vault="Personal")
        self.assertEqual(op.calls, [])  # refused before any op call

    # clean_logs removes the event log and the lock plan when present.
    def test_clean_logs_removes_files(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "events.jsonl")
            plan = os.path.join(d, "lock_plan.json")
            for p in (log, plan):
                with open(p, "w", encoding="utf-8") as f:
                    f.write("x")
            saved_env = os.environ.get("NIGHTWATCH_LOG")
            saved_plan = move_secret.PLAN_PATH
            os.environ["NIGHTWATCH_LOG"] = log
            move_secret.PLAN_PATH = plan
            try:
                removed = reset_demo.clean_logs()
            finally:
                move_secret.PLAN_PATH = saved_plan
                if saved_env is None:
                    os.environ.pop("NIGHTWATCH_LOG", None)
                else:
                    os.environ["NIGHTWATCH_LOG"] = saved_env
            self.assertEqual(set(removed), {log, plan})
            self.assertFalse(os.path.exists(log))
            self.assertFalse(os.path.exists(plan))


if __name__ == "__main__":
    unittest.main()
