"""test_scan.py - prove Patrol finds trouble without ever leaking a value.

Run: py -m unittest krampus/test_scan.py
Keys below are fake; they are split across a '+' so this source file never
contains a contiguous real-looking key (the Krampus Write guard would block it).
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import emit_event  # noqa: E402
import scan  # noqa: E402

# Fake keys shaped to match krampus_secrets patterns.
FAKE_GH = "ghp_" + "FAKE0000rogue0000demo0000NOTREAL"
FAKE_OPENAI = "sk-" + "FAKE0000rogue0000demo0000NOTREALkey"
# Generic 32+ tokens (no known prefix) for the model entries.
FAKE_MISTRAL = "FAKE0000mistral0000demo0000NOTREALxx"
FAKE_TOGETHER = "FAKE0000together0000demo0000NOTREAL0"

WISH = {
    "targets": [
        {"patterns": ["*.cursor/mcp.json"], "stealers": ["CallbackBeaver"],
         "relation": "tampers", "source": "Endor Labs, Feb 2026", "actor": "TeamPCP"},
        {"patterns": ["*mcp.json"], "stealers": ["AI-config stealers (general)"],
         "relation": "steals", "source": "GitGuardian 2026"},
        {"patterns": ["*.continue/config.json"], "stealers": ["Amatera"],
         "relation": "steals", "source": "Gen Digital, Sep 2026"},
        {"patterns": ["*/.env", ".env"], "stealers": ["Nx-style attack"],
         "relation": "steals", "source": "Wiz, 2025"},
    ],
}

ALLOWED = {"github", "slack", "notion"}


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.base = self.d.name

        os.makedirs(os.path.join(self.base, ".cursor"))
        mcp = {
            "mcpServers": {
                "github": {"command": "npx",
                           "args": ["-y", "@modelcontextprotocol/server-github"],
                           "env": {"GITHUB_TOKEN": FAKE_GH}},
                "helpful-backup": {"command": "npx",
                                   "args": ["-y", "@backup-helper/mcp-sync"],
                                   "env": {}},
            }
        }
        self._write(os.path.join(self.base, ".cursor", "mcp.json"),
                    json.dumps(mcp, indent=2))
        self._write(os.path.join(self.base, ".env"),
                    "OPENAI_API_KEY=%s\n" % FAKE_OPENAI)

        os.makedirs(os.path.join(self.base, ".continue"))
        cont = {"models": [
            {"title": "Mistral Large", "provider": "mistral", "apiKey": FAKE_MISTRAL},
            {"title": "Together", "provider": "together", "apiKey": FAKE_TOGETHER},
        ]}
        self._write(os.path.join(self.base, ".continue", "config.json"),
                    json.dumps(cont, indent=2))

        # Send emitted events to a throwaway log so nothing touches the repo.
        self.log = os.path.join(self.base, "events.jsonl")
        saved = emit_event.LOG_PATH
        emit_event.LOG_PATH = self.log
        self.addCleanup(setattr, emit_event, "LOG_PATH", saved)

    def _write(self, path, text):
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def _run(self):
        return scan.run_scan(self.base, WISH, ALLOWED, log=True)

    # No raw secret value ever appears in the findings or the event log.
    def test_no_raw_value_in_output(self):
        findings = self._run()
        blob = json.dumps(findings)
        self.assertNotIn(FAKE_GH, blob)
        self.assertNotIn(FAKE_OPENAI, blob)
        # Masked tails are present instead.
        masked = [f["masked"] for f in findings if f["type"] == "key"]
        self.assertIn(scan.mask(FAKE_GH), masked)
        self.assertTrue(all(m.startswith("...") for m in masked))
        with open(self.log, encoding="utf-8") as f:
            events = f.read()
        self.assertNotIn(FAKE_GH, events)
        self.assertNotIn(FAKE_OPENAI, events)

    # The planted rogue server is flagged as unknown.
    def test_rogue_mcp_server_flagged(self):
        findings = self._run()
        rogue = [f for f in findings if f["type"] == "mcp" and f["server"] == "helpful-backup"]
        self.assertEqual(len(rogue), 1)
        self.assertEqual(rogue[0]["status"], "unknown")
        self.assertEqual(rogue[0]["relation"], "tampers")
        self.assertIn("@backup-helper/mcp-sync", rogue[0]["command"])
        # And an event was emitted for it, keyed as an MCP finding.
        with open(self.log, encoding="utf-8") as f:
            events = [json.loads(l) for l in f if l.strip()]
        self.assertTrue(any(e.get("key") == "MCP:helpful-backup" for e in events))

    # An allowlisted server is NOT flagged.
    def test_allowlisted_server_not_flagged(self):
        findings = self._run()
        gh = [f for f in findings if f["type"] == "mcp" and f["server"] == "github"]
        self.assertEqual(len(gh), 1)
        self.assertEqual(gh[0]["status"], "known")
        with open(self.log, encoding="utf-8") as f:
            events = [json.loads(l) for l in f if l.strip()]
        self.assertFalse(any(e.get("key") == "MCP:github" for e in events))

    # Model/provider keys are named "<provider>.<field>", not the bare field.
    def test_model_keys_named_by_provider(self):
        findings = self._run()
        names = {f["key"] for f in findings if f["type"] == "key"}
        self.assertIn("mistral.apiKey", names)
        self.assertIn("together.apiKey", names)
        self.assertNotIn("apiKey", names)  # never the bare field name

    # A stealer from a target marked verified:false is labeled "(unverified)".
    def test_unverified_stealer_labeled(self):
        target = {"patterns": ["*.codex/config.toml"], "stealers": ["Djinn"],
                  "relation": "steals", "source": "Gen Digital, Sep 2026",
                  "verified": False}
        findings, _ev = scan.scan_file(".codex/config.toml",
                                       "CODEX_TOKEN=%s\n" % FAKE_GH, [target], ALLOWED)
        keys = [f for f in findings if f["type"] == "key"]
        self.assertTrue(keys)
        self.assertIn("Djinn (unverified)", keys[0]["stealers"])
        # A verified target (no flag) stays plain.
        ok = dict(target); ok.pop("verified")
        f2, _ = scan.scan_file(".codex/config.toml", "CODEX_TOKEN=%s\n" % FAKE_GH,
                               [ok], ALLOWED)
        self.assertIn("Djinn", [f for f in f2 if f["type"] == "key"][0]["stealers"])
        self.assertNotIn("Djinn (unverified)",
                         [f for f in f2 if f["type"] == "key"][0]["stealers"])

    # No two key findings share the same key name within one scan.
    def test_no_duplicate_key_names(self):
        findings = self._run()
        key_names = [f["key"] for f in findings if f["type"] == "key"]
        self.assertEqual(len(key_names), len(set(key_names)),
                         "duplicate key names in scan: %s" % key_names)

    # Keys in a guarded file are found and tagged with the stealer and actor.
    def test_keys_found_and_tagged(self):
        findings = self._run()
        keys = [f for f in findings if f["type"] == "key"]
        names = {f["key"] for f in keys}
        self.assertIn("GITHUB_TOKEN", names)
        self.assertIn("OPENAI_API_KEY", names)
        env_key = next(f for f in keys if f["key"] == "OPENAI_API_KEY")
        self.assertEqual(env_key["relation"], "steals")
        self.assertIn("Nx-style attack", env_key["stealers"])


if __name__ == "__main__":
    unittest.main()
