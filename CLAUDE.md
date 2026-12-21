# Krampus Mode

Owl agents protect API keys in AI tool config files (`.cursor/mcp.json`, `.continue/config.json`,
`.codex/config.toml`, `.env`, `claude_desktop_config.json`) from info-stealers. They find plaintext
keys, tag each with the stealer that targets that file (`krampus/wish_list.json`), move them into
1Password as `op://` references, and prove no secret value ever reaches a model. A GitHub Actions PR
gate (`krampus/pr_check.py` + `ai_review.py`) blocks new plaintext keys on every change; the Night
watch dashboard (`nightwatch/owl_watch.html`) replays or lives-tails the events.

## The owls
- **scout** — intel: reads the Hacker Wish List, maps each config file to the stealer that wants it.
- **patrol** — finds plaintext keys in the targeted files.
- **locksmith** — moves found keys into 1Password (`op://` references), with approval.
- **watch** — sounds the alarm when an unknown process reads a guarded file.
- **scribe** — reports the round: naughty/nice, what to rotate, values sent to a model (always 0).

## Hard rules (never break these)
1. **No raw secrets.** No agent ever reads, logs, prints or sends a raw secret value. Only key
   *names*, masked tails (`...4f2a`), and `op://` references leave an agent. `emit_event._check`
   and `krampus_secrets.find_secrets` enforce this — don't route around them.
2. **Demo files stay in `.\demo_home`.** All demo victim files live under `.\demo_home`, pointed to
   by the `KRAMPUS_HOME` env var. Never touch, scan, or write the real user home folder. Set it per
   shell: `$env:KRAMPUS_HOME = "$PWD\demo_home"`.
3. **Every owl action emits an event.** Each action calls `krampus/emit_event.emit(agent, type, ...)`
   so `nightwatch/owl_watch.html` shows it. Set `$env:NIGHTWATCH_LOG = ".\events.jsonl"` first, then
   run `py nightwatch\serve_events.py` and open http://127.0.0.1:8787/owl_watch.html for live mode.

## Platform
- Windows 11, PowerShell. Use the **`py`** launcher (bare `python` is shadowed by the Microsoft Store
  stub on this machine), never `python3`. Use Windows paths (`krampus\...`, backslashes) in commands,
  hooks, and scripts; keep every script working on Windows.
- The PreToolUse secret guard (`.claude/hooks/guard_secrets.py`, matches Bash+PowerShell) blocks
  commands that read/print/copy secret files or dump secrets. A plain `py krampus/<script>.py ...`
  (git, pip, `py -m pytest`, ...) is allowed, but naming a secret file as an argument is allowed only
  for a **pinned** owl script — one whose current SHA-256 is in `krampus/trusted_scripts.json`
  (written by `py krampus/pin_scripts.py`); an edited, new, or look-alike script (e.g. `bandit.py`) is
  untrusted until re-pinned. `move_secret.py --apply`, `reset_demo.py --yes`, and `pin_scripts.py` are
  gated (ask interactively, deny in auto/background/bypass), and `trusted_scripts.json` / `pin_scripts.py`
  can't be edited through a file tool — re-pin only by running `py krampus/pin_scripts.py` yourself.

## Common commands
- Gate locally: `py krampus\pr_check.py --base main`
- Tests: `py krampus\test_no_leak.py` (or `py -m unittest krampus/test_no_leak.py` in your own shell)
- Dashboard (live): `py nightwatch\serve_events.py`
