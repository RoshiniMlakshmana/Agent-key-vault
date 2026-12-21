# 3. Run the full owl demo

Runs every owl against `demo_home`, a fake home folder with **fake keys**, and shows it live on the Night watch dashboard.

## You need
- Windows 11, Python 3.12+ (`py`), Git
- [Claude Code](https://docs.claude.com/en/docs/claude-code/overview)
- [1Password](https://1password.com) desktop app + [1Password CLI](https://developer.1password.com/docs/cli/) (`winget install AgileBits.1Password.CLI`), with **Settings → Developer → Integrate with 1Password CLI** turned on
- A 1Password vault named **`krampus`** (`op vault create krampus`) for demo items only

## How it fits together
Every owl writes one line per action into `events.jsonl` (the shared notebook). The dashboard server reads that file every second and animates it.

| Window | Runs | You type in it? |
|---|---|---|
| Claude Code | The owls and your `!` commands | Yes |
| PowerShell (normal) | Dashboard server | No, start it and leave it |
| PowerShell (Administrator) | Watch owl, optional | No, start it and leave it |
| Browser | `http://127.0.0.1:8787/owl_watch.html` | Just watch |

In Claude Code, `!` commands use **forward slashes**: `! py krampus/bandit.py`.

## Setup (once)
```powershell
git clone https://github.com/RoshiniMlakshmana/krampus-mode
cd krampus-mode
py krampus\pin_scripts.py
```

## Run it
1. **Dashboard** (normal PowerShell, leave running):
   `py nightwatch\serve_events.py` → open `http://127.0.0.1:8787/owl_watch.html`, badge says **Live**.
2. **Optional Watch owl** (Administrator PowerShell, leave running):
   `powershell -ExecutionPolicy Bypass -File krampus\watch_setup.ps1`, then `py krampus\watch.py`.
3. **In Claude Code**, one at a time:
   ```
   ! py krampus/reset_demo.py --yes
   Use the patrol agent to scan.
   ! py krampus/bandit.py
   Use the locksmith agent to plan the lock.
   ! py krampus/move_secret.py --apply
   ! py krampus/bandit.py
   ! py krampus/mcp_check.py
   Use the scribe agent to write the report.
   ```
   ✅ Bandit before: real keys reachable. After: 0 real keys, only `op://` references. `mcp_check` shows the locked MCP servers still get their keys.
4. **Prove `.env` still works** (normal PowerShell):
   `op run --env-file=demo_home\project\.env -- py krampus\app_check.py`
5. **Clean up the Watch owl** (Administrator PowerShell): Ctrl+C, then
   `powershell -ExecutionPolicy Bypass -File krampus\watch_setup.ps1 -Undo`

## Why only an agent can't lock keys
`move_secret.py --apply` is denied to Claude Code agents in auto mode and background subagents; you type it yourself, and 1Password asks you to approve. See [AGENT_IDENTITY.md](../AGENT_IDENTITY.md).
