# 2. Stop Claude Code agents from reading your secrets

A Claude Code `PreToolUse` hook that blocks the agent from:
- reading or searching `.env`, `*.pem`, credentials, `.ssh`, `.aws` and AI tool configs (`mcp.json`, `.claude.json`, `.continue/`, `.codex/`…)
- shell commands that print those files or dump secrets (`cat .env`, `Get-Content .env`, `printenv`, `op read`…)
- writing or editing text that contains a raw key

If the hook itself errors, it blocks (fails closed).

**Tested on:** Windows 11, PowerShell and Bash tools.

## Steps

1. **Copy these into your project**, keeping the paths:
   ```
   .claude/hooks/guard_secrets.py
   .claude/settings.json
   krampus/krampus_secrets.py
   krampus/wish_list.json
   ```
   If your project already has `.claude/settings.json`, merge the `hooks` and `permissions.deny` sections instead of replacing the file.
2. **Check the Python command** in `.claude/settings.json`: it uses `py` (Windows). On macOS or Linux, change it to `python3`.
3. **Restart Claude Code** in your project folder and run `/hooks`. ✅ The guard is listed under PreToolUse.
4. **Test it** with a fake key:
   ```
   OPENAI_API_KEY=sk-proj-FAKE0000aaaa1111bbbb2222cccc3333dddd
   ```
   saved as `.env`, then ask Claude Code:
   - "read .env" → ✅ blocked
   - "show .env with cat" → ✅ blocked
   - "read README.md" → ✅ works

## Good to know
- It is a **guardrail, not a sandbox**: it matches paths and commands, so a deliberately obfuscated command could get past it. It keeps the agent away from secrets during normal work.
- `.env.example` and similar templates stay readable.
- Destructive Krampus commands (`move_secret.py --apply`, `reset_demo.py --yes`, `pin_scripts.py`) are only relevant if you also use the owls (guide 3).
