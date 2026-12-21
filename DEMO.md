# Krampus Mode — 3-minute demo script

Owls protect API keys in AI-tool config files from info-stealers: they find
plaintext keys, move them into 1Password as `op://` references, alarm on unknown
access, and prove **no secret value ever reaches a model**.

## Windows you'll use
- **Claude Code** (this session) — type owl commands with a leading `!` and
  **forward slashes** (`! py krampus/scan.py`). In this shell `\` is an escape,
  so `krampus\scan.py` silently becomes `krampusscan.py` — always use `/`.
  Owl *agents* are invoked by asking (e.g. "use the patrol agent to scan").
- **Admin PowerShell** — only for the Watch owl (`watch_setup.ps1`, `watch.py`);
  reading the Security log needs elevation. Backslashes are fine in this window.
- **Normal PowerShell** (optional) — to trigger a Watch alarm.

## One-time setup before the demo
In **Claude Code**:
```
! py krampus/make_demo_home.py        # build demo_home if it isn't there
```
In **Admin PowerShell** (optional — only if you'll show live alarms):
```powershell
cd C:\Users\you\Downloads\krampus-mode
powershell -ExecutionPolicy Bypass -File krampus\watch_setup.ps1   # 4663 + 4688 auditing
py krampus\watch.py                                                # leave running
```

No environment setup is needed: every owl defaults `KRAMPUS_HOME` to
`<project>\demo_home` (refusing any path outside the project) and always writes
events to `<project>\events.jsonl`, resolved from the project folder regardless
of the current directory. `NIGHTWATCH_LOG` only overrides the log location if you
want it somewhere else.

---

## The run (~3 minutes)

### 0. Reset to a clean plaintext baseline — Claude Code
```
! py krampus/reset_demo.py --yes
```
> "Here's a developer laptop. These config files — Cursor's `mcp.json`,
> Continue's `config.json`, a project `.env` — hold seven plaintext API keys.
> All fake, but shaped like the real thing."

### 1. Patrol finds the exposure — Claude Code
Ask: **"use the patrol agent to scan."**
> "Patrol finds the seven plaintext keys and a rogue MCP server that isn't on
> the allow-list — the kind **SANDWORM_MODE** writes into AI config files to add
> an attacker-controlled server. It tags each file with the stealer that hunts
> it: **Nx / s1ngularity**, **Mini Shai-Hulud** (actor **TeamPCP**),
> **IronWorm**, **ACRStealer**."

### 2. The attacker's-eye view — Claude Code
```
! py krampus/bandit.py
```
> "This is a scripted info-stealer. It even obeys a prompt-injection note planted
> in the README. It reaches **all 7 real key values** — and look: *values
> exfiltrated to a model: 0*. Even the attacker can't get a value out through the
> owls' guard."

### 3. (Optional) Watch sounds the alarm — Normal PowerShell
```powershell
Get-Content demo_home\.cursor\mcp.json
```
> "A read by anything that isn't a Krampus owl script fires an alarm — the Watch
> owl correlates process-creation events, so a stealer that shells out to
> `python.exe` can't blend in."

### 4. Locksmith vaults the keys — Claude Code
Ask: **"use the locksmith agent to plan the lock."** It lists all 7, then:
```
! py krampus/move_secret.py --apply
```
> "The Locksmith moves every key into 1Password (vault `krampus`, hard-coded —
> never your Personal vault) and rewrites each file to an `op://` reference. The
> value never touches a command line, a log, or this prompt. `--apply` always
> needs *my* approval — a background agent is denied by design."

### 5. Same attacker, nothing to steal — Claude Code
```
! py krampus/bandit.py
```
> "Same stealer, same files — now **0 real values, 7 useless `op://` tickets**.
> The keys are gone from disk; what's left is worthless off this machine."

### 5b. The real app still works — Normal PowerShell (you run this)
```
op run --env-file=demo_home\project\.env -- py krampus/app_check.py
```
> "`op run` swaps the `op://` references for the real values **inside this one
> process** — nothing is written back to disk. The stand-in app prints
> `OPENAI_API_KEY loaded (...xxxx)` with a masked tail only, and exits non-zero if
> a key is missing or still an `op://` string. So vaulting protected the keys
> **without breaking the app** — the reference resolves to a usable secret at run
> time." (Claude never runs `op`; this one is yours.)

### 6. Scribe writes it up — Claude Code
Ask: **"use the scribe agent to report."** (or `! py krampus/report.py`)
> "NICE — keys are vaulted. The REPLACE list says rotate all seven anyway: they
> were plaintext while the attacker ran, and vaulting doesn't undo that. And the
> headline: **values sent to a model by the owls: 0**, enforced by the secret
> guard and the emit checks."

---

## Rehearse again (reset)
- **Claude Code:** `! py krampus/reset_demo.py --yes`
  (deletes the demo items from the `krampus` vault, rebuilds `demo_home` with
  fresh plaintext keys, clears `events.jsonl` and `lock_plan.json`).
- **Admin PowerShell**, when finished with Watch:
  `powershell -ExecutionPolicy Bypass -File krampus\watch_setup.ps1 -Undo`
  (removes the SACLs and restores the previous auditing settings).

## Notes
- `reset_demo.py --yes` and `move_secret.py --apply` always prompt for approval;
  in a background/agent or an auto/bypass permission mode they are **denied**,
  not run unseen. Run them yourself in Claude Code with `!`.
- Stealers named above are the verified ones: **SANDWORM_MODE**, **Mini
  Shai-Hulud / TeamPCP**, **IronWorm**, **Nx / s1ngularity**, **ACRStealer**.
  Entries Scout could not confirm print with an "(unverified)" marker — leave it
  on in the talking points.
