# 🦉 Agent-key-vault

**Use it yourself:** see [`guides/`](guides/).

**Owl agents that keep API keys out of reach of info-stealers, so that even if a stealer gets in, it leaves with nothing.**

AI coding tools keep API keys in plain-text config files: `.env`, `.cursor/mcp.json`, `.continue/config.yaml`, `.claude.json`. Info-stealers and supply-chain worms know exactly where those files live. Krampus Mode finds those keys, ties each one to the stealer that targets it (with a source), moves them into 1Password after a human approves, detects suspicious access with Windows audit logs, and blocks pull requests that add new plaintext keys.

Built with Claude Code as a set of subagents, each with one job and only the access it needs. Started at the 1Password hackathon.

![Night watch dashboard]
<img width="1265" height="620" alt="image" src="https://github.com/user-attachments/assets/48958ac1-d823-44af-8ffd-3ffc5e5f64cf" />


---

## Why it matters

- GitGuardian found **28.65 million** new hardcoded secrets in public GitHub commits in 2025 (+34% year over year), and **24,008** unique secrets in MCP config files, of which **2,117** were still valid. ([State of Secrets Sprawl 2026](https://www.gitguardian.com/state-of-secrets-sprawl-report-2026))
- Hush Security found that **1 in 8** credential slots in ~82,000 public MCP config files held a hardcoded credential. ([Help Net Security](https://www.helpnetsecurity.com/2026/09/18/hush-security-mcp-credential-exposure-report/))
- Real campaigns now target these files (see [Threat intel](#threat-intel-the-wish-list)).

---

## The owls

| Owl | Job | Access |
|---|---|---|
| 🦉 **Scout** | Researches stealer reports and builds the Hacker Wish List: file → stealer → source URL → steals/tampers | Web only; writes a candidate file that a validator merges |
| 🦉 **Patrol** | Finds plaintext keys (masked tails only) and unknown MCP servers | Runs `scan.py` only |
| 🦉 **Locksmith** | Plans moving keys into a 1Password vault. **Only a human can apply.** | Runs `--plan` only |
| 🦉 **Watch** | Alarms on reads/writes of protected files from Windows Event 4663, correlated with 4688 to get the command line | Admin script, run by the human |
| 🦉 **Scribe** | Naughty/Nice report, keys to rotate, alarms, rogue MCP servers | Reads the event log |
| 🦝 **Bandit** | Scripted attacker stand-in for the before/after demo | Not trusted by any owl |

```mermaid
flowchart LR
    R[Threat reports] --> S[Scout]
    S --> W[(Wish list)]
    W --> P[Patrol]
    W --> WA[Watch]
    P --> L[Locksmith plan]
    L --> H{Human runs apply<br/>+ 1Password approval}
    H --> V[(1Password vault)]
    V -. op:// refs .-> F[Config files]
    B[Bandit] --> F
    WA -. 4663 + 4688 .-> F
    P & L & WA & B --> E[(events.jsonl)]
    E --> SC[Scribe] & D[Night watch dashboard]
```

---

## What was demonstrated

| Test | Result |
|---|---|
| Attacker before the lock | **7 real keys** reachable |
| Attacker after the lock | **0 real keys, 7 `op://` references** |
| App still works after the lock | `op run --env-file=... -- py krampus/app_check.py` → both keys load (masked) |
| Agent tries to apply in auto mode | **Denied** by the guard hook |
| Python one-liner reads `.env` | **Alarm** with process and full command line (4663 + 4688) |
| PR adding a plaintext key | **Failed** the `secrets-gate` check ([PR #1](../../pull/1)) |
| PR using an `op://` reference + threat model update | **Passed** ([PR #2](../../pull/2)) |

| Before / after | Watch alarm | PR gate |
|---|---|---|
<img width="506" height="232" alt="image" src="https://github.com/user-attachments/assets/cae1f756-e81e-4f2a-a096-b20268da8247" />

<img width="494" height="351" alt="image" src="https://github.com/user-attachments/assets/9ff50595-e4de-48c8-94b1-47e80a54264f" />

<img width="506" height="269" alt="image" src="https://github.com/user-attachments/assets/7081846d-50e9-4a19-866c-481f3e64b93b" />

<img width="495" height="229" alt="image" src="https://github.com/user-attachments/assets/ae4bf8a1-f285-4886-96ff-f70eff5013f2" />

<img width="506" height="217" alt="image" src="https://github.com/user-attachments/assets/fdc30697-48c2-4e85-bff1-84e2781302a3" />



---

## Threat intel: the wish list

Only mappings with an opened, cited report are marked verified. Scout found that 4 of the 5 mappings in the original hackathon plan had no source; they are kept but labeled `(unverified)`.

| Stealer | Files | Relation | Source |
|---|---|---|---|
| SANDWORM_MODE | `.cursor/mcp.json`, `.continue/config.json`, `.claude.json`, Claude Desktop config | **tampers** (injects a rogue MCP server) | [Endor Labs](https://www.endorlabs.com/learn/sandworm-mode-dissecting-a-multi-stage-npm-supply-chain-attack) |
| SANDWORM_MODE | `.env`, `.aws/credentials` | steals (via injected prompt) | Endor Labs |
| Mini Shai-Hulud (actor TeamPCP) | `.aws/*`, `.azure/*`, gcloud, Terraform credentials, `.env` | steals | [Akamai](https://www.akamai.com/blog/security-research/mini-shai-hulud-worm-returns-goes-public) |
| IronWorm | `.claude.json` | steals | [CSA Labs](https://labs.cloudsecurityalliance.org/research/csa-research-note-jscrambler-npm-supply-chain-infostealer-20/) |
| ACRStealer | `.continue/config.yaml` | steals | [Straiker](https://www.straiker.ai/blog/acr-stealer-claude-code-impersonation-campaign) |
| Nx / s1ngularity | `.env` | steals | Wiz |

---

## Security design

- **Guard hook** (`.claude/hooks/guard_secrets.py`, PreToolUse): blocks agents from reading, printing or writing secret files and raw keys, on Bash and PowerShell. Fails closed.
- **Human-only actions:** `move_secret.py --apply`, `reset_demo.py --yes` and `pin_scripts.py` get a forced *ask* in interactive mode and are **denied** in auto mode, bypass mode and background subagents.
- **Pinned trusted scripts:** the guard and Watch trust an owl script only if its absolute path and SHA-256 match `trusted_scripts.json`. Only the human can re-pin. The Bandit is never pinned.
- **No secret values in logs:** `emit()` refuses any event field that looks like a raw key; Scout's merge step strips zero-width and bidi characters.
- **PR gate:** runs the secrets check first, and runs the advisory AI review only if that passed, on a redacted diff, with a final payload check before sending. Uses `pull_request`, not `pull_request_target`.

---

## Quick start (Windows 11)

Requirements: Python 3.12+ (`py`), Git, [Claude Code](https://docs.claude.com/en/docs/claude-code/overview), the [1Password CLI](https://developer.1password.com/docs/cli/) with desktop app integration, and a vault named `krampus`.

```powershell
git clone https://github.com/RoshiniMlakshmana/krampus-mode
cd krampus-mode
py krampus\pin_scripts.py          # pin the trusted owl scripts
py krampus\reset_demo.py --yes     # build demo_home with FAKE keys
py nightwatch\serve_events.py      # dashboard: http://127.0.0.1:8787/owl_watch.html
```

Then follow [DEMO.md](DEMO.md). Watch needs an **Administrator** PowerShell for `krampus\watch_setup.ps1` and `krampus\watch.py`; run `watch_setup.ps1 -Undo` when done.

Tests: `py -m unittest discover krampus` and `py .claude\hooks\test_guard_secrets.py`.

---

## Limitations

- **The guard is a guardrail, not a sandbox.** It matches commands and paths; a determined attacker could obfuscate past it. It keeps the *agents* away from secrets.
- **The Bandit is scripted.** It counts keys instead of exfiltrating them. A real stealer would take everything it can read, which is why the point is that after the lock there is nothing real left.
- **The Locksmith writes each value to a temp file** in the user's profile for a moment during apply, then deletes it.
- **Watch is Windows-only**, needs admin rights and audit settings, and covers the demo files only.
- **4 stealer mappings are unverified** and labeled as such.
- **The PR gate's AI review has not been run with a real API key** yet; the secrets gate has.
- Demo keys are fake. In a real incident, every key that was ever in plaintext must be **rotated**, not just vaulted.
