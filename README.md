# Krampus Mode: PR gate + Night watch dashboard

Krampus Mode finds plaintext keys in AI tool configs, tags each one with the info-stealer that targets that file, locks it in 1Password, and proves no secret value reaches a model. This adds Project 5 (AI security review on every change): a GitHub Actions PR gate.

## What's here

| Path | What it does |
|---|---|
| `krampus/pr_check.py` | PR gate: scans only added lines for keys, tags each with stealers from `wish_list.json`, checks `THREAT_MODEL.md` was updated when risky files changed, fails the build on a key. Never prints a value. |
| `krampus/ai_review.py` | Advisory AI security review of the redacted diff. Provider is a setting: `claude`, `openai` or `grok`. Refuses to send if the payload still looks like it holds a key. |
| `krampus/krampus_secrets.py` | Shared detection, masking and redaction. |
| `krampus/wish_list.json` | Hacker Wish List from the Intel elf: file patterns → stealers → source. |
| `krampus/emit_event.py` | Writes dashboard events; refuses raw secrets. |
| `krampus/test_no_leak.py` | Tests: redaction, payload guard, emit guard, and an end-to-end PR in a throwaway git repo. |
| `.github/workflows/krampus-pr.yml` | Runs the gate, then the AI review only if the gate passed. |
| `THREAT_MODEL.md` | Starter threat model the gate checks for. |
| `nightwatch/owl_watch.html`, `nightwatch/serve_events.py` | The Night watch dashboard and its local live server. |

## Set up the PR gate

1. Copy `krampus/`, `.github/workflows/krampus-pr.yml` and `THREAT_MODEL.md` into your repo.
2. Repo **Settings → Secrets and variables → Actions**:
   - Variables: `LLM_PROVIDER` (`claude`, `openai` or `grok`), `LLM_MODEL` (model name for that provider), optional `REVIEW_MODE` (`advisory` default, or `required`), optional `THREAT_MODEL_MODE` (`advisory` default, or `required`).
   - Secret: the API key for your provider (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or `XAI_API_KEY`).
3. Open a PR. Start in advisory mode, tune on a few PRs, then make the `secrets-gate` job a required status check in branch protection. Flip `REVIEW_MODE=required` once false positives are low.
4. Pin the actions to full commit SHAs, like the rest of your pipeline.

Run locally: `python krampus/pr_check.py --base main` and `python -m unittest krampus/test_no_leak.py`.

## Design decisions

- **Gate before review.** A diff that still holds a key is never sent to any model, even redacted.
- **Block means rotate.** Once a key is pushed, it is in branch history: moving it to 1Password is not enough.
- **`pull_request`, not `pull_request_target`.** PR code never runs with repo secrets. Fork PRs get no API key, so the AI review skips and the gate still runs.
- **Untrusted diff.** The review prompt treats the diff as data and reports instructions inside it as prompt injection (the Bandit's README trick).

## Dashboard

Download each workflow's `nightwatch-*-events` artifact and drop the `events.jsonl` on the dashboard, or run `python3 nightwatch/serve_events.py` locally for live mode.
