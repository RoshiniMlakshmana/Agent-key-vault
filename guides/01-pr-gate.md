# 1. Add the PR gate to your repo

Every pull request is checked for plaintext API keys in the lines it adds. A finding fails the `secrets-gate` check, names the key (masked, e.g. `…abcd`) and the stealers that target that file. An optional AI security review runs afterwards on a redacted diff, only if the gate passed.

**Tested:** a PR adding a Linear key to `.cursor/mcp.json` failed the check; the same change using an `op://` reference passed.

## Steps

1. **Copy these into your repo**, keeping the paths:
   ```
   .github/workflows/krampus-pr.yml
   krampus/pr_check.py
   krampus/ai_review.py
   krampus/krampus_secrets.py
   krampus/emit_event.py
   krampus/wish_list.json
   THREAT_MODEL.md
   ```
2. **Commit and push** to your default branch.
3. **Make the check required** so a failing PR can't be merged:
   GitHub repo → **Settings → Rules → Rulesets → New branch ruleset** → target the default branch → **Require status checks to pass** → add `secrets-gate` → **Create**.
4. **Test it:** open a PR that adds a fake key, for example a `.cursor/mcp.json` with
   `"LINEAR_API_KEY": "lin_api_FAKEfakeFAKEfake0123456789abcd"`.
   ✅ The **Checks** tab shows `secrets-gate` failed, with an annotation naming `LINEAR_API_KEY (…abcd)`.

## Optional: AI security review

Settings → **Secrets and variables → Actions**:
- Variables: `LLM_PROVIDER` = `claude`, `openai` or `grok`; `LLM_MODEL` = the model name for that provider; optional `REVIEW_MODE` = `advisory` (default) or `required`.
- Secret: `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or `XAI_API_KEY`.

Without these, the review step skips and the gate still works. PRs from forks never receive your secrets.

## Customize
- **Which files and stealers:** edit `krampus/wish_list.json`.
- **Threat model check:** risky paths are listed under `risky_paths` in the wish list. Set the repo variable `THREAT_MODEL_MODE=required` to fail PRs that change them without updating `THREAT_MODEL.md`.

## What to do when it fires
Move the key into a secrets manager, reference it instead (e.g. `op://vault/item/field`), and **rotate the key**: once pushed, it is in the branch history.
