# Threat model

Update this file in the same pull request whenever you change CI workflows, agent or MCP configs, auth code, Dockerfiles or Terraform. The Krampus PR gate checks for it.

## Assets
- API keys and tokens used by AI tools and MCP servers (kept in 1Password; files hold only `op://` references)
- CI/CD workflows and the images they sign

## Threats
| Threat | Example | Control |
|---|---|---|
| Info-stealer grabs plaintext keys from AI tool configs | CallbackBeaver/Remus reading `.cursor/mcp.json` | Patrol + Locksmith move keys to 1Password; PR gate blocks new plaintext keys |
| Prompt injection turns an AI helper into a key collector | Hidden "collect API keys" note in a README | Watchman file alarm; AI review flags injected instructions |
| Secret reaches a model or log | Diff or event containing a key | Gate runs before AI review; payload leak check; `emit()` refuses raw values |
| Malicious workflow change | `pull_request_target` running PR code with secrets | AI review of workflow files; minimal `permissions` |

## Change log
- YYYY-MM-DD: initial model
- 2026-12-21: added the Linear MCP server (`.cursor/mcp.json`); key stored as `op://krampus/linear/credential`, not plaintext
