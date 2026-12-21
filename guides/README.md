# Use Krampus Mode yourself

Pick the guide that matches what you want to do.

| Guide | What you get | Status |
|---|---|---|
| [1. Add the PR gate to your repo](01-pr-gate.md) | Pull requests that add a plaintext API key fail a check, tagged with the stealer that targets that file | ✅ Ready, tested on GitHub Actions |
| [2. Stop Claude Code agents from reading your secrets](02-claude-code-guard.md) | A hook that blocks Claude Code from reading `.env` and AI config files, or writing raw keys | ✅ Ready, tested on Windows 11 |
| [3. Run the full owl demo](03-run-the-demo.md) | Scout, Patrol, Locksmith, Watch, Scribe and the Bandit on a fake home folder, with the live dashboard | ✅ Ready (demo only) |
| Scan your real machine | Find real plaintext keys on your laptop, read-only | 🔜 Planned |

The demo folder (`demo_home`) holds **fake keys only**. Nothing in guides 1–3 touches the real files in your home folder.
