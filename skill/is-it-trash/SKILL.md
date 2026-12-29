---
name: is-it-trash
description: "Pre-push GitHub repository auditor for Google Antigravity and Claude Code. Run before every public push or release to catch broken SVGs, blank PNGs, secret/PII/local-path leaks, Ubuntu/Windows CI traps, personal git emails, and fake zero-dependency claims."
user-invocable: true
---

# is-it-trash — Pre-Push GitHub Repository Gate

Run this gate before any public `git push`, GitHub release, or repository handoff.

## 1. Run Audit
```bash
python3 install.py audit . --fail-under 90
```
- Exit `0` with `CERTIFIED NOT TRASH (MINT)` = ready to push.
- Exit `1` (`CRITICAL` leak or score below threshold) = **STOP. Fix every finding before pushing.**

## 2. Hard Zero-Push Blockers
Never push if any of these fail:
- `secrets_and_leaks` < `25/25` (tracked `.env`, API keys, `/Users/...` machine path, PII, custom `--blocklist`)
- `SVG_BROKEN_XML` or `PNG_SUSPICIOUSLY_BLANK` (renders broken image icon on GitHub)
- `BROKEN_LOCAL_LINK` in `README.md`
- `UBUNTU_PY39_TRAP` or `FAKE_ZERO_DEPENDENCY_CLAIM`

## 3. Optional Automation
- Install local `.git/hooks/pre-push` gate: `python3 install.py install-hook .`
- Generate PR Markdown scorecard: `python3 install.py audit . --markdown`
