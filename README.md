# is-it-trash

[![CI](https://github.com/ceminson/is-it-trash/actions/workflows/ci.yml/badge.svg)](https://github.com/ceminson/is-it-trash/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-B0180E.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-211B16.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(stdlib)-54473D.svg)](is_it_trash/checks.py)

**A repo that audits repos before `git push` — and audits itself to `100/100` in CI.**

Zero external dependencies (Python 3.9+ stdlib only). Catches the embarrassing mistakes people ship to GitHub every single day: unescaped `&` breaking README SVGs, blank PNG screenshots, leaked API keys / `.env` / `/Users/yourname` paths, broken relative README links, Ubuntu 26.04 Python 3.9 CI crashes, Windows UTF-8 BOM bugs, exposed personal Gmail commit histories, and **fake "zero-dependency" claims caught via Python AST**.

[Turkce README](README.tr.md)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/demo-terminal-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/demo-terminal.svg" />
    <img src="assets/demo-terminal.svg" alt="is-it-trash synthetic trash repo vs self-audit demo" width="880" />
  </picture>
</p>

## 30-Second Quick Start (macOS, Windows, Linux)

```bash
git clone https://github.com/ceminson/is-it-trash.git
cd is-it-trash

# 1. Watch it roast a synthetic trash repo — then audit ITSELF (100/100)
python3 install.py demo

# 2. Audit any local repository before pushing
python3 install.py audit /path/to/your-repo

# 3. Output Markdown report for a PR comment or strict CI gate
python3 install.py audit /path/to/your-repo --markdown
python3 install.py audit /path/to/your-repo --strict --fail-under 90

# 4. Install as a local git pre-push gate (backs up any existing hook)
python3 install.py install-hook /path/to/your-repo

# 5. Install the is-it-trash skill into Google Antigravity & Claude Code
python3 install.py install-skill
```

*(On Windows, replace `python3` with `python`.)*

## The 8 Audit Engines (`100` Points)

| Engine | Weight | What It Catches |
|---|---:|---|
| **1. Secrets & Leaks** | `25` | Tracked `.env`, OpenAI/Anthropic/Google/GitHub/AWS/Slack keys, private keys, hardcoded local `/Users/...` paths, Mod-11 TCKN / Mod-97 IBAN leaks, custom `--blocklist` (fail-closed `CRITICAL`) |
| **2. SVG & Visual Assets** | `15` | Malformed SVG XML (e.g. unescaped `&` causing broken image icons on GitHub), corrupt PNG headers, suspiciously tiny/blank screenshots (`<4 KB`), non-`1280x640` OpenGraph cards (pure `struct` IHDR parser — zero Pillow!) |
| **3. README Integrity** | `15` | Missing/thin `README.md`, broken relative image/file links, leftover `YOUR_USERNAME` / `[TODO]` placeholders |
| **4. GitHub Actions CI Traps** | `15` | `ubuntu-latest` + Python `3.8`/`3.9` traps, missing `fail-fast: false`, outdated actions, Windows CI missing UTF-8 stdio `reconfigure` |
| **5. OSS Hygiene** | `10` | Missing `LICENSE` / `.gitignore` / `tests/`, tracked `.DS_Store` / `.pyc`, oversized binary blobs (`>5 MB`) |
| **6. Git Commit Privacy** | `10` | Personal email domains (`gmail.com`, `outlook.com`, etc.) accidentally leaked in commit author history instead of `users.noreply.github.com` |
| **7. AST Zero-Dep Verifier** | `5` | Parses every `.py` file with `ast` — catches syntax errors AND calls out repos whose README boasts *"zero dependencies"* while importing 3rd-party packages |
| **8. Showcase Polish** | `5` | Visual hero presence and runnable quickstart fenced code block |

## Verdicts
- **`90–100` (0 Critical):** `CERTIFIED NOT TRASH (MINT)`
- **`75–89` (0 Critical):** `SHIPPABLE (MINOR POLISH)`
- **`50–74` or Errors:** `NEEDS WORK BEFORE PUSH`
- **`0–49` or Critical Leak:** `CERTIFIED TRASH — DO NOT PUSH`

## Tests & Self-Audit
```bash
python3 -m unittest discover -s tests -v
python3 install.py audit . --strict --fail-under 100
```

## License
[MIT](LICENSE)
