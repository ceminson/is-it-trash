"""CLI entrypoint for is-it-trash."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from . import __version__
from .checks import RepoAuditReport, audit_repo
from .installer import install_pre_push_hook, install_skill, uninstall_skill


def _render_text(rep: RepoAuditReport) -> str:
    lines: list[str] = []
    mode = "profile/docs" if rep.is_profile_or_docs else "code"
    lines.append(f"is-it-trash v{__version__} — Pre-Push GitHub Repo Auditor")
    lines.append(f"Repo    : {rep.repo_name} ({mode} | {rep.files_scanned} files scanned)")
    lines.append(f"Score   : {rep.score}/{rep.max_score}")
    lines.append(f"Verdict : {rep.verdict}")
    lines.append("")
    lines.append("Category Breakdown:")
    for cat in rep.categories:
        bar_len = round((cat.score / max(cat.max_score, 1)) * 10)
        bar = "#" * bar_len + "-" * (10 - bar_len)
        lines.append(f"  [{cat.status:<4}] {cat.name:<22} {cat.score:>2}/{cat.max_score:<2} [{bar}]")

    if rep.findings:
        lines.append("")
        lines.append(f"Findings ({len(rep.findings)}):")
        for f in rep.findings:
            loc = f" ({f.path}" + (f":{f.line})" if f.line else ")") if f.path else ""
            lines.append(f"  [{f.severity:<8}] {f.code}{loc}: {f.message}")
    else:
        lines.append("")
        lines.append("Findings (0): Zero leaks, valid SVG/PNG assets, clean CI, mint hygiene.")
    return "\n".join(lines)


def _render_markdown(rep: RepoAuditReport) -> str:
    lines = [
        f"## `is-it-trash` Report — `{rep.repo_name}`",
        "",
        f"- **Score:** `{rep.score}/{rep.max_score}`",
        f"- **Verdict:** **{rep.verdict}**",
        f"- **Files Scanned:** `{rep.files_scanned}` (`CRITICAL: {rep.critical_count}`, `ERROR: {rep.error_count}`, `WARN: {rep.warn_count}`)",
        "",
        "| Category | Score | Status |",
        "|---|---:|---|",
    ]
    for cat in rep.categories:
        lines.append(f"| `{cat.name}` | `{cat.score}/{cat.max_score}` | `{cat.status}` |")
    if rep.findings:
        lines += ["", "### Findings", ""]
        for f in rep.findings:
            loc = f" `{f.path}`" if f.path else ""
            lines.append(f"- **[{f.severity}]** `{f.code}`{loc}: {f.message}")
    return "\n".join(lines)


def _run_demo() -> int:
    print(f"is-it-trash v{__version__} — Live Demo (Synthetic Trash Repo vs. Self-Audit)\n")
    with tempfile.TemporaryDirectory() as td:
        trash = Path(td) / "definitely-not-ready"
        (trash / "assets").mkdir(parents=True)
        (trash / ".github" / "workflows").mkdir(parents=True)
        (trash / "README.md").write_text(
            "# My Repo\nZero dependencies!\n![broken](assets/missing.png)\n![badsvg](assets/hero.svg)\n",
            encoding="utf-8",
        )
        (trash / "assets" / "hero.svg").write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" width="400" height="100" aria-label="A & B"></svg>',
            encoding="utf-8",
        )
        (trash / ".env").write_text("SECRET_TOKEN=demo\n", encoding="utf-8")
        fake_local = "/" + "Users/" + "johndoe_private/Desktop/secret.txt"
        (trash / "app.py").write_text(
            f'import requests\nLOCAL = "{fake_local}"\n',
            encoding="utf-8",
        )
        (trash / ".github" / "workflows" / "ci.yml").write_text(
            'jobs:\n  test:\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n        python-version: ["3.9", "3.12"]\n',
            encoding="utf-8",
        )
        print("=== 1) Auditing a synthetic trash repo ===")
        print(_render_text(audit_repo(trash)))

    print("\n=== 2) Dogfooding: is-it-trash auditing ITSELF ===")
    self_root = Path(__file__).resolve().parent.parent
    self_rep = audit_repo(self_root)
    print(_render_text(self_rep))
    return 0 if self_rep.critical_count == 0 and self_rep.score >= 90 else 1


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8-sig", errors="replace")

    ap = argparse.ArgumentParser(
        prog="is-it-trash",
        description="Is your GitHub repo trash? Zero-dependency pre-push auditor for secrets, SVGs, CI traps, and fake zero-dep claims.",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    p_au = sub.add_parser("audit", help="Audit a local repository before git push")
    p_au.add_argument("path", nargs="?", default=".", type=Path, help="Repository path (default: current directory)")
    p_au.add_argument("--json", action="store_true", help="Output structured JSON")
    p_au.add_argument("--markdown", action="store_true", help="Output Markdown report for PR comments")
    p_au.add_argument("--fail-under", type=int, default=75, help="Exit 1 if score is below threshold (default: 75)")
    p_au.add_argument("--strict", action="store_true", help="Exit 1 on ANY finding (even WARN)")
    p_au.add_argument("--profile", action="store_true", help="Treat as profile/docs-only repository")
    p_au.add_argument("--blocklist", type=Path, help="Path to newline-separated blocked words file")

    sub.add_parser("demo", help="Run live demo: synthetic trash repo vs. self-audit")

    p_hk = sub.add_parser("install-hook", help="Install a .git/hooks/pre-push gate in a repo")
    p_hk.add_argument("path", nargs="?", default=".", type=Path)

    p_sk = sub.add_parser("install-skill", help="Install is-it-trash skill into Antigravity and Claude Code")
    p_sk.add_argument("--antigravity", action="store_true")
    p_sk.add_argument("--claude", action="store_true")

    p_un = sub.add_parser("uninstall-skill", help="Remove installed skill copies")
    p_un.add_argument("--antigravity", action="store_true")
    p_un.add_argument("--claude", action="store_true")

    args = ap.parse_args(argv)

    if args.cmd == "demo":
        return _run_demo()

    if args.cmd == "install-hook":
        res = install_pre_push_hook(args.path)
        print("[OK] Installed pre-push gate:", json.dumps(res))
        return 0

    if args.cmd == "install-skill":
        both = not args.antigravity and not args.claude
        res = install_skill(antigravity=both or args.antigravity, claude=both or args.claude)
        print("[OK] Installed skill:", json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "uninstall-skill":
        both = not args.antigravity and not args.claude
        res = uninstall_skill(antigravity=both or args.antigravity, claude=both or args.claude)
        print("[OK] Removed skill:", json.dumps(res))
        return 0

    if args.cmd == "audit":
        bl: list[str] = []
        if args.blocklist and args.blocklist.is_file():
            bl = args.blocklist.read_text(encoding="utf-8-sig", errors="ignore").splitlines()
        rep = audit_repo(args.path, blocklist=bl, force_profile_mode=args.profile)
        if args.json:
            print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
        elif args.markdown:
            print(_render_markdown(rep))
        else:
            print(_render_text(rep))

        if rep.critical_count > 0 or rep.score < args.fail_under:
            return 1
        if args.strict and (rep.error_count > 0 or rep.warn_count > 0):
            return 1
        return 0

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
