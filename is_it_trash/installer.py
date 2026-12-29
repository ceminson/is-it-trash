"""Safe installers for git pre-push hook and Antigravity / Claude Code skill."""
from __future__ import annotations

import os
import shutil
import stat
import sys
from pathlib import Path
from typing import Optional

SKILL_NAME = "is-it-trash"
HOOK_MARKER = "# managed-by: is-it-trash"


def _home(override: Optional[Path] = None) -> Path:
    return override if override is not None else Path.home()


def install_pre_push_hook(repo_path: Path) -> dict[str, object]:
    """Install a local .git/hooks/pre-push gate without overwriting unrelated custom hooks."""
    repo = repo_path.resolve()
    hooks_dir = repo / ".git" / "hooks"
    if not hooks_dir.is_dir():
        raise FileNotFoundError(f"Not a git repository: {repo}")

    hook_file = hooks_dir / "pre-push"
    if hook_file.exists():
        existing = hook_file.read_text(encoding="utf-8", errors="ignore")
        if HOOK_MARKER not in existing:
            backup = hooks_dir / "pre-push.backup-before-is-it-trash"
            shutil.copy2(hook_file, backup)

    launcher = Path(__file__).resolve().parent.parent / "install.py"
    py = sys.executable or "python3"
    script = (
        "#!/usr/bin/env sh\n"
        f"{HOOK_MARKER}\n"
        f'"{py}" "{launcher}" audit "." --fail-under 75\n'
    )
    hook_file.write_text(script, encoding="utf-8")
    if os.name != "nt":
        hook_file.chmod(hook_file.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return {"hook": str(hook_file), "installed": True}


def install_skill(
    antigravity: bool = True,
    claude: bool = True,
    home_override: Optional[Path] = None,
) -> dict[str, list[str]]:
    home = _home(home_override)
    src = Path(__file__).resolve().parent.parent / "skill" / SKILL_NAME
    installed: list[str] = []

    if antigravity:
        dst = home / ".gemini" / "config" / "skills" / SKILL_NAME
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dst, dirs_exist_ok=True)
        installed.append(str(dst))

    if claude:
        dst = home / ".claude" / "skills" / SKILL_NAME
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dst, dirs_exist_ok=True)
        installed.append(str(dst))

    return {"installed_skills": installed}


def uninstall_skill(
    antigravity: bool = True,
    claude: bool = True,
    home_override: Optional[Path] = None,
) -> dict[str, bool]:
    home = _home(home_override)
    res = {"antigravity_skill": False, "claude_skill": False}
    if antigravity:
        p = home / ".gemini" / "config" / "skills" / SKILL_NAME
        if p.exists():
            shutil.rmtree(p)
            res["antigravity_skill"] = True
    if claude:
        p = home / ".claude" / "skills" / SKILL_NAME
        if p.exists():
            shutil.rmtree(p)
            res["claude_skill"] = True
    return res
