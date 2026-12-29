"""8-engine local-first GitHub repository auditor (Python 3.9+ stdlib only).

Checks before `git push`:
1. Secret, PII, tracked .env & hardcoded local machine path leaks (fail-closed CRITICAL)
2. SVG XML well-formedness & PNG IHDR dimensions / blank-screenshot detection
3. README existence, relative links/images integrity & leftover template placeholders
4. GitHub Actions CI landmines (Ubuntu Python 3.9 trap, fail-fast, outdated actions, Windows UTF-8)
5. Open-source hygiene (LICENSE, .gitignore, SECURITY.md, junk binaries, oversized blobs)
6. Git privacy & commit hygiene (exposed personal email in commit history)
7. Packaging & AST-verified "zero-dependency" claim enforcement
8. Showcase polish (visual hero, runnable quickstart, license mention)
"""
from __future__ import annotations

import ast
import os
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Optional

SKIP_DIRS = frozenset({
    ".git", "__pycache__", ".venv", "venv", "env", "node_modules",
    "dist", "build", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
})

CODE_EXTS = frozenset({
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java",
    ".c", ".cpp", ".h", ".rb", ".php", ".sh", ".ps1", ".swift", ".kt",
})

TEXT_EXTS = frozenset({
    ".py", ".md", ".txt", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg",
    ".svg", ".html", ".htm", ".css", ".js", ".ts", ".tsx", ".jsx", ".sh",
    ".bat", ".ps1", ".env", ".gitignore", ".gitattributes", ".xml", ".csv",
})

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{24,}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
]

LOCAL_PATH_RE = re.compile(r"(?:/Users/([A-Za-z0-9._-]+)/|C:\\Users\\([A-Za-z0-9._-]+)\\)")
SAFE_EXAMPLE_USERS = frozenset({
    "user", "username", "yourname", "your-name", "alice", "bob", "dev",
    "example", "runner", "runneradmin", "name", "me", "you", "admin",
})

TCKN_RE = re.compile(r"(?<!\d)([1-9]\d{10})(?!\d)")
TR_IBAN_RE = re.compile(r"\bTR\d{2}(?:[ ]?\d{4}){5}[ ]?\d{2}\b", re.IGNORECASE)
SAFE_SYNTHETIC_TCKNS = frozenset({"10000000146", "11111111110"})
SAFE_SYNTHETIC_IBANS = frozenset({"TR330006100519786457841326"})

PERSONAL_EMAIL_DOMAINS = frozenset({
    "gmail.com", "hotmail.com", "outlook.com", "yahoo.com", "icloud.com", "live.com", "proton.me",
})

JUNK_FILENAMES = frozenset({".DS_Store", "Thumbs.db", "desktop.ini"})

# Fallback stdlib list for Python 3.9 (Python 3.10+ provides sys.stdlib_module_names)
_FALLBACK_STDLIB = frozenset({
    "abc", "argparse", "ast", "base64", "collections", "contextlib", "copy", "csv",
    "ctypes", "dataclasses", "datetime", "decimal", "difflib", "email", "enum",
    "errno", "fnmatch", "functools", "gc", "getpass", "glob", "gzip", "hashlib",
    "heapq", "hmac", "html", "http", "importlib", "inspect", "io", "ipaddress",
    "itertools", "json", "logging", "math", "mimetypes", "multiprocessing", "os",
    "pathlib", "pickle", "platform", "plistlib", "pprint", "queue", "random", "re",
    "secrets", "shlex", "shutil", "signal", "site", "socket", "sqlite3", "ssl",
    "stat", "statistics", "string", "struct", "subprocess", "sys", "sysconfig",
    "tarfile", "tempfile", "textwrap", "threading", "time", "tomllib", "traceback",
    "types", "typing", "unicodedata", "unittest", "urllib", "uuid", "venv",
    "warnings", "weakref", "webbrowser", "xml", "zipfile", "zlib", "__future__",
})

STDLIB_MODULES: frozenset[str] = getattr(sys, "stdlib_module_names", _FALLBACK_STDLIB)


@dataclass
class Finding:
    category: str
    severity: str  # CRITICAL, ERROR, WARN, INFO
    code: str
    message: str
    path: str = ""
    line: int = 0
    penalty: int = 0


@dataclass
class CategoryScore:
    name: str
    score: int
    max_score: int
    status: str  # PASS, WARN, FAIL


@dataclass
class RepoAuditReport:
    repo_path: str
    repo_name: str
    is_profile_or_docs: bool
    files_scanned: int
    score: int
    max_score: int
    verdict: str
    critical_count: int
    error_count: int
    warn_count: int
    categories: list[CategoryScore] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def is_valid_tckn(digits: str) -> bool:
    if len(digits) != 11 or not digits.isdigit() or digits[0] == "0":
        return False
    d = [int(c) for c in digits]
    d10 = ((sum(d[0:9:2]) * 7) - sum(d[1:8:2])) % 10
    d11 = sum(d[:10]) % 10
    return d[9] == d10 and d[10] == d11


def is_valid_iban(raw: str) -> bool:
    cleaned = re.sub(r"\s+", "", raw).upper()
    if len(cleaned) != 26 or not cleaned.startswith("TR") or not cleaned[2:].isdigit():
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(expanded) % 97 == 1


def read_png_dimensions(path: Path) -> Optional[tuple[int, int]]:
    """Read PNG (width, height) directly from 24-byte IHDR header without Pillow."""
    try:
        with path.open("rb") as f:
            head = f.read(24)
        if len(head) < 24 or head[:8] != b"\x89PNG\r\n\x1a\n" or head[12:16] != b"IHDR":
            return None
        w, h = struct.unpack(">II", head[16:24])
        return (w, h)
    except OSError:
        return None


def _is_git_repo(root: Path) -> bool:
    return (root / ".git").exists()


def _collect_repo_files(root: Path) -> list[Path]:
    """Return tracked + non-ignored repo files (uses git ls-files when available)."""
    if _is_git_repo(root):
        r = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
        )
        if r.returncode == 0 and r.stdout:
            out: list[Path] = []
            for rel_bytes in r.stdout.split(b"\x00"):
                if not rel_bytes:
                    continue
                rel = rel_bytes.decode("utf-8", errors="replace")
                p = root / rel
                if p.is_file():
                    out.append(p)
            if out:
                return sorted(out)

    # Fallback filesystem walk (non-git dir or empty git index)
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.is_file():
                out.append(p)
    return sorted(out)


def _is_text_file(p: Path) -> bool:
    if p.suffix.lower() in TEXT_EXTS:
        return True
    if p.name in {"LICENSE", "Makefile", "Dockerfile", ".gitignore", ".env"} or p.name.startswith(".env."):
        return True
    return False


def _rel(p: Path, root: Path) -> str:
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        return p.as_posix()


def _is_test_or_fixture(rel_path: str) -> bool:
    low = rel_path.lower()
    parts = set(low.split("/"))
    return bool(parts & {"tests", "test", "fixtures", "examples"}) or low.startswith("test_")


def _strip_fenced_code(md: str) -> str:
    out: list[str] = []
    in_fence = False
    for line in md.splitlines():
        if line.strip().startswith("```"):
            in_fence = not in_fence
            out.append("")
            continue
        out.append("" if in_fence else line)
    return "\n".join(out)


def _check_secrets_and_leaks(
    root: Path,
    files: list[Path],
    blocklist: list[str],
) -> tuple[CategoryScore, list[Finding]]:
    max_pts = 25
    findings: list[Finding] = []
    penalty = 0

    for p in files:
        rel = _rel(p, root)
        name_low = p.name.lower()

        if name_low == ".env" or (
            name_low.startswith(".env.")
            and not any(s in name_low for s in ("example", "sample", "template"))
        ):
            findings.append(Finding(
                "secrets_and_leaks", "CRITICAL", "TRACKED_ENV",
                f"Tracked environment secret file: {rel}", rel, 0, 25,
            ))
            penalty += 25
            continue

        if not _is_text_file(p) or p.stat().st_size > 2_000_000:
            continue

        text = p.read_text(encoding="utf-8", errors="ignore")
        in_tests = _is_test_or_fixture(rel)

        for lineno, line in enumerate(text.splitlines(), 1):
            if "is-it-trash: ignore" in line.lower():
                continue
            # Secret tokens (always checked outside tests unless clearly dummy)
            for code, pat in SECRET_PATTERNS:
                if pat.search(line):
                    if in_tests and any(tok in line.lower() for tok in ("dummy", "fake", "example", "test", "xxxx")):
                        continue
                    findings.append(Finding(
                        "secrets_and_leaks", "CRITICAL", code,
                        f"Potential live secret ({code}) detected", rel, lineno, 25,
                    ))
                    penalty += 25

            # Hardcoded local user paths
            for m in LOCAL_PATH_RE.finditer(line):
                uname = (m.group(1) or m.group(2) or "").lower()
                if uname and uname not in SAFE_EXAMPLE_USERS:
                    findings.append(Finding(
                        "secrets_and_leaks", "CRITICAL", "LOCAL_MACHINE_PATH",
                        f"Hardcoded local user path leaked ('{m.group(0)}')", rel, lineno, 15,
                    ))
                    penalty += 15

            # Custom blocklist terms
            low_line = line.lower()
            for term in blocklist:
                if term and term in low_line:
                    findings.append(Finding(
                        "secrets_and_leaks", "CRITICAL", "BLOCKLIST_HIT",
                        f"Blocked custom term matched ('{term}')", rel, lineno, 20,
                    ))
                    penalty += 20

            # Real PII (TCKN / TR IBAN) outside test suites
            if not in_tests:
                for tm in TCKN_RE.finditer(line):
                    cand = tm.group(1)
                    if cand not in SAFE_SYNTHETIC_TCKNS and is_valid_tckn(cand):
                        findings.append(Finding(
                            "secrets_and_leaks", "CRITICAL", "PII_TCKN",
                            "Valid Mod-11 Turkish National ID (TCKN) leaked outside tests",
                            rel, lineno, 20,
                        ))
                        penalty += 20
                for im in TR_IBAN_RE.finditer(line):
                    cand_iban = re.sub(r"\s+", "", im.group(0)).upper()
                    if cand_iban not in SAFE_SYNTHETIC_IBANS and is_valid_iban(cand_iban):
                        findings.append(Finding(
                            "secrets_and_leaks", "CRITICAL", "PII_TR_IBAN",
                            "Valid Mod-97 Turkish IBAN leaked outside tests",
                            rel, lineno, 20,
                        ))
                        penalty += 20

    score = max(0, max_pts - penalty)
    status = "PASS" if score == max_pts else "FAIL"
    return CategoryScore("secrets_and_leaks", score, max_pts, status), findings


def _check_svg_and_visuals(root: Path, files: list[Path]) -> tuple[CategoryScore, list[Finding]]:
    max_pts = 15
    findings: list[Finding] = []
    penalty = 0

    for p in files:
        rel = _rel(p, root)
        ext = p.suffix.lower()
        if ext == ".svg":
            try:
                tree = ET.parse(p)
                el = tree.getroot()
                if not (el.attrib.get("viewBox") or (el.attrib.get("width") and el.attrib.get("height"))):
                    findings.append(Finding(
                        "svg_and_visuals", "WARN", "SVG_NO_BOUNDS",
                        "SVG lacks explicit viewBox or width/height", rel, 1, 3,
                    ))
                    penalty += 3
            except ET.ParseError as exc:
                findings.append(Finding(
                    "svg_and_visuals", "CRITICAL", "SVG_BROKEN_XML",
                    f"Malformed SVG XML (renders broken image on GitHub): {exc}", rel, 1, 15,
                ))
                penalty += 15
        elif ext == ".png":
            size = p.stat().st_size
            dims = read_png_dimensions(p)
            if dims is None:
                findings.append(Finding(
                    "svg_and_visuals", "ERROR", "PNG_CORRUPT",
                    "Corrupt or non-PNG binary header", rel, 0, 10,
                ))
                penalty += 10
            else:
                w, h = dims
                if size < 4096 and w >= 400:
                    findings.append(Finding(
                        "svg_and_visuals", "ERROR", "PNG_SUSPICIOUSLY_BLANK",
                        f"Large PNG ({w}x{h}) is only {size} bytes — likely blank/broken render",
                        rel, 0, 10,
                    ))
                    penalty += 10
                if "social" in p.name.lower() or "opengraph" in p.name.lower():
                    if (w, h) != (1280, 640):
                        findings.append(Finding(
                            "svg_and_visuals", "WARN", "SOCIAL_PREVIEW_SIZE",
                            f"GitHub social preview should be 1280x640, found {w}x{h}",
                            rel, 0, 4,
                        ))
                        penalty += 4

    score = max(0, max_pts - penalty)
    status = "PASS" if score == max_pts else ("WARN" if score >= 10 else "FAIL")
    return CategoryScore("svg_and_visuals", score, max_pts, status), findings


def _check_readme_integrity(root: Path, files: list[Path]) -> tuple[CategoryScore, list[Finding]]:
    max_pts = 15
    findings: list[Finding] = []
    penalty = 0

    readme = next((p for p in files if _rel(p, root).lower() == "readme.md"), None)
    if readme is None:
        findings.append(Finding(
            "readme_integrity", "ERROR", "MISSING_README",
            "Repository has no root README.md", "", 0, 15,
        ))
        return CategoryScore("readme_integrity", 0, max_pts, "FAIL"), findings

    raw = readme.read_text(encoding="utf-8", errors="ignore")
    if len(raw.strip()) < 200:
        findings.append(Finding(
            "readme_integrity", "WARN", "THIN_README",
            f"README.md is very short ({len(raw.strip())} chars)", "README.md", 1, 5,
        ))
        penalty += 5

    stripped = _strip_fenced_code(raw)
    # Markdown links/images + HTML img src
    md_targets = re.findall(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)", stripped)
    html_targets = re.findall(r"""<(?:img|a)\b[^>]*?\b(?:src|href)=["']([^"']+)["']""", stripped, re.I)

    for target in md_targets + html_targets:
        t = target.strip()
        if not t or t.startswith(("http://", "https://", "mailto:", "#", "data:")):
            continue
        clean = t.split("#", 1)[0].split("?", 1)[0]
        if not clean:
            continue
        resolved = (root / clean).resolve()
        if not resolved.exists():
            findings.append(Finding(
                "readme_integrity", "ERROR", "BROKEN_LOCAL_LINK",
                f"README points to missing local asset/file: '{t}'", "README.md", 0, 8,
            ))
            penalty += 8

    for lineno, line in enumerate(stripped.splitlines(), 1):
        no_inline_code = re.sub(r"`[^`]+`", "", line)
        if re.search(r"\bYOUR_USERNAME\b|\busername/repo\b|\[TODO[:\]]", no_inline_code):
            findings.append(Finding(
                "readme_integrity", "WARN", "README_PLACEHOLDER",
                f"Template placeholder left in README: '{line.strip()[:60]}'",
                "README.md", lineno, 4,
            ))
            penalty += 4

    score = max(0, max_pts - penalty)
    status = "PASS" if score == max_pts else ("WARN" if score >= 10 else "FAIL")
    return CategoryScore("readme_integrity", score, max_pts, status), findings


def _check_ci_traps(
    root: Path,
    files: list[Path],
    is_profile_or_docs: bool,
) -> tuple[CategoryScore, list[Finding]]:
    max_pts = 15
    findings: list[Finding] = []
    penalty = 0

    if is_profile_or_docs:
        return CategoryScore("ci_traps", max_pts, max_pts, "PASS"), findings

    wf_files = [
        p for p in files
        if _rel(p, root).startswith(".github/workflows/") and p.suffix.lower() in {".yml", ".yaml"}
    ]
    if not wf_files:
        findings.append(Finding(
            "ci_traps", "WARN", "NO_CI_WORKFLOW",
            "No GitHub Actions workflow found in .github/workflows/", "", 0, 8,
        ))
        return CategoryScore("ci_traps", max_pts - 8, max_pts, "WARN"), findings

    has_windows_ci = False
    for wf in wf_files:
        rel = _rel(wf, root)
        txt = wf.read_text(encoding="utf-8", errors="ignore")
        if "windows-latest" in txt:
            has_windows_ci = True

        # Real-world Ubuntu 26.04 trap: ubuntu-latest no longer bundles Python 3.8/3.9
        if "ubuntu-latest" in txt and re.search(r"""["']3\.[89]["']|\b3\.[89]\b""", txt):
            findings.append(Finding(
                "ci_traps", "ERROR", "UBUNTU_PY39_TRAP",
                "ubuntu-latest (26.04) dropped Python 3.8/3.9 in setup-python — use 3.11+ or pin ubuntu-22.04",
                rel, 0, 8,
            ))
            penalty += 8

        if "matrix:" in txt and "fail-fast: false" not in txt:
            findings.append(Finding(
                "ci_traps", "WARN", "CI_MISSING_FAIL_FAST_FALSE",
                "Matrix workflow without 'fail-fast: false' hides sibling OS errors",
                rel, 0, 3,
            ))
            penalty += 3

        if re.search(r"actions/checkout@v[123]\b|actions/setup-python@v[1234]\b", txt):
            findings.append(Finding(
                "ci_traps", "WARN", "OUTDATED_GH_ACTION",
                "Outdated GitHub Action major version (upgrade to checkout@v4 / setup-python@v5)",
                rel, 0, 3,
            ))
            penalty += 3

    # Windows cp1252 subprocess / UTF-8 stdio trap detector
    if has_windows_ci:
        py_files = [p for p in files if p.suffix == ".py"]
        cli_files = [p for p in py_files if not _is_test_or_fixture(_rel(p, root))]
        uses_stdio = any("sys.stdin" in p.read_text(encoding="utf-8", errors="ignore") for p in cli_files)
        has_reconf = any("reconfigure(" in p.read_text(encoding="utf-8", errors="ignore") for p in cli_files)
        if uses_stdio and not has_reconf:
            findings.append(Finding(
                "ci_traps", "WARN", "WINDOWS_STDIO_ENCODING",
                "Windows CI enabled and CLI reads stdin without sys.stdout/stdin.reconfigure(encoding='utf-8')",
                "", 0, 4,
            ))
            penalty += 4

    score = max(0, max_pts - penalty)
    status = "PASS" if score == max_pts else ("WARN" if score >= 10 else "FAIL")
    return CategoryScore("ci_traps", score, max_pts, status), findings


def _check_oss_hygiene(
    root: Path,
    files: list[Path],
    is_profile_or_docs: bool,
) -> tuple[CategoryScore, list[Finding]]:
    max_pts = 10
    findings: list[Finding] = []
    penalty = 0

    rels_lower = {_rel(p, root).lower() for p in files}

    if not is_profile_or_docs:
        if not any(r in rels_lower for r in ("license", "license.md", "license.txt")):
            findings.append(Finding(
                "oss_hygiene", "ERROR", "MISSING_LICENSE",
                "No LICENSE file found (code defaults to all-rights-reserved)", "", 0, 5,
            ))
            penalty += 5
        if ".gitignore" not in rels_lower:
            findings.append(Finding(
                "oss_hygiene", "WARN", "MISSING_GITIGNORE",
                "No .gitignore file found", "", 0, 2,
            ))
            penalty += 2
        if not any(r.startswith(("tests/", "test/")) or r.startswith("test_") for r in rels_lower):
            findings.append(Finding(
                "oss_hygiene", "WARN", "NO_TESTS",
                "No tests/ directory or test files detected", "", 0, 3,
            ))
            penalty += 3

    for p in files:
        rel = _rel(p, root)
        if p.name in JUNK_FILENAMES or p.suffix in {".pyc", ".pyo"}:
            findings.append(Finding(
                "oss_hygiene", "ERROR", "JUNK_FILE_TRACKED",
                f"OS/build junk file inside repository: {rel}", rel, 0, 4,
            ))
            penalty += 4
        elif p.stat().st_size > 5 * 1024 * 1024:
            mb = p.stat().st_size / (1024 * 1024)
            findings.append(Finding(
                "oss_hygiene", "WARN", "OVERSIZED_BLOB",
                f"Large binary blob ({mb:.1f} MB) bloats git clones: {rel}", rel, 0, 4,
            ))
            penalty += 4

    score = max(0, max_pts - penalty)
    status = "PASS" if score == max_pts else ("WARN" if score >= 7 else "FAIL")
    return CategoryScore("oss_hygiene", score, max_pts, status), findings


def _check_git_hygiene(root: Path) -> tuple[CategoryScore, list[Finding]]:
    max_pts = 10
    findings: list[Finding] = []
    penalty = 0

    if not _is_git_repo(root):
        findings.append(Finding(
            "git_hygiene", "INFO", "NOT_A_GIT_REPO",
            "Directory is not initialized with git yet (skipped commit email privacy check)",
            "", 0, 0,
        ))
        return CategoryScore("git_hygiene", max_pts, max_pts, "PASS"), findings

    r = subprocess.run(
        ["git", "-C", str(root), "log", "-n", "25", "--format=%ae|%s"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if r.returncode == 0 and r.stdout.strip():
        exposed_domains: set[str] = set()
        for row in r.stdout.splitlines():
            email = row.split("|", 1)[0].strip().lower()
            if "@" in email:
                dom = email.rsplit("@", 1)[1]
                if dom in PERSONAL_EMAIL_DOMAINS:
                    exposed_domains.add(dom)
        if exposed_domains:
            findings.append(Finding(
                "git_hygiene", "WARN", "PERSONAL_EMAIL_IN_GIT_LOG",
                f"Personal email domain(s) exposed in git history ({', '.join(sorted(exposed_domains))}); prefer GitHub noreply email",
                ".git", 0, 6,
            ))
            penalty += 6

    score = max(0, max_pts - penalty)
    status = "PASS" if score == max_pts else ("WARN" if score >= 4 else "FAIL")
    return CategoryScore("git_hygiene", score, max_pts, status), findings


def _check_packaging_and_zero_dep(
    root: Path,
    files: list[Path],
    is_profile_or_docs: bool,
) -> tuple[CategoryScore, list[Finding]]:
    max_pts = 5
    findings: list[Finding] = []
    penalty = 0

    py_files = [p for p in files if p.suffix == ".py"]
    if is_profile_or_docs or not py_files:
        return CategoryScore("packaging_portability", max_pts, max_pts, "PASS"), findings

    # Check if README claims zero dependencies — verify via Python AST!
    readme = next((p for p in files if _rel(p, root).lower() == "readme.md"), None)
    claims_zero_dep = False
    if readme:
        rtxt = readme.read_text(encoding="utf-8", errors="ignore").lower()
        claims_zero_dep = bool(re.search(r"zero[\s-]dependenc|sifir\s+(?:harici\s+)?bagimlilik|stdlib\s+only", rtxt))

    # Local top-level module/package names inside the repo
    local_mods: set[str] = {p.stem for p in py_files}
    for p in py_files:
        rel_parts = _rel(p, root).split("/")
        if len(rel_parts) >= 2:
            local_mods.add(rel_parts[0])

    third_party_imports: dict[str, str] = {}
    for p in py_files:
        rel = _rel(p, root)
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="ignore"), filename=rel)
        except SyntaxError as exc:
            findings.append(Finding(
                "packaging_portability", "CRITICAL", "PYTHON_SYNTAX_ERROR",
                f"Python syntax error: {exc}", rel, exc.lineno or 1, 5,
            ))
            penalty += 5
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top not in STDLIB_MODULES and top not in local_mods:
                        third_party_imports.setdefault(top, rel)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                if top not in STDLIB_MODULES and top not in local_mods:
                    third_party_imports.setdefault(top, rel)

    if claims_zero_dep and third_party_imports:
        for mod, rel in sorted(third_party_imports.items()):
            findings.append(Finding(
                "packaging_portability", "ERROR", "FAKE_ZERO_DEPENDENCY_CLAIM",
                f"README claims zero dependencies, but '{rel}' imports non-stdlib module '{mod}'",
                rel, 0, 5,
            ))
            penalty += 5

    score = max(0, max_pts - penalty)
    status = "PASS" if score == max_pts else "FAIL"
    return CategoryScore("packaging_portability", score, max_pts, status), findings


def _check_showcase_polish(
    root: Path,
    files: list[Path],
    is_profile_or_docs: bool,
) -> tuple[CategoryScore, list[Finding]]:
    max_pts = 5
    findings: list[Finding] = []
    penalty = 0

    readme = next((p for p in files if _rel(p, root).lower() == "readme.md"), None)
    if readme is None:
        return CategoryScore("showcase_polish", 0, max_pts, "FAIL"), findings

    txt = readme.read_text(encoding="utf-8", errors="ignore")
    if not re.search(r"!\[[^\]]*\]\([^)]+\)|<img\s+", txt, re.I):
        findings.append(Finding(
            "showcase_polish", "WARN", "NO_VISUAL_HERO",
            "README has no visual hero image/SVG (repos with visuals convert far better)",
            "README.md", 0, 2,
        ))
        penalty += 2

    if not is_profile_or_docs and "```" not in txt:
        findings.append(Finding(
            "showcase_polish", "WARN", "NO_QUICKSTART_CODEBLOCK",
            "README has no fenced code block showing installation or usage",
            "README.md", 0, 3,
        ))
        penalty += 3

    score = max(0, max_pts - penalty)
    status = "PASS" if score == max_pts else "WARN"
    return CategoryScore("showcase_polish", score, max_pts, status), findings


def audit_repo(
    repo_path: str | Path,
    blocklist: Optional[Iterable[str]] = None,
    force_profile_mode: bool = False,
) -> RepoAuditReport:
    """Run full 8-engine audit on a local repository directory."""
    root = Path(repo_path).resolve()
    files = _collect_repo_files(root)
    bl = [t.strip().lower() for t in (blocklist or []) if t.strip() and not t.strip().startswith("#")]

    has_code = any(p.suffix.lower() in CODE_EXTS for p in files)
    is_profile_or_docs = force_profile_mode or (not has_code)

    categories: list[CategoryScore] = []
    findings: list[Finding] = []

    checks = [
        _check_secrets_and_leaks(root, files, bl),
        _check_svg_and_visuals(root, files),
        _check_readme_integrity(root, files),
        _check_ci_traps(root, files, is_profile_or_docs),
        _check_oss_hygiene(root, files, is_profile_or_docs),
        _check_git_hygiene(root),
        _check_packaging_and_zero_dep(root, files, is_profile_or_docs),
        _check_showcase_polish(root, files, is_profile_or_docs),
    ]
    for cat, flist in checks:
        categories.append(cat)
        findings.extend(flist)

    total = sum(c.score for c in categories)
    max_total = sum(c.max_score for c in categories)
    crit = sum(1 for f in findings if f.severity == "CRITICAL")
    errs = sum(1 for f in findings if f.severity == "ERROR")
    warns = sum(1 for f in findings if f.severity == "WARN")

    if crit > 0 or total < 50:
        verdict = "CERTIFIED TRASH — DO NOT PUSH"
    elif total < 75 or errs > 0:
        verdict = "NEEDS WORK BEFORE PUSH"
    elif total < 90:
        verdict = "SHIPPABLE (MINOR POLISH)"
    else:
        verdict = "CERTIFIED NOT TRASH (MINT)"

    return RepoAuditReport(
        repo_path=str(root),
        repo_name=root.name,
        is_profile_or_docs=is_profile_or_docs,
        files_scanned=len(files),
        score=total,
        max_score=max_total,
        verdict=verdict,
        critical_count=crit,
        error_count=errs,
        warn_count=warns,
        categories=categories,
        findings=findings,
    )
