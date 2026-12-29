"""Unit, E2E, and dogfooding self-audit tests for is-it-trash."""
from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from is_it_trash.checks import audit_repo, is_valid_iban, is_valid_tckn, read_png_dimensions
from is_it_trash.installer import install_pre_push_hook, install_skill, uninstall_skill


def _make_png_header(w: int, h: int, pad: int = 5000) -> bytes:
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + ihdr + b"\x00" * pad


class TestIsItTrashEngines(unittest.TestCase):
    def test_catches_broken_svg_xml_and_blank_png(self):
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / "assets").mkdir()
            (r / "README.md").write_text("# Demo\n![x](assets/bad.svg)\n" + "a" * 220, encoding="utf-8")
            (r / "assets" / "bad.svg").write_text('<svg aria-label="A & B"></svg>', encoding="utf-8")
            (r / "assets" / "social-preview.png").write_bytes(_make_png_header(800, 400, pad=100))

            rep = audit_repo(r, force_profile_mode=True)
            codes = {f.code for f in rep.findings}
            self.assertIn("SVG_BROKEN_XML", codes)
            self.assertIn("PNG_SUSPICIOUSLY_BLANK", codes)
            self.assertIn("SOCIAL_PREVIEW_SIZE", codes)
            self.assertGreater(rep.critical_count, 0)

    def test_png_ihdr_reader(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ok.png"
            p.write_bytes(_make_png_header(1280, 640))
            self.assertEqual(read_png_dimensions(p), (1280, 640))

    def test_catches_leaked_env_api_key_local_path_and_blocklist(self):
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / "README.md").write_text("# Test\n" + "x" * 220, encoding="utf-8")
            (r / ".env").write_text("SECRET=1\n", encoding="utf-8")
            fake_key = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
            fake_path = "/" + "Users/" + "secretperson/work/code.py"
            (r / "main.py").write_text(
                f'KEY = "{fake_key}"\nP = "{fake_path}"\nPROJECT = "TopSecretCodename"\n',
                encoding="utf-8",
            )

            rep = audit_repo(r, blocklist=["topsecretcodename"])
            codes = {f.code for f in rep.findings}
            self.assertIn("TRACKED_ENV", codes)
            self.assertIn("GITHUB_TOKEN", codes)
            self.assertIn("LOCAL_MACHINE_PATH", codes)
            self.assertIn("BLOCKLIST_HIT", codes)
            self.assertEqual(rep.verdict, "CERTIFIED TRASH — DO NOT PUSH")

    def test_catches_ubuntu_py39_ci_trap_and_fake_zero_dep_claim(self):
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / ".github" / "workflows").mkdir(parents=True)
            (r / "README.md").write_text(
                "# Cool\nZero dependencies! Pure stdlib!\n```bash\npython app.py\n```\n" + "x" * 180,
                encoding="utf-8",
            )
            (r / "app.py").write_text("import requests\nimport sys\n_ = sys.stdin.read()\n", encoding="utf-8")
            (r / ".github" / "workflows" / "ci.yml").write_text(
                'jobs:\n  t:\n    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n        python-version: ["3.9", "3.12"]\n',
                encoding="utf-8",
            )

            rep = audit_repo(r)
            codes = {f.code for f in rep.findings}
            self.assertIn("UBUNTU_PY39_TRAP", codes)
            self.assertIn("CI_MISSING_FAIL_FAST_FALSE", codes)
            self.assertIn("WINDOWS_STDIO_ENCODING", codes)
            self.assertIn("FAKE_ZERO_DEPENDENCY_CLAIM", codes)

    def test_catches_broken_readme_links_and_placeholders(self):
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / "README.md").write_text(
                "# Demo\nClone https://github.com/YOUR_USERNAME/demo\n![hero](assets/nope.png)\n" + "a" * 200,
                encoding="utf-8",
            )
            rep = audit_repo(r, force_profile_mode=True)
            codes = {f.code for f in rep.findings}
            self.assertIn("BROKEN_LOCAL_LINK", codes)
            self.assertIn("README_PLACEHOLDER", codes)

    def test_pii_validators_math_and_synthetic_allowlist(self):
        self.assertTrue(is_valid_tckn("10000000146"))
        self.assertFalse(is_valid_tckn("10000000145"))
        self.assertTrue(is_valid_iban("TR330006100519786457841326"))
        self.assertFalse(is_valid_iban("TR330006100519786457841325"))
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / "README.md").write_text(
                "# Demo\nSynthetic fixture 10000000146 and TR330006100519786457841326\n"
                "Suppressed key ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6 # is-it-trash: ignore\n" + "x" * 180,
                encoding="utf-8",
            )
            rep = audit_repo(r, force_profile_mode=True)
            self.assertEqual(rep.critical_count, 0)

    def test_install_hook_and_skill_isolated(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            (repo / ".git" / "hooks").mkdir(parents=True)
            (repo / ".git" / "hooks" / "pre-push").write_text("#!/bin/sh\necho old\n", encoding="utf-8")

            res = install_pre_push_hook(repo)
            self.assertTrue(res["installed"])
            self.assertTrue((repo / ".git" / "hooks" / "pre-push.backup-before-is-it-trash").is_file())

            fake_home = tmp / "home"
            sk = install_skill(antigravity=True, claude=True, home_override=fake_home)
            self.assertEqual(len(sk["installed_skills"]), 2)
            rem = uninstall_skill(antigravity=True, claude=True, home_override=fake_home)
            self.assertTrue(rem["antigravity_skill"])
            self.assertTrue(rem["claude_skill"])

    def test_dogfooding_self_audit_and_cli_json(self):
        inst = ROOT / "install.py"
        r = subprocess.run(
            [sys.executable, str(inst), "audit", str(ROOT), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["critical_count"], 0)
        self.assertEqual(data["score"], 100, msg=json.dumps(data["findings"], indent=2))
        self.assertEqual(data["verdict"], "CERTIFIED NOT TRASH (MINT)")


if __name__ == "__main__":
    unittest.main()
