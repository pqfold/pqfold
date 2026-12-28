# SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
# SPDX-License-Identifier: AGPL-3.0-or-later

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_release_bundle.py"
RELEASE_DOCS = (
    "SECURITY.md",
    "pqfold_v2_cpp/docs/audit_pack/sbom.cdx.json",
    "pqfold_v2_cpp/docs/audit_pack/AUDIT_SCOPE.md",
    "pqfold_v2_cpp/docs/audit_pack/APPSEC_BRIEF.md",
    "pqfold_v2_cpp/THIRD_PARTY_NOTICES.md",
    "pqfold_v2_cpp/COMMERCIAL_LICENSING.md",
    "pqfold_v2_cpp/docs/audit_pack/VERIFICATION_SUMMARY.md",
    "pqfold_v2_cpp/docs/audit_pack/R13_TIMING_ANALYSIS.md",
    "pqfold_v2_cpp/docs/RELEASE_NOTES_V2_4_0.md",
    "pqfold_v2_cpp/docs/RELEASE_NOTES_V2_4_1.md",
    "pqfold_v2_cpp/docs/assets/arena-v22-comparison.svg",
)


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class ReleaseBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="pqfold-release-test-")
        self.base = Path(self.temporary.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "--quiet")
        git(self.repo, "config", "user.name", "Release Bundle Test")
        git(self.repo, "config", "user.email", "release-bundle-test")
        self._create_fixture()
        git(self.repo, "add", ".")
        git(self.repo, "commit", "--quiet", "-m", "fixture")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _create_fixture(self) -> None:
        core_paths = [
            f"src/internal/fixture_{index:02}.cpp" for index in range(20)
        ] + [
            f"src/internal/fixture_{index:02}.hpp" for index in range(20)
        ] + ["include/pqfold_v2.h"]
        rows = []
        for index, name in enumerate(core_paths):
            line_count = 187 if index < 11 else 186
            contents = b"core fixture line\n" * line_count
            path = self.repo / "pqfold_v2_cpp" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
            rows.append(
                f"| `{name}` | {line_count} | "
                f"`{hashlib.sha256(contents).hexdigest()}` |"
            )

        scope = (
            "# Audit scope fixture\n\n"
            "This fixture records 41 critical files and 7,637 lines.\n\n"
            "| File | Lines | SHA-256 |\n|---|---:|---|\n"
            + "\n".join(rows)
            + "\n"
        )
        scope_path = self.repo / "pqfold_v2_cpp/docs/audit_pack/AUDIT_SCOPE.md"
        scope_path.parent.mkdir(parents=True, exist_ok=True)
        scope_path.write_text(scope, encoding="utf-8", newline="\n")

        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {
                "component": {
                    "type": "library",
                    "bom-ref": "pkg:generic/pqfold-v2@2.4.1",
                    "name": "pqfold_v2",
                    "version": "2.4.1",
                    "purl": "pkg:generic/pqfold-v2@2.4.1",
                    "licenses": [{"expression": "AGPL-3.0-or-later"}],
                },
                "properties": [
                    {
                        "name": "pqfold:coreScope",
                        "value": "41 files; 7637 lines; see AUDIT_SCOPE.md",
                    }
                ],
            },
            "components": [],
            "dependencies": [
                {"ref": "pkg:generic/pqfold-v2@2.4.1", "dependsOn": []}
            ],
        }
        sbom_path = self.repo / "pqfold_v2_cpp/docs/audit_pack/sbom.cdx.json"
        sbom_path.write_text(
            json.dumps(sbom, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        for relative in RELEASE_DOCS:
            path = self.repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.write_text(
                    f"Release bundle fixture: {relative}\n",
                    encoding="utf-8",
                    newline="\n",
                )

    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=self.repo,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_reproducible_archive_and_bundle(self) -> None:
        output = self.base / "bundle-repro"
        result = self.run_cli(
            "--version",
            "2.4.1",
            "--ref",
            "HEAD",
            "--output-dir",
            str(output),
            "--check-reproducible",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Reproducibility check: PASS (2/2)", result.stdout)
        archive = output / "pqfold-v2.4.1-src.tar.gz"
        self.assertTrue(archive.is_file())
        manifest = json.loads((output / "RELEASE_MANIFEST.json").read_text())
        self.assertEqual(manifest["core_inventory_files"], 41)
        self.assertEqual(manifest["core_inventory_lines"], 7637)
        self.assertTrue((output / "SECURITY.md").is_file())
        self.assertTrue((output / "RELEASE_NOTES_V2_4_0.md").is_file())
        self.assertTrue((output / "RELEASE_NOTES_V2_4_1.md").is_file())
        self.assertTrue((output / "arena-v22-comparison.svg").is_file())
        self.assertFalse((output / "assets").exists())
        self.assertEqual(manifest["abi_exports"], 13)
        sums = (output / "SHA256SUMS.txt").read_text(encoding="utf-8")
        self.assertIn("  arena-v22-comparison.svg", sums)

    @unittest.skipUnless((REPO_ROOT / ".git").exists(), "needs a Git checkout")
    def test_committed_repository_is_releasable(self) -> None:
        cmake = (REPO_ROOT / "pqfold_v2_cpp/CMakeLists.txt").read_text(encoding="utf-8")
        version = re.search(r" VERSION (\d+\.\d+\.\d+) ", cmake)[1]
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--version", version, "--ref", "HEAD",
             "--output-dir", str(self.base / "bundle-real")],
            cwd=REPO_ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_refuses_output_inside_repository(self) -> None:
        output = self.repo / "nested-bundle"
        result = self.run_cli("--output-dir", str(output))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside the Git repository", result.stderr)
        self.assertFalse(output.exists())

    def test_rejects_outdated_core_line_count(self) -> None:
        scope_path = self.repo / "pqfold_v2_cpp/docs/audit_pack/AUDIT_SCOPE.md"
        scope = scope_path.read_text(encoding="utf-8")
        scope_path.write_text(scope.replace(" | 186 | ", " | 185 | ", 1),
                              encoding="utf-8", newline="\n")
        git(self.repo, "add", str(scope_path))
        git(self.repo, "commit", "--quiet", "-m", "stale scope")
        result = self.run_cli("--output-dir", str(self.base / "stale-bundle"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected 7637", result.stderr)

    def test_verify_bundle_and_external_attachment(self) -> None:
        output = self.base / "bundle-verify"
        attachment = self.base / "arena-evidence.bin"
        attachment.write_bytes(b"fixture external evidence\n")
        result = self.run_cli(
            "--output-dir",
            str(output),
            "--attach",
            str(attachment),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        verify = self.run_cli("--output-dir", str(output), "--verify")
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertTrue(
            (output / "external-attachments/arena-evidence.bin").is_file()
        )

        (output / "external-attachments/arena-evidence.bin").write_bytes(b"tampered")
        tampered = self.run_cli("--output-dir", str(output), "--verify")
        self.assertNotEqual(tampered.returncode, 0)
        self.assertIn("mismatch", tampered.stderr)


if __name__ == "__main__":
    unittest.main()
