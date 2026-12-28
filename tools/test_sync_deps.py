import contextlib
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import sync_deps


class ResolveLatestTests(unittest.TestCase):
    def test_annotated_tag_resolves_to_hashed_commit_archive(self):
        tag, commit = "a" * 40, "b" * 40
        archive = b"test archive"
        responses = {
            "releases/latest": {"tag_name": "v0.18.0", "draft": False, "prerelease": False},
            "git/ref/tags/v0.18.0": {"object": {"type": "tag", "sha": tag}},
            f"git/tags/{tag}": {"object": {"type": "commit", "sha": commit}},
        }
        with patch.object(sync_deps, "github_json", side_effect=responses.__getitem__), \
                patch.object(sync_deps, "urlopen", return_value=io.BytesIO(archive)) as download:
            self.assertEqual(sync_deps.resolve_latest(), {
                "version": "0.18.0", "ref": commit, "sha256": hashlib.sha256(archive).hexdigest(),
            })
        download.assert_called_once_with(
            f"https://codeload.github.com/open-quantum-safe/liboqs/tar.gz/{commit}", timeout=60)

    def test_rejects_unstable_release_without_downloading(self):
        for field in ("draft", "prerelease"):
            with self.subTest(field=field), \
                    patch.object(sync_deps, "github_json", return_value={
                        "draft": field == "draft", "prerelease": field == "prerelease",
                    }), patch.object(sync_deps, "urlopen") as download:
                with self.assertRaisesRegex(ValueError, "stable liboqs release"):
                    sync_deps.resolve_latest()
                download.assert_not_called()


class SyncTests(unittest.TestCase):
    def test_liboqs_bump_preserves_vectors_and_refreshes_audit_hash(self):
        repo = sync_deps.ROOT
        kat = Path("pqfold_v2/pqfold_v2_kat.json")
        paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=repo).decode().split("\0")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in filter(None, paths):
                source, target = repo / name, root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
            deps = json.loads((repo / "deps.json").read_text(encoding="utf-8"))
            before = json.loads((root / kat).read_text(encoding="utf-8"))
            major, minor, revision = sync_deps.version_tuple(deps["liboqs"]["version"])
            next_version = f"{major}.{minor}.{revision + 1}"
            deps["liboqs"].update(version=next_version, ref="a" * 40, sha256="b" * 64)
            stderr = io.StringIO()
            with patch.object(sync_deps, "ROOT", root), contextlib.redirect_stderr(stderr), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(sync_deps.sync(deps, apply=False))
                self.assertIn(sync_deps.GATE, stderr.getvalue())
                self.assertIn(kat.as_posix(), stderr.getvalue())
                self.assertTrue(sync_deps.sync(deps, apply=True), stderr.getvalue())
                self.assertTrue(sync_deps.sync(deps, apply=False), stderr.getvalue())
            before["meta"]["liboqs"] = next_version
            self.assertEqual(json.loads((root / kat).read_text(encoding="utf-8")), before)
            # The dependency bot's GITHUB_TOKEN cannot push workflow edits.
            for workflow in (repo / ".github/workflows").glob("*.yml"):
                self.assertEqual((root / ".github/workflows" / workflow.name).read_bytes(),
                                 workflow.read_bytes(), workflow.name)


if __name__ == "__main__":
    unittest.main()
