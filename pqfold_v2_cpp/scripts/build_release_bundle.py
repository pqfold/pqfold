#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Build and verify deterministic source release bundles."""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path, PurePosixPath


VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$")
CORE_ROW_RE = re.compile(
    r"^\| `(src/internal/[^`]+|include/pqfold_v2\.h)` \| "
    r"([0-9]+) \| `([0-9a-f]{64})` \|$",
    re.MULTILINE,
)
RELEASE_DOCS = {
    "SECURITY.md": "SECURITY.md",
    "sbom.cdx.json": "pqfold_v2_cpp/docs/audit_pack/sbom.cdx.json",
    "AUDIT_SCOPE.md": "pqfold_v2_cpp/docs/audit_pack/AUDIT_SCOPE.md",
    "APPSEC_BRIEF.md": "pqfold_v2_cpp/docs/audit_pack/APPSEC_BRIEF.md",
    "THIRD_PARTY_NOTICES.md": "pqfold_v2_cpp/THIRD_PARTY_NOTICES.md",
    "COMMERCIAL_LICENSING.md": "pqfold_v2_cpp/COMMERCIAL_LICENSING.md",
    "VERIFICATION_SUMMARY.md": "pqfold_v2_cpp/docs/audit_pack/VERIFICATION_SUMMARY.md",
    "R13_TIMING_ANALYSIS.md": "pqfold_v2_cpp/docs/audit_pack/R13_TIMING_ANALYSIS.md",
    "RELEASE_NOTES_V2_4_0.md": "pqfold_v2_cpp/docs/RELEASE_NOTES_V2_4_0.md",
    "RELEASE_NOTES_V2_4_1.md": "pqfold_v2_cpp/docs/RELEASE_NOTES_V2_4_1.md",
    "arena-v22-comparison.svg": "pqfold_v2_cpp/docs/assets/arena-v22-comparison.svg",
}
CORE_LINES = 7637
SUMS_NAME = "SHA256SUMS.txt"
MANIFEST_NAME = "RELEASE_MANIFEST.json"


class BundleError(Exception):
    """A validation or packaging error suitable for a CLI diagnostic."""


def run_git(repo_root: Path, *args: str, input_bytes: bytes | None = None) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(repo_root), *args],
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise BundleError(f"git {' '.join(args)} failed: {message}")
    return result.stdout


def get_repo_root(start: Path) -> Path:
    result = subprocess.run(
        ["git", "-C", str(start), "rev-parse", "--show-toplevel"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        raise BundleError("run the packager from inside a Git working tree")
    return Path(os.fsdecode(result.stdout.strip())).resolve()


def ensure_output_is_external(output_dir: Path, repo_root: Path) -> Path:
    resolved = output_dir.resolve()
    root = repo_root.resolve()
    if resolved == root or root in resolved.parents:
        raise BundleError(f"output directory must be outside the Git repository: {resolved}")
    if resolved.exists() and not resolved.is_dir():
        raise BundleError(f"output path is not a directory: {resolved}")
    return resolved


def resolve_commit(repo_root: Path, ref: str) -> str:
    commit = run_git(repo_root, "rev-parse", "--verify", f"{ref}^{{commit}}")
    return commit.decode("ascii").strip()


def commit_timestamp(repo_root: Path, commit: str) -> int:
    raw = run_git(repo_root, "show", "-s", "--format=%ct", commit)
    try:
        return int(raw.decode("ascii").strip())
    except ValueError as exc:
        raise BundleError("could not read commit timestamp") from exc


def tree_entries(repo_root: Path, commit: str) -> list[tuple[str, str, str, str]]:
    raw = run_git(repo_root, "ls-tree", "-r", "-z", commit)
    entries: list[tuple[str, str, str, str]] = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        try:
            metadata, raw_path = record.split(b"\t", 1)
            mode, object_type, object_id = metadata.decode("ascii").split(" ")
            path = raw_path.decode("utf-8")
        except (UnicodeDecodeError, ValueError) as exc:
            raise BundleError("Git tree contains an unsupported path or entry") from exc
        if object_type != "blob" or mode not in {"100644", "100755", "120000"}:
            raise BundleError(f"unsupported Git tree entry: {path} ({mode} {object_type})")
        pure_path = PurePosixPath(path)
        if (
            pure_path.is_absolute()
            or "\\" in path
            or any(part in {"", ".", ".."} for part in pure_path.parts)
            or any(ord(char) < 32 for char in path)
        ):
            raise BundleError(f"unsafe or non-portable Git path: {path!r}")
        entries.append((path, mode, object_id, object_type))
    entries.sort(key=lambda entry: entry[0].encode("utf-8"))
    return entries


def cat_blobs(repo_root: Path, entries: list[tuple[str, str, str, str]]) -> list[bytes]:
    object_ids = [entry[2] for entry in entries]
    request = b"".join(object_id.encode("ascii") + b"\n" for object_id in object_ids)
    output = run_git(repo_root, "cat-file", "--batch", input_bytes=request)
    blobs: list[bytes] = []
    offset = 0
    for expected_id in object_ids:
        header_end = output.find(b"\n", offset)
        if header_end < 0:
            raise BundleError("truncated git cat-file output")
        header = output[offset:header_end].split()
        if len(header) != 3 or header[0].decode("ascii") != expected_id or header[1] != b"blob":
            raise BundleError("unexpected git cat-file object")
        try:
            size = int(header[2])
        except ValueError as exc:
            raise BundleError("invalid git cat-file blob size") from exc
        start = header_end + 1
        end = start + size
        if end >= len(output) or output[end:end + 1] != b"\n":
            raise BundleError("truncated git cat-file blob")
        blobs.append(output[start:end])
        offset = end + 1
    if offset != len(output):
        raise BundleError("unexpected trailing git cat-file output")
    return blobs


def build_source_archive(
    repo_root: Path, commit: str, version: str, timestamp: int
) -> bytes:
    entries = tree_entries(repo_root, commit)
    blobs = cat_blobs(repo_root, entries)
    tar_bytes = io.BytesIO()
    archive_prefix = f"pqfold-v{version}"
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=tar_bytes, mtime=0, compresslevel=9
    ) as compressed:
        with tarfile.open(
            fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT
        ) as archive:
            for (path, mode, _object_id, _object_type), blob in zip(
                entries, blobs, strict=True
            ):
                info = tarfile.TarInfo(f"{archive_prefix}/{path}")
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = timestamp
                info.pax_headers = {}
                if mode == "120000":
                    try:
                        info.linkname = blob.decode("utf-8")
                    except UnicodeDecodeError as exc:
                        raise BundleError(f"non-UTF-8 symlink target: {path}") from exc
                    info.type = tarfile.SYMTYPE
                    info.mode = 0o777
                    info.size = 0
                    archive.addfile(info)
                else:
                    info.type = tarfile.REGTYPE
                    info.mode = 0o755 if mode == "100755" else 0o644
                    info.size = len(blob)
                    archive.addfile(info, io.BytesIO(blob))
    return tar_bytes.getvalue()


def git_file(repo_root: Path, commit: str, repo_path: str) -> bytes:
    return run_git(repo_root, "show", f"{commit}:{repo_path}")


def validate_release_inputs(
    repo_root: Path, commit: str, version: str
) -> tuple[bytes, bytes]:
    scope = git_file(repo_root, commit, "pqfold_v2_cpp/docs/audit_pack/AUDIT_SCOPE.md")
    matches = CORE_ROW_RE.findall(scope.decode("utf-8"))
    paths = [match[0] for match in matches]
    if len(matches) != 41 or len(set(paths)) != 41:
        raise BundleError("AUDIT_SCOPE.md must contain 41 distinct core inventory rows")
    total_lines = sum(int(match[1]) for match in matches)
    if total_lines != CORE_LINES:
        raise BundleError(f"AUDIT_SCOPE.md records {total_lines} lines, expected {CORE_LINES}")
    for path, line_count, expected_hash in matches:
        blob = git_file(repo_root, commit, f"pqfold_v2_cpp/{path}")
        if hashlib.sha256(blob).hexdigest() != expected_hash:
            raise BundleError(f"AUDIT_SCOPE.md SHA-256 mismatch: {path}")
        if len(blob.splitlines()) != int(line_count):
            raise BundleError(f"AUDIT_SCOPE.md line-count mismatch: {path}")

    sbom = git_file(repo_root, commit, "pqfold_v2_cpp/docs/audit_pack/sbom.cdx.json")
    try:
        bom = json.loads(sbom)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BundleError("sbom.cdx.json is not valid JSON") from exc
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.5":
        raise BundleError("sbom.cdx.json must use CycloneDX 1.5")
    root = bom.get("metadata", {}).get("component", {})
    expected_ref = f"pkg:generic/pqfold-v2@{version}"
    if (
        root.get("version") != version
        or root.get("bom-ref") != expected_ref
        or root.get("purl") != expected_ref
    ):
        raise BundleError(f"SBOM root component must identify version {version}")
    expressions = {
        item.get("expression")
        for item in root.get("licenses", [])
        if isinstance(item, dict)
    }
    if "AGPL-3.0-or-later" not in expressions:
        raise BundleError("SBOM root component must retain AGPL-3.0-or-later")
    properties = {
        item.get("name"): item.get("value")
        for item in bom.get("metadata", {}).get("properties", [])
        if isinstance(item, dict)
    }
    if "see AUDIT_SCOPE.md" not in properties.get("pqfold:coreScope", ""):
        raise BundleError("SBOM pqfold:coreScope must refer to AUDIT_SCOPE.md")
    if b"nlm" in sbom.lower():
        raise BundleError("SBOM must not contain NLM references")
    refs = {root.get("bom-ref")}
    refs.update(
        item.get("bom-ref")
        for item in bom.get("components", [])
        if isinstance(item, dict)
    )
    for dependency in bom.get("dependencies", []):
        if dependency.get("ref") not in refs or any(
            ref not in refs for ref in dependency.get("dependsOn", [])
        ):
            raise BundleError("SBOM dependency graph contains an unknown bom-ref")
    return sbom, scope


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_bundle_path(relative: str) -> PurePosixPath:
    path = PurePosixPath(relative)
    if (
        path.is_absolute()
        or not path.parts
        or any(part in {"", ".", ".."} for part in path.parts)
        or "\\" in relative
        or any(ord(char) < 32 for char in relative)
    ):
        raise BundleError(f"unsafe bundle path: {relative!r}")
    return path


def write_bundle_file(root: Path, relative: str, contents: bytes) -> None:
    path = safe_bundle_path(relative)
    destination = root.joinpath(*path.parts)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(contents)


def sha256sums_bytes(files: dict[str, bytes]) -> bytes:
    lines = [
        "# Verify with: sha256sum -c SHA256SUMS.txt",
        "# Optional detached signature: gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt",
    ]
    for name in sorted(files):
        safe_bundle_path(name)
        lines.append(f"{digest(files[name])}  {name}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def create_bundle(
    repo_root: Path,
    ref: str,
    version: str,
    output_dir: Path,
    attachments: list[Path],
    check_reproducible: bool,
) -> tuple[str, dict[str, object]]:
    if not VERSION_RE.fullmatch(version):
        raise BundleError(f"invalid release version: {version!r}")
    output_dir = ensure_output_is_external(output_dir, repo_root)
    if output_dir.exists() and any(output_dir.iterdir()):
        raise BundleError(f"output directory must be empty: {output_dir}")
    commit = resolve_commit(repo_root, ref)
    timestamp = commit_timestamp(repo_root, commit)
    sbom, audit_scope = validate_release_inputs(repo_root, commit, version)

    archive_name = f"pqfold-v{version}-src.tar.gz"
    archive_data = build_source_archive(repo_root, commit, version, timestamp)
    archive_hash = digest(archive_data)
    if check_reproducible:
        second = build_source_archive(repo_root, commit, version, timestamp)
        second_hash = digest(second)
        if archive_hash != second_hash or archive_data != second:
            raise BundleError(
                f"source archive is not reproducible: {archive_hash} != {second_hash}"
            )

    payload: dict[str, bytes] = {archive_name: archive_data}
    for name, repo_path in RELEASE_DOCS.items():
        payload[name] = git_file(repo_root, commit, repo_path)

    external_attachments: list[dict[str, str | int]] = []
    for attachment in attachments:
        source = attachment.expanduser().resolve()
        if not source.is_file():
            raise BundleError(f"attachment does not exist or is not a file: {attachment}")
        filename = source.name
        relative = f"external-attachments/{filename}"
        safe_bundle_path(relative)
        if relative in payload:
            raise BundleError(f"duplicate attachment filename: {filename}")
        contents = source.read_bytes()
        payload[relative] = contents
        external_attachments.append(
            {
                "file": relative,
                "source_name": filename,
                "bytes": len(contents),
                "sha256": digest(contents),
            }
        )

    file_inventory = [
        {"path": name, "bytes": len(contents), "sha256": digest(contents)}
        for name, contents in sorted(payload.items())
    ]
    commit_time_utc = (
        dt.datetime.fromtimestamp(timestamp, tz=dt.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )
    manifest: dict[str, object] = {
        "version": version,
        "git_commit": commit,
        "git_commit_timestamp_utc": commit_time_utc,
        "core_inventory_files": 41,
        "core_inventory_lines": CORE_LINES,
        "abi_exports": 13,
        "sbom_sha256": digest(sbom),
        "audit_scope_sha256": digest(audit_scope),
        "files": file_inventory,
        "external_attachments": sorted(
            external_attachments, key=lambda item: str(item["file"])
        ),
        "inventory_note": (
            "files lists all payload files; RELEASE_MANIFEST.json and "
            "SHA256SUMS.txt are excluded to avoid self-referential hashes."
        ),
    }
    manifest_data = (
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    sums_inputs = dict(payload)
    sums_inputs[MANIFEST_NAME] = manifest_data
    sums_data = sha256sums_bytes(sums_inputs)

    output_dir.mkdir(parents=True, exist_ok=True)
    for name, contents in payload.items():
        write_bundle_file(output_dir, name, contents)
    write_bundle_file(output_dir, MANIFEST_NAME, manifest_data)
    write_bundle_file(output_dir, SUMS_NAME, sums_data)
    return archive_hash, manifest


def verify_bundle(output_dir: Path) -> None:
    root = output_dir.resolve()
    if not root.is_dir():
        raise BundleError(f"bundle directory does not exist: {root}")
    manifest_path = root / MANIFEST_NAME
    sums_path = root / SUMS_NAME
    if not manifest_path.is_file() or not sums_path.is_file():
        raise BundleError("bundle must contain RELEASE_MANIFEST.json and SHA256SUMS.txt")
    if manifest_path.is_symlink() or sums_path.is_symlink():
        raise BundleError("bundle index files must not be symbolic links")
    try:
        manifest = json.loads(manifest_path.read_bytes())
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BundleError("RELEASE_MANIFEST.json is invalid") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        raise BundleError("manifest has no file inventory")
    if (
        manifest.get("core_inventory_files") != 41
        or manifest.get("core_inventory_lines") != CORE_LINES
        or manifest.get("abi_exports") != 13
        or not isinstance(manifest.get("git_commit"), str)
        or not re.fullmatch(r"[0-9a-f]{40,64}", manifest["git_commit"])
    ):
        raise BundleError("manifest release metadata is inconsistent")

    expected_files: dict[str, tuple[int, str]] = {}
    for item in manifest["files"]:
        if not isinstance(item, dict):
            raise BundleError("manifest file entry must be an object")
        name = item.get("path")
        if not isinstance(name, str) or name in expected_files:
            raise BundleError("manifest contains an invalid or duplicate path")
        safe = safe_bundle_path(name)
        path = root.joinpath(*safe.parts)
        if path.is_symlink() or not path.is_file() or root not in path.resolve().parents:
            raise BundleError(f"manifest file is missing or unsafe: {name}")
        contents = path.read_bytes()
        expected_hash = item.get("sha256")
        expected_size = item.get("bytes")
        if (
            not isinstance(expected_hash, str)
            or not isinstance(expected_size, int)
            or len(contents) != expected_size
            or digest(contents) != expected_hash
        ):
            raise BundleError(f"manifest hash or size mismatch: {name}")
        expected_files[name] = (expected_size, expected_hash)

    actual_payload: set[str] = set()
    for path in root.rglob("*"):
        if path.is_symlink():
            raise BundleError(f"symbolic link found in bundle: {path}")
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if relative not in {MANIFEST_NAME, SUMS_NAME}:
            actual_payload.add(relative)
    if actual_payload != set(expected_files):
        raise BundleError("bundle payload does not match the manifest inventory")
    if expected_files.get("sbom.cdx.json", (None, None))[1] != manifest.get(
        "sbom_sha256"
    ):
        raise BundleError("manifest SBOM hash does not match its file inventory")
    if expected_files.get("AUDIT_SCOPE.md", (None, None))[1] != manifest.get(
        "audit_scope_sha256"
    ):
        raise BundleError("manifest audit-scope hash does not match its file inventory")

    external = manifest.get("external_attachments", [])
    if not isinstance(external, list):
        raise BundleError("manifest external_attachments must be a list")
    for item in external:
        if not isinstance(item, dict) or item.get("file") not in expected_files:
            raise BundleError("external attachment is absent from the file inventory")
        size, file_hash = expected_files[item["file"]]
        if item.get("bytes") != size or item.get("sha256") != file_hash:
            raise BundleError(f"external attachment metadata mismatch: {item['file']}")

    sums_text = sums_path.read_text(encoding="utf-8")
    if "sha256sum -c SHA256SUMS.txt" not in sums_text:
        raise BundleError("SHA256SUMS.txt is missing its verification instruction")
    sums: dict[str, str] = {}
    for line in sums_text.splitlines():
        if not line or line.startswith("#"):
            continue
        if len(line) < 67 or line[64:66] != "  ":
            raise BundleError("malformed SHA256SUMS.txt entry")
        file_hash, name = line[:64], line[66:]
        safe_bundle_path(name)
        if not re.fullmatch(r"[0-9a-f]{64}", file_hash) or name in sums:
            raise BundleError("invalid or duplicate SHA256SUMS.txt entry")
        sums[name] = file_hash
    expected_sum_names = actual_payload | {MANIFEST_NAME}
    if set(sums) != expected_sum_names:
        raise BundleError("SHA256SUMS.txt does not cover every bundle file")
    for name, file_hash in sums.items():
        path = root.joinpath(*safe_bundle_path(name).parts)
        if path.is_symlink() or not path.is_file() or digest(path.read_bytes()) != file_hash:
            raise BundleError(f"SHA256SUMS.txt hash mismatch: {name}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="2.4.1")
    parser.add_argument("--ref", default="HEAD")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--attach", action="append", default=[], type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--check-reproducible", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.verify:
            verify_bundle(args.output_dir)
            print(f"Bundle verification: PASS ({args.output_dir.resolve()})")
            return 0
        repo_root = get_repo_root(Path.cwd())
        output_dir = ensure_output_is_external(args.output_dir, repo_root)
        archive_hash, manifest = create_bundle(
            repo_root=repo_root,
            ref=args.ref,
            version=args.version,
            output_dir=output_dir,
            attachments=args.attach,
            check_reproducible=args.check_reproducible,
        )
        print(f"Source archive: pqfold-v{args.version}-src.tar.gz")
        print(f"SHA-256: {archive_hash}")
        print(f"Git commit: {manifest['git_commit']}")
        print(f"Reproducibility check: {'PASS (2/2)' if args.check_reproducible else 'not requested'}")
        print(f"Bundle: {output_dir}")
        return 0
    except (BundleError, OSError, subprocess.SubprocessError) as exc:
        print(f"release bundle error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
