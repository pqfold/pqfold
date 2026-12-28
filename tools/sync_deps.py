#!/usr/bin/env python3
"""Check, apply or resolve the dependency pins recorded in deps.json."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import quote
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
CPP = "pqfold_v2_cpp"
AUDIT = f"{CPP}/docs/audit_pack"
GATE = f"{CPP}/src/internal/pq_oqs.cpp"
OQS_REPO = "open-quantum-safe/liboqs"
VERSION = r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}"
MONO_FILES = {
    "src/monocypher.c", "src/monocypher.h",
    "src/optional/monocypher-ed25519.c", "src/optional/monocypher-ed25519.h",
}


def version_tuple(version):
    if not re.fullmatch(VERSION, version):
        raise ValueError(f"invalid stable version: {version!r}")
    return tuple(map(int, version.split(".")))


def validate(deps):
    oqs, mono, ssl = (deps[name] for name in ("liboqs", "monocypher", "openssl"))
    if version_tuple(oqs["version"]) < version_tuple(oqs["min_version"]):
        raise ValueError("liboqs version is below min_version")
    version_tuple(ssl["version"])
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", mono["repo"]):
        raise ValueError("invalid Monocypher repository")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", mono["version"]):
        raise ValueError("invalid Monocypher version")
    if set(mono["lf_sha256"]) != MONO_FILES:
        raise ValueError("expected exactly the four Monocypher source/header hashes")
    for name, value, digits in [
        ("liboqs.ref", oqs["ref"], 40), ("monocypher.ref", mono["ref"], 40),
        ("liboqs.sha256", oqs["sha256"], 64), ("openssl.sha256", ssl["sha256"], 64),
        *((f"monocypher.lf_sha256:{name}", digest, 64)
          for name, digest in mono["lf_sha256"].items()),
    ]:
        if not re.fullmatch(rf"[0-9a-f]{{{digits}}}", value):
            raise ValueError(f"invalid {name}: {value!r}")


def read_text(data):
    return data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")


def json_text(data):
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def replace(text, pattern, value):
    text, count = re.subn(pattern, lambda match: match[1] + value, text, flags=re.MULTILINE)
    if count != 1:
        raise ValueError(f"expected one match for {pattern!r}, found {count}")
    return text


def update_sbom(text, oqs, mono, ssl):
    bom = json.loads(text)
    components = {c["name"]: c for c in bom["components"]}
    packages = {
        "liboqs": (oqs, f"pkg:github/{OQS_REPO}", oqs["version"]),
        "Monocypher": (mono, "pkg:generic/monocypher", mono["ref"][:8]),
        "OpenSSL": (ssl, "pkg:generic/openssl", ssl["version"]),
    }
    refs = {}
    for name, (pin, prefix, version) in packages.items():
        component = components[name]
        refs[prefix] = component["bom-ref"] = component["purl"] = f"{prefix}@{version}"
        component["version"] = pin["version"]
        if "ref" in pin:
            repo = pin.get("repo", OQS_REPO)
            next(r for r in component["externalReferences"] if r["type"] == "vcs")["url"] = (
                f"https://github.com/{repo}/tree/{pin['ref']}")
            next(p for p in component["properties"] if p["name"] == "pqfold:sourceCommit")[
                "value"] = pin["ref"]
        if "sha256" in pin:
            next(h for h in component["hashes"] if h["alg"] == "SHA-256")["content"] = pin["sha256"]
    for name, digest in mono["lf_sha256"].items():
        next(p for p in components["Monocypher"]["properties"]
             if p["name"] == f"pqfold:vendoredLfSha256:{name}")["value"] = digest
    next(r for r in components["OpenSSL"]["externalReferences"] if r["type"] == "distribution")[
        "url"] = f"https://www.openssl.org/source/openssl-{ssl['version']}.tar.gz"
    for dependency in bom["dependencies"]:
        key = dependency["ref"].split("@")[0]
        dependency["ref"] = refs.get(key, dependency["ref"])
        dependency["dependsOn"] = [
            refs.get(ref.split("@")[0], ref) for ref in dependency["dependsOn"]
        ]
    return json_text(bom)


def sync(deps, apply):
    oqs, mono, ssl = (deps[name] for name in ("liboqs", "monocypher", "openssl"))
    oqs_version = oqs["version"]
    minimum = ", ".join(oqs["min_version"].split("."))
    docker_pins = [(r"^(ARG LIBOQS_REF=).*$", oqs["ref"]),
                   (r"^(ARG LIBOQS_SHA256=).*$", oqs["sha256"])]
    rules = {
        f"{CPP}/Dockerfile.verify": docker_pins,
        f"{CPP}/apps/netem_demo/Dockerfile": docker_pins + [
            (r"^(ARG OPENSSL_VERSION=).*$", ssl["version"]),
            (r"^(ARG OPENSSL_SHA256=).*$", ssl["sha256"]),
        ],
        f"{CPP}/CMakeLists.txt": [
            (r'^(option\(PQFOLD_ALLOW_UNPINNED_OQS "Allow unpinned liboqs >= )\S+', oqs["min_version"]),
        ],
        GATE: [
            (r'^(\s*constexpr char pinned_oqs_version\[\] = ")[^"]+', oqs_version),
            (r"^(constexpr std::array min_oqs_version\{)[^}]+", minimum),
        ],
        "pqfold_v2/oqs_backend.py": [
            (r'^(_PINNED_OQS_VERSION = b")[^"]+', oqs_version),
            (r"^(_MIN_OQS_VERSION = \()[^)]+", minimum),
        ],
        "pqfold_v2/pqfold_v2_kat.json": [(r'^(\s*"liboqs": ")[^"]+', oqs_version)],
        "pqfold_v2/kat_gen.py": [(r'(meta=dict\(protocol="PQFOLD_V2", liboqs=")[^"]+', oqs_version)],
        f"{CPP}/tests/test_kat_v2.cpp": [(r'(eqstr\(meta\["liboqs"\], ")[^"]+', oqs_version)],
        f"{CPP}/tests/vectors/SOURCES.txt": [
            (r"^(Monocypher upstream commit )\S+", mono["ref"]),
            (r"^(https://github\.com/[^/\s]+/Monocypher/tree/)\S+", mono["ref"]),
            (r"^(URL prefix: https://raw\.githubusercontent\.com/[^/]+/Monocypher/)[^/\s]+", mono["ref"]),
            *((rf"^({re.escape(name)} SHA-256 )\S+", digest)
              for name, digest in mono["lf_sha256"].items()),
        ],
        f"{CPP}/THIRD_PARTY_NOTICES.md": [
            (r"^(\| Monocypher \| Commit `)[^`]+", mono["ref"]),
            (r"^(\| liboqs \| Version `)[^`]+", oqs_version),
            (r"^(\| liboqs \| Version `[^`]+`, commit `)[^`]+", oqs["ref"]),
            (r"^(\| liboqs \| .*codeload archive SHA-256 `)[^`]+", oqs["sha256"]),
            (r"^(\| OpenSSL \| `)[^`]+", ssl["version"]),
            (r"^(\| OpenSSL \| .*source archive SHA-256 `)[^`]+", ssl["sha256"]),
        ],
        f"{AUDIT}/AUDIT_SCOPE.md": [
            (r"^(\| Monocypher \| `)[^`]+", mono["version"]),
            (r"^(\| Monocypher \| `[^`]+`, commit `)[^`]+", mono["ref"]),
            (r"^(\| liboqs \| Tag `)[^`]+", oqs_version),
            (r"^(\| liboqs \| Tag `[^`]+`, source commit `)[^`]+", oqs["ref"]),
            (r"^(\| liboqs \| .*source archive SHA-256 `)[^`]+", oqs["sha256"]),
            (r"^(`git clone https://github.com/)[^`]+", f"{mono['repo']}.git"),
            (r"^(`git -C Monocypher checkout )[^`]+", mono["ref"]),
            (r"^(`)[^`]+(?=` and SHA-256 the codeload archive)", oqs_version),
            *((rf"^(\| `{re.escape(name)}` \| `)[^`]+", digest)
              for name, digest in mono["lf_sha256"].items()),
        ],
    }
    errors, changes = [], {}
    original = {}
    for name, patterns in [*rules.items(), (f"{AUDIT}/sbom.cdx.json", [])]:
        try:
            old = original[name] = (ROOT / name).read_bytes()
            text = read_text(old)
            if name.endswith("/sbom.cdx.json"):
                text = update_sbom(text, oqs, mono, ssl)
            for pattern, value in patterns:
                text = replace(text, pattern, value)
            if old != text.encode("utf-8"):
                changes[name] = text.encode("utf-8")
        except (OSError, ValueError, KeyError, StopIteration, TypeError) as exc:
            errors.append(f"{name}: {exc or 'missing SBOM field'}")

    # GITHUB_TOKEN cannot push workflow edits, so these read the pins at run time.
    for name in (".github/workflows/host-artifacts.yml", ".github/workflows/timing-r13.yml"):
        try:
            text = read_text((ROOT / name).read_bytes())
            if (f"{CPP}/Dockerfile.verify" not in text
                    or re.search(r"LIBOQS_(?:REF|SHA256)\W+[0-9a-f]{40}", text)):
                errors.append(f"{name}: read the liboqs pins from {CPP}/Dockerfile.verify")
        except (OSError, ValueError) as exc:
            errors.append(f"{name}: {exc}")

    for name, expected in mono["lf_sha256"].items():
        path = f"{CPP}/third_party/monocypher/{name}"
        try:
            data = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
            actual = hashlib.sha256(data).hexdigest()
            if actual != expected:
                errors.append(f"{path}: LF SHA-256 {actual}, expected {expected}")
        except OSError as exc:
            errors.append(f"{path}: {exc}")

    scope = f"{AUDIT}/AUDIT_SCOPE.md"
    if GATE in original and scope in original:
        old = read_text(original[GATE]).encode("utf-8")
        new = changes.get(GATE, old)
        text = read_text(changes.get(scope, original[scope]))
        pattern = r"^(\| `src/internal/pq_oqs\.cpp` \| )(\d+ \| `[0-9a-f]{64})(?=` \|$)"
        old_hash = f"{len(old.splitlines())} | `{hashlib.sha256(old).hexdigest()}"
        new_hash = f"{len(new.splitlines())} | `{hashlib.sha256(new).hexdigest()}"
        try:
            current = re.search(pattern, text, re.MULTILINE)
            if current is None or current[2] != old_hash:
                raise ValueError("pq_oqs.cpp does not match its recorded fingerprint")
            text = replace(text, pattern, new_hash)
            if text.encode("utf-8") != original[scope]:
                changes[scope] = text.encode("utf-8")
        except ValueError as exc:
            errors.append(f"{scope}: {exc}")
    if errors or (changes and not apply):
        for name in sorted(changes):
            print(f"{name}: out of sync with deps.json or not UTF-8 LF", file=sys.stderr)
        for error in errors:
            print(error, file=sys.stderr)
        return False
    for name, data in changes.items():
        (ROOT / name).write_bytes(data)
        print(f"Updated {name}")
    return True


def github_json(path):
    headers = {"Accept": "application/vnd.github+json"}
    if token := os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    req = Request(f"https://api.github.com/repos/{OQS_REPO}/{path}", headers=headers)
    with urlopen(req, timeout=60) as response:
        return json.load(response)


def resolve_latest():
    release = github_json("releases/latest")
    if release["draft"] or release["prerelease"]:
        raise ValueError("GitHub did not return a stable liboqs release")
    tag = release["tag_name"]
    version = tag.removeprefix("v")
    version_tuple(version)
    target = github_json(f"git/ref/tags/{quote(tag, safe='')}")["object"]
    seen = set()
    while True:
        ref = target["sha"]
        if not re.fullmatch(r"[0-9a-f]{40}", ref) or ref in seen:
            raise ValueError(f"invalid upstream liboqs tag target: {ref!r}")
        if target["type"] == "commit":
            break
        if target["type"] != "tag":
            raise ValueError(f"unexpected upstream liboqs tag target: {target['type']}")
        seen.add(ref)
        target = github_json(f"git/tags/{ref}")["object"]
    with urlopen(f"https://codeload.github.com/{OQS_REPO}/tar.gz/{ref}", timeout=60) as archive:
        digest = hashlib.sha256()
        while chunk := archive.read(1024 * 1024):
            digest.update(chunk)
    return {"version": version, "ref": ref, "sha256": digest.hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--resolve-latest-liboqs", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.resolve_latest_liboqs:
        parser.error("--write requires --resolve-latest-liboqs")
    path = ROOT / "deps.json"
    try:
        raw = path.read_bytes()
        deps = json.loads(read_text(raw))
        validate(deps)
        if args.resolve_latest_liboqs:
            latest = resolve_latest()
            print(json_text(latest), end="")
            if not args.write:
                return 0
            current = deps["liboqs"]
            if version_tuple(latest["version"]) < version_tuple(current["version"]):
                raise ValueError("latest stable liboqs is older than the current pin")
            if latest["version"] == current["version"] and any(current[k] != v for k, v in latest.items()):
                raise ValueError("the pinned liboqs release was retagged or the archive digest changed")
            if not sync(deps, apply=False):
                return 1
            current.update(latest)
        if args.check and raw != read_text(raw).encode("utf-8"):
            print("deps.json: expected UTF-8 LF without BOM", file=sys.stderr)
            sync(deps, apply=False)
            return 1
        if not sync(deps, apply=args.apply or args.write):
            return 1
        if args.write and deps["liboqs"] != json.loads(read_text(raw))["liboqs"]:
            path.write_bytes(json_text(deps).encode("utf-8"))
        elif args.apply or args.write:
            if raw != read_text(raw).encode("utf-8"):
                path.write_bytes(read_text(raw).encode("utf-8"))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"deps.json: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
