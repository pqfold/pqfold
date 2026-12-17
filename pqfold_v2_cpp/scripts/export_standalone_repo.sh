#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: $0 <target_dir> [git_ref]" >&2
    exit 2
fi

target=$1
ref=${2:-HEAD}
root=$(git -C "$(dirname -- "$0")" rev-parse --show-toplevel)
for file in .gitattributes PQ_FOLD_V2_ARCHITECTURE.md \
    pqfold_v2_cpp/README.md pqfold_v2_cpp/LICENSE \
    pqfold_v2_cpp/COMMERCIAL_LICENSING.md pqfold_v2_cpp/CLA.md \
    pqfold_v2_cpp/REUSE.toml pqfold_v2_cpp/SECURITY.md \
    pqfold_v2_cpp/docs/ci/pqfold-v2-ci.yml \
    pqfold_v2_cpp/scripts/export_standalone_repo.sh; do
    if ! git -C "$root" cat-file -e "$ref:$file" 2>/dev/null; then
        echo "Missing $file in ref $ref; commit the export package first." >&2
        exit 1
    fi
done
for tree in pqfold_v2 pqfold_v2_cpp; do
    if [[ $(git -C "$root" cat-file -t "$ref:$tree") != tree ]]; then
        echo "Missing directory $tree in ref $ref." >&2
        exit 1
    fi
done
if [[ -L "$target" || ( -e "$target" && ! -d "$target" ) ]]; then
    echo "Target must be a non-symlink directory or not exist." >&2
    exit 1
fi
if [[ -d "$target" && -n $(find "$target" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
    echo "Target directory is not empty: $target" >&2
    exit 1
fi
mkdir -p -- "$target"
target=$(cd -- "$target" && pwd -P)
git -C "$root" archive "$ref" -- .gitattributes PQ_FOLD_V2_ARCHITECTURE.md \
    pqfold_v2 pqfold_v2_cpp | tar -xf - -C "$target"

for file in README.md LICENSE COMMERCIAL_LICENSING.md CLA.md REUSE.toml SECURITY.md; do
    cp -- "$target/pqfold_v2_cpp/$file" "$target/$file"
done
mkdir -p -- "$target/.github/workflows"
cp -- "$target/pqfold_v2_cpp/docs/ci/pqfold-v2-ci.yml" "$target/.github/workflows/ci.yml"
cat > "$target/.gitignore" <<'EOF'
build*/
*.exe
*.dll
*.so
*.o
__pycache__/
.venv/
EOF

scripts=(
    pqfold_v2_cpp/analysis/nlm512/verify_nlm512.sh
    pqfold_v2_cpp/formal/verify_proverif.sh
    pqfold_v2_cpp/fuzz/run_timecop_linux.sh
    pqfold_v2_cpp/scripts/export_standalone_repo.sh
)
for file in "${scripts[@]}"; do
    chmod +x -- "$target/$file"
    if [[ ! -x "$target/$file" ]] || LC_ALL=C grep -q $'\r' "$target/$file"; then
        echo "Executable or LF check failed: $file" >&2
        exit 1
    fi
done
"${PYTHON:-python3}" - "$target" <<'PY'
import pathlib
import re
import sys
import urllib.parse
from email.errors import HeaderParseError
from email.headerregistry import Address


def valid_mailto(parsed):
    # Export links support one mailbox with a DNS domain, without mail headers.
    if parsed.netloc or parsed.query or parsed.fragment or not parsed.path:
        return False
    if not re.fullmatch(r"[A-Za-z0-9.!$%&'*+\-/=_~@]+", parsed.path):
        return False
    if re.search(r"%(?![0-9A-Fa-f]{2})", parsed.path):
        return False
    try:
        addr = Address(addr_spec=urllib.parse.unquote(parsed.path, errors="strict"))
    except (HeaderParseError, ValueError):
        return False
    labels = addr.domain.split(".")
    return bool(addr.username and len(addr.domain) <= 253 and all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in labels
    ))

root = pathlib.Path(sys.argv[1])
bad_dirs = {"pqfold", "pqfold_cpp", "tools"}
binary_suffixes = {".exe", ".dll", ".so", ".o", ".obj", ".a", ".lib", ".pyc"}
for path in root.rglob("*"):
    rel = path.relative_to(root)
    if path.is_symlink():
        raise SystemExit(f"Unexpected symlink: {rel}")
    if path.is_dir() and (path.name in bad_dirs or path.name.startswith("SPLIT_ANCHOR")
                          or path.name.startswith("build") or path.name == "CMakeFiles"):
        raise SystemExit(f"Unexpected directory: {rel}")
    if path.is_file():
        if (path.name.startswith("SPLIT_ANCHOR") or path.suffix.lower() in binary_suffixes
                or b"\0" in path.read_bytes()):
            raise SystemExit(f"Unexpected binary or excluded file: {rel}")
for name in ("README.md", "COMMERCIAL_LICENSING.md"):
    path = root / name
    content = path.read_text(encoding="utf-8")
    content = content.replace("(include/", "(pqfold_v2_cpp/include/")
    content = content.replace("(docs/", "(pqfold_v2_cpp/docs/")
    path.write_text(content, encoding="utf-8", newline="\n")
    for link in re.findall(r"(?<!!)\[[^\]\n]*\]\(([^)\n]+)\)", content):
        if link.startswith(("http://", "https://", "#")):
            continue
        parsed = urllib.parse.urlsplit(link)
        if parsed.scheme == "mailto" and valid_mailto(parsed):
            continue
        if parsed.scheme or parsed.netloc:
            raise SystemExit(f"Unsupported Markdown link in {name}: {link}")
        destination = (root / urllib.parse.unquote(parsed.path)).resolve()
        if not destination.is_relative_to(root.resolve()) or not destination.exists():
            raise SystemExit(f"Invalid Markdown link in {name}: {link}")
print("Root README and commercial licensing relative links: PASS")
print("Export checks passed: no foreign projects, build directories, or binary files.")
PY

printf 'Exported ref %s to %s\n' "$ref" "$target"
printf 'Review third-party rights, missing REUSE license texts, and security evidence before publication.\n'
printf 'git -C %q init\n' "$target"
printf 'git -C %q add .\n' "$target"
printf 'git -C %q commit -m %q\n' "$target" 'Initial PQ-Fold v2 release'
printf 'git -C %q remote add origin %q && git -C %q push -u origin HEAD:main\n' \
    "$target" 'https://github.com/<OWNER>/pqfold-v2.git' "$target"
