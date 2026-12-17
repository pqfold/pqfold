#!/usr/bin/env bash
set -euo pipefail

analysis_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$analysis_dir/../../.." && pwd)"
internal="$repo_root/pqfold_v2_cpp/src/internal"
tests="$repo_root/pqfold_v2_cpp/tests"
final_results="$analysis_dir/ANALYSIS_RESULTS.txt"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/nlm512-analysis.XXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
results="$tmp/ANALYSIS_RESULTS.txt"
historical="$tmp/practrand-64g-historical.txt"

cxx="${CXX:-c++}"
python="${PYTHON:-python3}"
limit="${PRACTRAND_MAX:-64GB}"
rng_test="${RNG_TEST:-}"
practrand_archive_sha256="installed-binary"
expected_practrand_archive_sha256="3e6e52d8ddfc1060d0de7a354f6bc813f8717987786b43e441c901fa64236849"

if [[ -f "$final_results" ]]; then
    "$python" - "$final_results" "$historical" <<'PY'
import pathlib
import sys

data = pathlib.Path(sys.argv[1]).read_bytes()
marker = b"Supplemental definitive PractRand run (installed Windows binaries)"
if marker in data:
    pathlib.Path(sys.argv[2]).write_bytes(data[data.index(marker):])
PY
fi

case "$limit" in
    1GB) blocks=16777216 ;;
    64GB) blocks=1073741824 ;;
    32GB) blocks=536870912 ;;
    16GB) blocks=268435456 ;;
    *) echo "PRACTRAND_MAX must be 1GB, 16GB, 32GB, or 64GB" >&2; exit 2 ;;
esac
if [[ -z "$rng_test" ]]; then
    rng_test="$(command -v RNG_test || command -v rng_test || true)"
fi
if [[ -n "$rng_test" && ! -x "$rng_test" ]]; then
    echo "RNG_TEST is not an executable PractRand binary: $rng_test" >&2
    exit 2
fi
if [[ -z "$rng_test" ]]; then
    for tool in curl unzip; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "$tool is required to fetch PractRand 0.94" >&2
            exit 2
        fi
    done
    archive="$tmp/PractRand_0.94.zip"
    curl -fsSL \
        https://downloads.sourceforge.net/project/pracrand/PractRand_0.94.zip \
        -o "$archive"
    practrand_archive_sha256="$(sha256sum "$archive" | awk '{print $1}')"
    if [[ "$practrand_archive_sha256" != "$expected_practrand_archive_sha256" ]]; then
        echo "PractRand 0.94 archive SHA-256 mismatch" >&2
        exit 1
    fi
    unzip -q "$archive" -d "$tmp"
    (
        cd "$tmp/PractRand_094"
        "$python" - "$tmp/PractRand_094" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
source = root / "tools" / "RNG_test.cpp"
contents = source.read_text(encoding="utf-8")
before = ("\tif (end_on_failure && biggest_decimal_suspicion > 8.5) "
          "std::exit(0);\n}\ndouble interpret_length")
after = ("\tif (end_on_failure && biggest_decimal_suspicion > 8.5) "
         "std::exit(0);\n\treturn biggest_decimal_suspicion;\n}\n"
         "double interpret_length")
if contents.count(before) != 1:
    raise SystemExit("unexpected PractRand 0.94 show_checkpoint source")
source.write_text(contents.replace(before, after), encoding="utf-8")
include_root = root / "include"
pattern = re.compile(r'^\s*#\s*include\s*[<"]([^">]+)[">]', re.MULTILINE)
for source in list(root.joinpath("src").rglob("*")) + list(root.joinpath("tools").rglob("*")):
    if not source.is_file():
        continue
    try:
        contents = source.read_text(encoding="utf-8", errors="replace")
    except OSError:
        continue
    for include in pattern.findall(contents):
        if not include.startswith("PractRand/"):
            continue
        target = include_root / include
        if target.exists():
            continue
        folded = include.casefold()
        match = next(
            (path for path in include_root.rglob("*")
             if path.is_file() and path.relative_to(include_root).as_posix().casefold() == folded),
            None,
        )
        if match is None:
            raise SystemExit("missing PractRand header: " + include)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to(match)
PY
        "$cxx" -c src/*.cpp src/RNGs/*.cpp src/RNGs/other/*.cpp \
            -O2 -g -fno-strict-aliasing -fwrapv -Iinclude -pthread
        ar rcs "$tmp/libPractRand.a" ./*.o
        "$cxx" -o "$tmp/RNG_test" tools/RNG_test.cpp "$tmp/libPractRand.a" \
            -O2 -g -fno-strict-aliasing -fwrapv -Iinclude -pthread
    )
    rng_test="$tmp/RNG_test"
fi

cat > "$tmp/reference.cpp" <<'CPP'
#include "nlm512.hpp"
#include <array>
#include <cstdint>
#include <iomanip>
#include <iostream>

int main() {
    constexpr std::uint64_t mult = 0x9e3779b97f4a7c15ULL;
    pqfold_v2::NlmState initial{};
    for (unsigned i = 0; i < 8; ++i)
        initial[i] = 0x0123456789abcdefULL * (i + 1) + i * mult;
    for (unsigned rounds : {1U, 2U, 12U}) {
        auto state = initial;
        pqfold_v2::nlm512_permute(state, rounds);
        std::cout << std::dec << rounds << std::hex << std::setfill('0');
        for (auto word : state) std::cout << ' ' << std::setw(16) << word;
        std::cout << '\n';
    }
}
CPP

sources=(
    "$internal/nlm512.cpp"
    "$internal/hash_kdf.cpp"
    "$internal/sha256.cpp"
    "$internal/sha3.cpp"
)
"$cxx" -std=c++20 -O3 -I"$repo_root/pqfold_v2_cpp/include" \
    -I"$internal" "$tmp/reference.cpp" "${sources[@]}" -o "$tmp/nlm512_reference"
"$cxx" -std=c++20 -O3 -I"$repo_root/pqfold_v2_cpp/include" \
    -I"$internal" "$tests/nlm512_stream.cpp" "${sources[@]}" -o "$tmp/nlm512_stream"
"$cxx" -std=c++20 -O3 -I"$repo_root/pqfold_v2_cpp/include" \
    -I"$internal" "$tests/test_nlm512_filters.cpp" "${sources[@]}" \
    -o "$tmp/test_nlm512_filters"

: > "$results"
{
    echo "NLM-512 P4C reproducibility run"
    date -u '+utc=%Y-%m-%dT%H:%M:%SZ'
    "$cxx" --version | sed -n '1p'
    "$python" --version
    "$python" -c 'import scipy; print("scipy=" + scipy.__version__)'
    echo "PractRand executable=$rng_test"
    echo "PractRand 0.94 source archive SHA-256=$practrand_archive_sha256"
    if [[ "$practrand_archive_sha256" != "installed-binary" ]]; then
        echo "PractRand 0.94 temporary patch: show_checkpoint returns biggest_decimal_suspicion"
    fi
    echo "PractRand limit=$limit; blocks=$blocks"
    "$python" -c 'import z3; print("z3=" + z3.get_version_string())'
    echo
} | tee -a "$results"

"$python" "$analysis_dir/bounds_sat_milp.py" \
    --reference-bin "$tmp/nlm512_reference" \
    --stream-bin "$tmp/nlm512_stream" | tee -a "$results"

echo | tee -a "$results"
echo "C++ test_nlm512_filters:" | tee -a "$results"
"$tmp/test_nlm512_filters" 2>&1 | tee -a "$results"

echo | tee -a "$results"
echo "Standalone generator throughput:" | tee -a "$results"
"$python" - "$tmp/nlm512_stream" <<'PY' | tee -a "$results"
import subprocess
import sys
import time

started = time.perf_counter()
subprocess.run([sys.argv[1], "16777216"], stdout=subprocess.DEVNULL, check=True)
elapsed = time.perf_counter() - started
print("generated_GiB=1 duration_seconds=%.2f throughput_MBps=%.2f" %
      (elapsed, 1073.741824 / elapsed))
PY

echo | tee -a "$results"
echo "PractRand raw output:" | tee -a "$results"
set +e
"$tmp/nlm512_stream" "$blocks" | "$rng_test" stdin64 -tlmax "$limit" \
    > "$tmp/practrand.log" 2>&1
practrand_status=$?
set -e
echo "practrand_exit_code=$practrand_status" | tee -a "$results"
cat "$tmp/practrand.log" | tee -a "$results"
"$python" - "$tmp/practrand.log" <<'PY' | tee -a "$results"
import collections
import re
import sys

counts = collections.Counter()
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    match = re.search(
        r"\b(FAIL|very suspicious|suspicious|mildly suspicious|unusual)\s*$",
        line,
        re.IGNORECASE,
    )
    if match:
        counts[match.group(1).lower()] += 1
for label in ("FAIL", "very suspicious", "suspicious", "mildly suspicious", "unusual"):
    print("practrand_%s=%d" % (label.lower().replace(" ", "_"), counts[label.lower()]))
PY
if [[ "$practrand_status" -ne 0 ]]; then
    echo "PractRand failed; captured output above." >&2
    exit "$practrand_status"
fi
echo "verify_nlm512_exit_code=0" | tee -a "$results"
if [[ -f "$historical" ]]; then
    printf '\n' >> "$results"
    cat "$historical" >> "$results"
fi
cp -- "$results" "$final_results"
