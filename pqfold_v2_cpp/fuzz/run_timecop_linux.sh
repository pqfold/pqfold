#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$ROOT/build_timecop}"
TIMECOP_BUILD_DIR="${TIMECOP_BUILD_DIR:-${BUILD_DIR}_valgrind}"
OQS_DIR="${PQFOLD_OQS_DIR:-$ROOT/../pqfold/build/_deps/liboqs-build}"
OQS_INCLUDE_DIR="${PQFOLD_OQS_INCLUDE_DIR:-$OQS_DIR/include}"
OQS_LIBRARY="${PQFOLD_OQS_LIBRARY:-}"
FUZZ_SECONDS="${FUZZ_SECONDS:-10}"
CC="${CC:-clang}"
CXX="${CXX:-clang++}"

command -v "$CC" >/dev/null
command -v "$CXX" >/dev/null
command -v valgrind >/dev/null
if [[ -z "$OQS_LIBRARY" ]]; then
    for candidate in "$OQS_DIR/lib/liboqs.so" "$OQS_DIR/lib/liboqs.a" \
                     "$OQS_DIR/lib64/liboqs.so" "$OQS_DIR/lib64/liboqs.a"; do
        if [[ -f "$candidate" ]]; then
            OQS_LIBRARY="$candidate"
            break
        fi
    done
fi
if [[ ! -f "$OQS_INCLUDE_DIR/oqs/oqs.h" || ! -f "$OQS_LIBRARY" ]]; then
    echo "liboqs headers/library not found under $OQS_DIR" >&2
    exit 1
fi

cmake -S "$ROOT" -B "$BUILD_DIR" \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DPQFOLD_OQS_DIR="$OQS_DIR" \
    -DPQFOLD_OQS_INCLUDE_DIR="$OQS_INCLUDE_DIR" \
    -DPQFOLD_OQS_LIBRARY="$OQS_LIBRARY" \
    -DBUILD_TESTING=OFF \
    -DPQFOLD_BUILD_FUZZERS=ON \
    -DPQFOLD_USE_LIBFUZZER=ON \
    -DPQFOLD_BUILD_TIMECOP=OFF
cmake --build "$BUILD_DIR" --parallel \
    --target fuzz_wire_parsers fuzz_rx_cell_abi fuzz_duplex_network

mkdir -p "$BUILD_DIR/corpus/wire" "$BUILD_DIR/corpus/abi" "$BUILD_DIR/corpus/duplex"
for target in fuzz_wire_parsers fuzz_rx_cell_abi fuzz_duplex_network; do
    corpus="${target#fuzz_}"
    case "$target" in
        fuzz_wire_parsers) corpus=wire ;;
        fuzz_rx_cell_abi) corpus=abi ;;
        fuzz_duplex_network) corpus=duplex ;;
    esac
    "$BUILD_DIR/$target" -max_total_time="$FUZZ_SECONDS" \
        "$BUILD_DIR/corpus/$corpus"
done

cmake -S "$ROOT" -B "$TIMECOP_BUILD_DIR" \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DPQFOLD_OQS_DIR="$OQS_DIR" \
    -DPQFOLD_OQS_INCLUDE_DIR="$OQS_INCLUDE_DIR" \
    -DPQFOLD_OQS_LIBRARY="$OQS_LIBRARY" \
    -DBUILD_TESTING=OFF \
    -DPQFOLD_BUILD_FUZZERS=ON \
    -DPQFOLD_USE_LIBFUZZER=OFF \
    -DPQFOLD_BUILD_TIMECOP=ON
cmake --build "$TIMECOP_BUILD_DIR" --parallel --target fuzz_timecop
valgrind --tool=memcheck --track-origins=yes --undef-value-errors=yes \
    --error-exitcode=99 "$TIMECOP_BUILD_DIR/fuzz_timecop" --timecop
