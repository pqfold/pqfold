<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# pqfold-sys

Offline Rust FFI bindings for `libpqfold_v2`. This crate has no crates.io
dependencies.

Set `PQFOLD_LIB_DIR` to the pqfold native library directory (`libpqfold_v2.so`
on Linux, `pqfold_v2.lib` on MSVC), and `PQFOLD_OQS_LIB_DIR` to the liboqs
library directory. On Windows, put both DLLs on `PATH`.

```sh
PQFOLD_LIB_DIR=/tmp/pqfold-prefix/lib \
PQFOLD_OQS_LIB_DIR=/opt/liboqs/lib \
cargo test --offline
```

For static linking, set `PQFOLD_STATIC=1` and point those directories at a
pqfold build containing `pqfold_v2_gate1a` and `pqfold_monocypher` archives
and a liboqs static build with `OQS_USE_OPENSSL=OFF`. On MSVC, do not mix the
liboqs import library with the static library; use the directory from the
static build and match the MSVC runtime used by Rust.

On Unix, the default shared build adds rpath entries for this crate's own
tests; downstream binaries should set their own loader paths. The crate uses
ABI version 2 and exposes all 13 C exports. Use the sibling `pqfold` crate
for safe config and callback ownership.
