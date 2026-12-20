<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# pqfold-sys

Offline Rust FFI bindings for `libpqfold_v2`. This crate has no crates.io
dependencies.

Set `PQFOLD_LIB_DIR` to the directory containing `libpqfold_v2.so` or
`pqfold_v2.dll`, and `PQFOLD_OQS_LIB_DIR` to the liboqs library directory.
Set `PQFOLD_INCLUDE_DIR` when headers are outside the source tree.

```sh
PQFOLD_LIB_DIR=/tmp/pqfold-prefix/lib \
PQFOLD_OQS_LIB_DIR=/opt/liboqs/lib \
PQFOLD_INCLUDE_DIR=/tmp/pqfold-prefix/include \
cargo test --offline
```

On Linux, `build.rs` adds runtime rpath entries for the supplied library
directories. The crate uses ABI version 2 and exposes all 13 C exports.
