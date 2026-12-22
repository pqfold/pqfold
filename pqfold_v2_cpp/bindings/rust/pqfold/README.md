<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# pqfold

Safe, sans-I/O Rust bindings for pqfold v2. The only Rust dependency is the
local `pqfold-sys` crate; tests use `cargo test --offline`. Follow the
[native link setup](../pqfold-sys/README.md) first. On Linux, add the native
library directories to `LD_LIBRARY_PATH` when running downstream binaries and
tests with shared linking.

Create a `Config` and pass it to `SessionBuilder`. Exchange and authenticate
peer public identities before calling `trust_peer`. Drive the session using
`rx_cell` and `tx_cell` (or `tx_cell_to` for roaming) with a monotonic clock.
`recv_available` is a non-consuming probe; `Status` preserves the C ABI
error codes, including terminal session failures.

Use a caller-supplied `WrappingKey` for identity export and import, and keep
the wrapping key separate from the encrypted blob. `Secret` wipes its owned
storage on drop. Sessions are `Send`, not `Sync`; callbacks execute
synchronously and must not re-enter the session. A callback panic with
unwinding enabled is treated as a callback refusal.
