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

## Minimal example

```rust
use pqfold::{Config, Identity, MonotonicStore, Role, SessionBuilder, Status, CELL_SIZE};

struct DurableCounter; // persist (generation, sequence) durably before returning true

impl MonotonicStore for DurableCounter {
    fn record(&mut self, _generation: u32, _sequence: u64) -> bool {
        true
    }
}

fn start(peer: &Identity, now_ms: u64) -> Result<(), Status> {
    let mut config = Config::new(b"client", Role::Initiator)?;
    config.flags.roaming = true;
    let mut session = SessionBuilder::new(config)
        .monotonic_store(DurableCounter)
        .create()?;
    session.trust_peer(b"server", peer)?;
    session.connect(b"192.0.2.1:4000", now_ms)?;
    let (mut cell, mut addr) = ([0u8; CELL_SIZE], [0u8; 64]);
    match session.tx_cell_to(&mut cell, &mut addr, now_ms) {
        Ok(_len) => { /* send `cell` over UDP to &addr[.._len] */ }
        Err(Status::PQFOLD_STATUS_NO_DATA) => {}
        Err(status) => return Err(status),
    }
    Ok(())
}
```

## Tests

Set `PQFOLD_LIB_DIR` and `PQFOLD_OQS_LIB_DIR` as
described for `pqfold-sys`, then run:

```sh
cargo test --offline -- --test-threads=1
```

The integration test covers identity export/import, handshake, data
transfer, `tx_cell_to` address roaming, `ROLLBACK_REJECTED` and, on Unix, a
real `fork()` that must end in `FORK_LOCKED`; `--test-threads=1` keeps the
forking test isolated. See the repository [Quickstart](../../../../docs/QUICKSTART.md)
for tunnel and C host examples.
