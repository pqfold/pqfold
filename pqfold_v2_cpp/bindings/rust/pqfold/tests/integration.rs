// SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
// SPDX-License-Identifier: AGPL-3.0-or-later

use pqfold::{Cell, Config, ExtraEntropy, MonotonicStore, Role, Session, SessionBuilder};
use pqfold::{State, Status, WrappingKey, CELL_SIZE, MAX_ID_LEN};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const A: &[u8] = b"127.0.0.1:31000";
const B: &[u8] = b"127.0.0.1:31001";
const B_NEW: &[u8] = b"127.0.0.1:31002";

fn builder(id: &[u8], role: Role, roaming: bool) -> SessionBuilder {
    let mut config = Config::new(id, role).unwrap();
    config.flags.roaming = roaming;
    SessionBuilder::new(config)
}

fn tx(session: &mut Session, cell: &mut Cell, addr: &mut [u8], now: u64) -> Option<usize> {
    match session.tx_cell_to(cell, addr, now) {
        Ok(n) => Some(n),
        Err(Status::PQFOLD_STATUS_NO_DATA) => None,
        other => panic!("unexpected transmit result: {other:?}"),
    }
}

fn deliver(session: &mut Session, cell: &Cell, source: &[u8], now: u64) {
    assert!(matches!(
        session.rx_cell(cell, source, now),
        Ok(())
            | Err(Status::PQFOLD_STATUS_DUPLICATE
                | Status::PQFOLD_STATUS_REPLAY
                | Status::PQFOLD_STATUS_TOO_OLD
                | Status::PQFOLD_STATUS_BUFFERED)
    ));
}

fn handshake(a: &mut Session, b: &mut Session, now: &mut u64) {
    let mut cell = [0; CELL_SIZE];
    let mut addr = [0; 64];
    for _ in 0..4_000 {
        *now += 1;
        if let Some(n) = tx(a, &mut cell, &mut addr, *now) {
            assert_eq!(&addr[..n], B);
            deliver(b, &cell, A, *now);
        }
        if let Some(n) = tx(b, &mut cell, &mut addr, *now) {
            assert_eq!(&addr[..n], A);
            deliver(a, &cell, B, *now);
        }
        if a.info().unwrap().state == State::PQFOLD_STATE_ACTIVE
            && b.info().unwrap().state == State::PQFOLD_STATE_ACTIVE
        {
            break;
        }
    }
    assert_eq!(a.info().unwrap().state, State::PQFOLD_STATE_ACTIVE);
    assert_eq!(b.info().unwrap().state, State::PQFOLD_STATE_ACTIVE);
}

#[cfg(unix)]
mod posix {
    extern "C" {
        pub fn fork() -> i32;
        pub fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        pub fn _exit(code: i32) -> !;
    }
}

#[cfg(unix)]
fn branch_cells(session: &mut Session, data: &[u8], mut now: u64) -> Vec<Cell> {
    let mut cell = [0; CELL_SIZE];
    let mut addr = [0; 64];
    let mut cells = Vec::new();
    session.send(data, now).unwrap();
    for _ in 0..32 {
        if tx(session, &mut cell, &mut addr, now).is_some() {
            cells.push(cell);
        }
        now += 1;
    }
    cells
}

// The C ABI has no state-clone hook, so a real process fork duplicates the live
// session; both branches then continue the same authenticated C0 chain.
#[cfg(unix)]
fn fork_conflict_locks_responder() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let mut a = builder(b"A", Role::Initiator, true).create().unwrap();
    let mut b = builder(b"B", Role::Responder, true).create().unwrap();
    a.trust_peer(b"B", &b.identity().unwrap()).unwrap();
    b.trust_peer(b"A", &a.identity().unwrap()).unwrap();
    let mut now = 60_000;
    a.connect(B, now).unwrap();
    handshake(&mut a, &mut b, &mut now);
    let mut cell = [0; CELL_SIZE];
    let mut addr = [0; 64];
    for _ in 0..500 {
        now += 1;
        if tx(&mut a, &mut cell, &mut addr, now).is_some() {
            deliver(&mut b, &cell, A, now);
        }
        if tx(&mut b, &mut cell, &mut addr, now).is_some() {
            deliver(&mut a, &cell, B, now);
        }
    }

    let (mut parent_end, mut child_end) = UnixStream::pair().unwrap();
    let pid = unsafe { posix::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for cell in branch_cells(&mut a, b"alternate", now) {
                child_end.write_all(&cell).unwrap();
            }
        }))
        .is_ok();
        unsafe { posix::_exit(if ok { 0 } else { 1 }) }
    }
    drop(child_end);
    let original = branch_cells(&mut a, &[0x5a; 1000], now);
    let mut forked = Vec::new();
    parent_end.read_to_end(&mut forked).unwrap();
    let mut wait_status = -1;
    assert_eq!(unsafe { posix::waitpid(pid, &mut wait_status, 0) }, pid);
    assert_eq!(wait_status, 0, "forked branch failed");
    assert!(original.len() >= 2, "original branch produced too few cells");
    assert!(!forked.is_empty() && forked.len() % CELL_SIZE == 0);

    for cell in original.iter().skip(1).rev() {
        deliver(&mut b, cell, A, now);
    }
    let locked = forked.chunks_exact(CELL_SIZE).any(|raw| {
        let cell: &Cell = raw.try_into().unwrap();
        b.rx_cell(cell, A, now) == Err(Status::PQFOLD_STATUS_FORK_LOCKED)
    });
    assert!(locked, "forked C0 chain was not detected");
    assert_eq!(b.info().unwrap().state, State::PQFOLD_STATE_FORK_LOCKED);
    assert_eq!(b.send(b"x", now), Err(Status::PQFOLD_STATUS_FORK_LOCKED));
    assert_eq!(
        b.rx_cell(&original[0], A, now),
        Err(Status::PQFOLD_STATUS_FORK_LOCKED)
    );
}

struct Store(Arc<AtomicBool>);

impl MonotonicStore for Store {
    fn record(&mut self, _: u32, _: u64) -> bool {
        !self.0.load(Ordering::Relaxed)
    }
}

#[test]
fn identity_handshake_transfer_roaming_and_rollback() {
    let deny = Arc::new(AtomicBool::new(false));
    let mut original = builder(b"A", Role::Initiator, true).create().unwrap();
    let a_pk = original.identity().unwrap();
    let key = WrappingKey::new([42; 32]);
    let blob = original.export_identity(&key).unwrap();
    drop(original);
    let mut a = builder(b"A", Role::Initiator, true)
        .monotonic_store(Store(deny.clone()))
        .import_identity(&key, &blob)
        .unwrap();
    let mut b = builder(b"B", Role::Responder, true).create().unwrap();
    assert_eq!(a.identity().unwrap(), a_pk);
    a.trust_peer(b"B", &b.identity().unwrap()).unwrap();
    b.trust_peer(b"A", &a_pk).unwrap();

    let mut now = 60_000;
    let mut cell = [0; CELL_SIZE];
    let mut addr = [0; 64];
    a.connect(B, now).unwrap();
    assert_eq!(
        a.tx_cell(&mut cell, now),
        Err(Status::PQFOLD_STATUS_INVALID_ARG)
    );
    handshake(&mut a, &mut b, &mut now);
    assert!(!b.recv_available().unwrap());

    let message = b"binary\0\r\n";
    a.send(message, now).unwrap();
    for _ in 0..200 {
        now += 1;
        if let Some(n) = tx(&mut a, &mut cell, &mut addr, now) {
            assert_eq!(&addr[..n], B);
            deliver(&mut b, &cell, A, now);
        }
        if let Some(n) = tx(&mut b, &mut cell, &mut addr, now) {
            assert_eq!(&addr[..n], A);
            deliver(&mut a, &cell, B, now);
        }
        if b.recv_available().unwrap() {
            break;
        }
    }
    assert!(b.recv_available().unwrap());
    let mut received = [0; 64];
    let n = b.recv(&mut received).unwrap();
    assert_eq!(&received[..n], message);
    assert!(!b.recv_available().unwrap());

    b.send(message, now).unwrap();
    let mut reply_len = 0;
    for _ in 0..200 {
        now += 1;
        if let Some(n) = tx(&mut b, &mut cell, &mut addr, now) {
            assert_eq!(&addr[..n], A);
            deliver(&mut a, &cell, B_NEW, now);
        }
        if a.recv_available().unwrap() {
            reply_len = a.recv(&mut received).unwrap();
            break;
        }
    }
    assert_eq!(&received[..reply_len], message);
    assert_eq!(
        a.tx_cell_to(&mut cell, &mut [], now),
        Err(Status::PQFOLD_STATUS_BUFFER_TOO_SMALL)
    );
    let mut saw_probe = false;
    for _ in 0..500 {
        now += 1;
        if let Some(n) = tx(&mut a, &mut cell, &mut addr, now) {
            saw_probe |= &addr[..n] == B_NEW;
            deliver(&mut b, &cell, A, now);
        }
        if tx(&mut b, &mut cell, &mut addr, now).is_some() {
            deliver(&mut a, &cell, B_NEW, now);
        }
    }
    assert!(saw_probe);
    a.send(message, now).unwrap();
    let mut routed_data = 0;
    for _ in 0..200 {
        now += 1;
        if let Some(n) = tx(&mut a, &mut cell, &mut addr, now) {
            assert_eq!(&addr[..n], B_NEW);
            deliver(&mut b, &cell, A, now);
        }
        if b.recv_available().unwrap() {
            routed_data = b.recv(&mut received).unwrap();
            break;
        }
    }
    assert_eq!(&received[..routed_data], message);

    deny.store(true, Ordering::Relaxed);
    assert_eq!(a.send(message, now), Err(Status::PQFOLD_STATUS_ROLLBACK_REJECTED));
    assert_eq!(a.recv_available(), Err(Status::PQFOLD_STATUS_ROLLBACK_REJECTED));

    #[cfg(unix)]
    fork_conflict_locks_responder();
}

struct PanickingEntropy(Arc<AtomicBool>);

impl ExtraEntropy for PanickingEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Option<usize> {
        panic!("test callback panic");
    }
}

impl Drop for PanickingEntropy {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[test]
fn rejects_overlong_ids_and_contains_callback_panic() {
    assert!(Config::new(&[1; MAX_ID_LEN + 1], Role::Initiator).is_err());
    assert!(Config::new(&[1; MAX_ID_LEN], Role::Initiator).is_ok());
    let dropped = Arc::new(AtomicBool::new(false));
    assert_eq!(
        builder(b"A", Role::Initiator, false)
            .extra_entropy(PanickingEntropy(dropped.clone()))
            .create()
            .err(),
        Some(Status::PQFOLD_STATUS_INTERNAL_ERROR)
    );
    assert!(dropped.load(Ordering::Relaxed));

    let session = builder(b"A", Role::Initiator, false).create().unwrap();
    std::thread::spawn(move || {
        assert_eq!(session.info().unwrap().state, State::PQFOLD_STATE_INIT);
    })
    .join()
    .unwrap();
}
