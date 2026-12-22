// SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Safe, sans-I/O bindings to pqfold C ABI v2.

use pqfold_sys as ffi;
use std::ffi::{c_int, c_void};
use std::mem::{self, MaybeUninit};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::atomic::{compiler_fence, Ordering};

pub use ffi::{
    pqfold_info as Info, pqfold_state_t as State, pqfold_status_t as Status,
    PQFOLD_CELL_SIZE as CELL_SIZE, PQFOLD_IDENTITY_BLOB_LEN as IDENTITY_BLOB_LEN,
    PQFOLD_MAX_ID_LEN as MAX_ID_LEN,
};

pub type Result<T> = std::result::Result<T, Status>;
pub type Cell = [u8; CELL_SIZE];
pub type WrappingKey = Secret<{ ffi::PQFOLD_IDENTITY_WRAP_KEY_LEN }>;

/// Owned secret storage. Drop wipes this storage, not caller copies or prior moves.
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            unsafe { ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Identity {
    pub ed25519: [u8; ffi::PQFOLD_ED25519_PK_LEN],
    pub mldsa: [u8; ffi::PQFOLD_MLDSA_PK_LEN],
}

#[derive(Clone, Copy, Debug)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Copy, Debug, Default)]
pub enum Handshake {
    #[default]
    StrictWaitAck,
    FastStart1Rtt,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Flags {
    pub handshake: Handshake,
    pub chaff: bool,
    pub roaming: bool,
}

pub struct Config {
    node_id: Vec<u8>,
    role: Role,
    pub flags: Flags,
    pub pacing_ms: u32,
    pub deep_interval_epochs: u32,
    pub max_epochs_without_deep: u32,
    pub fold_interval_c0: u32,
    pub ewma_alpha: f64,
    pub cookie_key: Option<Secret<{ ffi::PQFOLD_COOKIE_KEY_LEN }>>,
}

fn validate_id(id: &[u8]) -> Result<()> {
    if id.is_empty() || id.len() > MAX_ID_LEN {
        Err(Status::PQFOLD_STATUS_INVALID_ARG)
    } else {
        Ok(())
    }
}

impl Config {
    pub fn new(node_id: &[u8], role: Role) -> Result<Self> {
        validate_id(node_id)?;
        Ok(Self {
            node_id: node_id.to_vec(),
            role,
            flags: Flags::default(),
            pacing_ms: 0,
            deep_interval_epochs: 0,
            max_epochs_without_deep: 0,
            fold_interval_c0: 0,
            ewma_alpha: 0.0,
            cookie_key: None,
        })
    }
}

/// Persist a high-water mark. Return `false` to reject it and stop the session.
pub trait MonotonicStore: Send {
    fn record(&mut self, generation: u32, sequence: u64) -> bool;
}

/// Fill a nonempty prefix and return its length, or return `None` to decline.
/// The C ABI still uses its OS random source; this callback does not replace it.
pub trait ExtraEntropy: Send {
    fn fill(&mut self, output: &mut [u8]) -> Option<usize>;
}

#[derive(Default)]
struct Callbacks {
    monotonic: Option<Box<dyn MonotonicStore>>,
    entropy: Option<Box<dyn ExtraEntropy>>,
}

fn callback(f: impl FnOnce() -> bool) -> c_int {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(success) => c_int::from(success),
        Err(payload) => {
            // A user-defined panic payload can itself panic in Drop.
            mem::forget(payload);
            0
        }
    }
}

unsafe extern "C" fn record(ctx: *mut c_void, generation: u32, sequence: u64) -> c_int {
    callback(|| {
        let cb = unsafe { &mut *ctx.cast::<Callbacks>() };
        cb.monotonic
            .as_mut()
            .is_some_and(|store| store.record(generation, sequence))
    })
}

unsafe extern "C" fn fill(ctx: *mut c_void, out: *mut u8, len: *mut usize) -> c_int {
    callback(|| {
        if ctx.is_null() || out.is_null() || len.is_null() {
            return false;
        }
        let cb = unsafe { &mut *ctx.cast::<Callbacks>() };
        let cap = unsafe { *len };
        if cap == 0 {
            return false;
        }
        let output = unsafe { slice::from_raw_parts_mut(out, cap) };
        match cb.entropy.as_mut().and_then(|entropy| entropy.fill(output)) {
            Some(n) if n != 0 && n <= cap => {
                unsafe { *len = n };
                true
            }
            _ => false,
        }
    })
}

pub struct SessionBuilder {
    config: Config,
    callbacks: Callbacks,
}

impl SessionBuilder {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            callbacks: Callbacks::default(),
        }
    }

    pub fn monotonic_store(mut self, store: impl MonotonicStore + 'static) -> Self {
        self.callbacks.monotonic = Some(Box::new(store));
        self
    }

    pub fn extra_entropy(mut self, entropy: impl ExtraEntropy + 'static) -> Self {
        self.callbacks.entropy = Some(Box::new(entropy));
        self
    }

    pub fn create(self) -> Result<Session> {
        self.open(|cfg, out| unsafe { ffi::pqfold_create(cfg, out) })
    }

    pub fn import_identity(self, key: &WrappingKey, blob: &[u8]) -> Result<Session> {
        self.open(|cfg, out| unsafe {
            ffi::pqfold_import_identity(cfg, key.0.as_ptr(), blob.as_ptr(), blob.len(), out)
        })
    }

    fn open(
        self,
        create: impl FnOnce(&ffi::pqfold_config, &mut *mut ffi::pqfold_ctx) -> Status,
    ) -> Result<Session> {
        let monotonic_cb = self.callbacks.monotonic.as_ref().map(|_| record as _);
        let extra_entropy_cb = self.callbacks.entropy.as_ref().map(|_| fill as _);
        let config = self.config;
        let mut flags = match config.flags.handshake {
            Handshake::StrictWaitAck => ffi::PQFOLD_FLAG_STRICT_WAIT_ACK,
            Handshake::FastStart1Rtt => ffi::PQFOLD_FLAG_FAST_START_1RTT,
        };
        if config.flags.chaff {
            flags |= ffi::PQFOLD_FLAG_CHAFF_ENABLE;
        }
        if config.flags.roaming {
            flags |= ffi::PQFOLD_FLAG_ALLOW_ROAMING;
        }
        let callbacks = Box::into_raw(Box::new(self.callbacks));
        let cfg = ffi::pqfold_config {
            struct_size: mem::size_of::<ffi::pqfold_config>() as u32,
            abi_version: ffi::PQFOLD_ABI_VERSION,
            node_id: config.node_id.as_ptr(),
            node_id_len: config.node_id.len(),
            role: match config.role {
                Role::Initiator => ffi::pqfold_role_t::PQFOLD_ROLE_INITIATOR,
                Role::Responder => ffi::pqfold_role_t::PQFOLD_ROLE_RESPONDER,
            },
            flags,
            cookie_key: config.cookie_key.as_ref().map_or(ptr::null(), |key| key.0.as_ptr()),
            deep_interval_epochs: config.deep_interval_epochs,
            max_epochs_without_deep: config.max_epochs_without_deep,
            fold_interval_c0: config.fold_interval_c0,
            ewma_alpha: config.ewma_alpha,
            pacing_ms: config.pacing_ms,
            monotonic_cb,
            monotonic_ctx: callbacks.cast(),
            extra_entropy_cb,
            extra_entropy_ctx: callbacks.cast(),
            ..ffi::pqfold_config::default()
        };
        let mut raw = ptr::null_mut();
        let result = check(create(&cfg, &mut raw))
            .and_then(|()| NonNull::new(raw).ok_or(Status::PQFOLD_STATUS_INTERNAL_ERROR));
        match result {
            Ok(raw) => Ok(Session { raw, callbacks }),
            Err(error) => {
                unsafe { drop(Box::from_raw(callbacks)) };
                Err(error)
            }
        }
    }
}

fn check(status: Status) -> Result<()> {
    match status {
        Status::PQFOLD_OK => Ok(()),
        other => Err(other),
    }
}

/// An owned C session. It can move between threads but cannot be shared between them.
pub struct Session {
    raw: NonNull<ffi::pqfold_ctx>,
    callbacks: *mut Callbacks,
}

// The C context is used synchronously, and both owned callbacks are Send.
unsafe impl Send for Session {}

impl Session {
    pub fn identity(&self) -> Result<Identity> {
        let mut identity = Identity {
            ed25519: [0; ffi::PQFOLD_ED25519_PK_LEN],
            mldsa: [0; ffi::PQFOLD_MLDSA_PK_LEN],
        };
        check(unsafe {
            ffi::pqfold_get_identity(
                self.raw.as_ptr(),
                identity.ed25519.as_mut_ptr(),
                identity.mldsa.as_mut_ptr(),
            )
        })?;
        Ok(identity)
    }

    pub fn export_identity(&mut self, key: &WrappingKey) -> Result<[u8; IDENTITY_BLOB_LEN]> {
        let mut blob = [0; IDENTITY_BLOB_LEN];
        let mut len = 0;
        check(unsafe {
            ffi::pqfold_export_identity(
                self.raw.as_ptr(), key.0.as_ptr(), blob.as_mut_ptr(), blob.len(), &mut len,
            )
        })?;
        if len != blob.len() {
            return Err(Status::PQFOLD_STATUS_INTERNAL_ERROR);
        }
        Ok(blob)
    }

    pub fn trust_peer(&mut self, id: &[u8], identity: &Identity) -> Result<()> {
        validate_id(id)?;
        check(unsafe {
            ffi::pqfold_trust_peer(
                self.raw.as_ptr(), id.as_ptr(), id.len(), identity.ed25519.as_ptr(),
                identity.mldsa.as_ptr(),
            )
        })
    }

    pub fn connect(&mut self, address: &[u8], now_ms: u64) -> Result<()> {
        check(unsafe {
            ffi::pqfold_connect(self.raw.as_ptr(), address.as_ptr(), address.len(), now_ms)
        })
    }

    pub fn send(&mut self, data: &[u8], now_ms: u64) -> Result<()> {
        check(unsafe { ffi::pqfold_send(self.raw.as_ptr(), data.as_ptr(), data.len(), now_ms) })
    }

    pub fn recv(&mut self, out: &mut [u8]) -> Result<usize> {
        let mut len = 0;
        check(unsafe { ffi::pqfold_recv(self.raw.as_ptr(), out.as_mut_ptr(), out.len(), &mut len) })?;
        Ok(len)
    }

    /// Probe without consuming a byte from the application's stream.
    pub fn recv_available(&mut self) -> Result<bool> {
        match self.recv(&mut []) {
            Err(Status::PQFOLD_STATUS_BUFFER_TOO_SMALL) => Ok(true),
            Err(Status::PQFOLD_STATUS_NO_DATA) => Ok(false),
            Err(other) => Err(other),
            Ok(_) => Err(Status::PQFOLD_STATUS_INTERNAL_ERROR),
        }
    }

    pub fn rx_cell(&mut self, cell: &Cell, source: &[u8], now_ms: u64) -> Result<()> {
        check(unsafe {
            ffi::pqfold_rx_cell(self.raw.as_ptr(), cell.as_ptr(), source.as_ptr(), source.len(), now_ms)
        })
    }

    pub fn tx_cell(&mut self, cell: &mut Cell, now_ms: u64) -> Result<()> {
        check(unsafe { ffi::pqfold_tx_cell(self.raw.as_ptr(), cell.as_mut_ptr(), now_ms) })
    }

    /// Write one cell and its opaque destination, returning the destination length.
    /// An undersized destination buffer does not consume the cell.
    pub fn tx_cell_to(
        &mut self, cell: &mut Cell, destination: &mut [u8], now_ms: u64,
    ) -> Result<usize> {
        let mut len = 0;
        check(unsafe {
            ffi::pqfold_tx_cell_to(
                self.raw.as_ptr(), cell.as_mut_ptr(), destination.as_mut_ptr(), destination.len(),
                &mut len, now_ms,
            )
        })?;
        Ok(len)
    }

    pub fn info(&self) -> Result<Info> {
        let mut info = MaybeUninit::uninit();
        check(unsafe { ffi::pqfold_get_info(self.raw.as_ptr(), info.as_mut_ptr()) })?;
        Ok(unsafe { info.assume_init() })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            ffi::pqfold_destroy(self.raw.as_ptr());
            drop(Box::from_raw(self.callbacks));
        }
    }
}
