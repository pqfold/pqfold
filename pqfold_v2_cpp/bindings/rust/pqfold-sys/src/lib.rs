// SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(non_camel_case_types)]

use std::ffi::{c_int, c_void};
use std::ptr;

pub const PQFOLD_CELL_SIZE: usize = 576;
pub const PQFOLD_MAX_ID_LEN: usize = 205;
pub const PQFOLD_COOKIE_KEY_LEN: usize = 32;
pub const PQFOLD_ED25519_SEED_LEN: usize = 32;
pub const PQFOLD_ED25519_PK_LEN: usize = 32;
pub const PQFOLD_MLDSA_PK_LEN: usize = 2592;
pub const PQFOLD_MLDSA_SK_LEN: usize = 4896;
pub const PQFOLD_ABI_VERSION: u32 = 2;
pub const PQFOLD_FLAG_FAST_START_1RTT: u32 = 1 << 0;
pub const PQFOLD_FLAG_STRICT_WAIT_ACK: u32 = 1 << 1;
pub const PQFOLD_FLAG_CHAFF_ENABLE: u32 = 1 << 2;
pub const PQFOLD_FLAG_ALLOW_ROAMING: u32 = 1 << 4;
pub const PQFOLD_IDENTITY_WRAP_KEY_LEN: usize = 32;
pub const PQFOLD_IDENTITY_BLOB_LEN: usize =
    8 + 12 + PQFOLD_ED25519_SEED_LEN + PQFOLD_MLDSA_PK_LEN +
    PQFOLD_MLDSA_SK_LEN + 16;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum pqfold_status_t {
    PQFOLD_OK = 0,
    PQFOLD_STATUS_NO_DATA,
    PQFOLD_STATUS_REJECTED,
    PQFOLD_STATUS_DUPLICATE,
    PQFOLD_STATUS_REPLAY,
    PQFOLD_STATUS_TOO_OLD,
    PQFOLD_STATUS_BUFFERED,
    PQFOLD_STATUS_FORK_LOCKED,
    PQFOLD_STATUS_TIMEOUT,
    PQFOLD_STATUS_ROLLBACK_REJECTED,
    PQFOLD_STATUS_DEEP_OVERDUE,
    PQFOLD_STATUS_INVALID_ARG,
    PQFOLD_STATUS_BUFFER_TOO_SMALL,
    PQFOLD_STATUS_INTERNAL_ERROR,
    PQFOLD_STATUS_ABI_MISMATCH,
    PQFOLD_STATUS_WOULD_BLOCK,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum pqfold_state_t {
    PQFOLD_STATE_INIT = 0,
    PQFOLD_STATE_ACTIVE = 1,
    PQFOLD_STATE_FORK_LOCKED = 2,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum pqfold_role_t {
    PQFOLD_ROLE_UNSPECIFIED = 0,
    PQFOLD_ROLE_INITIATOR = 1,
    PQFOLD_ROLE_RESPONDER = 2,
}

pub type pqfold_monotonic_fn =
    Option<unsafe extern "C" fn(*mut c_void, u32, u64) -> c_int>;
pub type pqfold_extra_entropy_fn =
    Option<unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize) -> c_int>;

#[repr(C)]
pub struct pqfold_config {
    pub struct_size: u32,
    pub abi_version: u32,
    pub node_id: *const u8,
    pub node_id_len: usize,
    pub role: pqfold_role_t,
    pub flags: u32,
    pub cookie_key: *const u8,
    pub ed25519_seed: *const u8,
    pub mldsa_sk: *const u8,
    pub mldsa_pk: *const u8,
    pub deep_interval_epochs: u32,
    pub max_epochs_without_deep: u32,
    pub fold_interval_c0: u32,
    pub ewma_alpha: f64,
    pub monotonic_cb: pqfold_monotonic_fn,
    pub monotonic_ctx: *mut c_void,
    pub extra_entropy_cb: pqfold_extra_entropy_fn,
    pub extra_entropy_ctx: *mut c_void,
    pub pacing_ms: u32,
    pub reserved: [u32; 4],
}

impl Default for pqfold_config {
    fn default() -> Self {
        // All fields accept zero, including the deliberately unspecified role.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct pqfold_info {
    pub state: pqfold_state_t,
    pub generation: u32,
    pub c0_tx_seq: u64,
    pub c0_rx_contiguous: u64,
    pub deep_overdue: c_int,
    pub hs_a_cached: c_int,
    pub active_init_buffers: usize,
    pub early_c0_buffered: usize,
    pub p_hat: f64,
    pub tx_window_free: u32,
    pub tx_window_max: u32,
}

#[repr(C)]
pub struct pqfold_ctx {
    _private: [u8; 0],
}

extern "C" {
    pub fn pqfold_create(cfg: *const pqfold_config, out_ctx: *mut *mut pqfold_ctx) -> pqfold_status_t;
    pub fn pqfold_destroy(ctx: *mut pqfold_ctx);
    pub fn pqfold_get_identity(ctx: *const pqfold_ctx, out_ed25519_pk: *mut u8, out_mldsa_pk: *mut u8) -> pqfold_status_t;
    pub fn pqfold_export_identity(ctx: *const pqfold_ctx, wrapping_key: *const u8, out: *mut u8, out_cap: usize, out_len: *mut usize) -> pqfold_status_t;
    pub fn pqfold_import_identity(cfg: *const pqfold_config, wrapping_key: *const u8, blob: *const u8, blob_len: usize, out_ctx: *mut *mut pqfold_ctx) -> pqfold_status_t;
    pub fn pqfold_trust_peer(ctx: *mut pqfold_ctx, peer_id: *const u8, peer_id_len: usize, peer_ed25519_pk: *const u8, peer_mldsa_pk: *const u8) -> pqfold_status_t;
    pub fn pqfold_connect(ctx: *mut pqfold_ctx, peer_addr: *const u8, peer_addr_len: usize, now_ms: u64) -> pqfold_status_t;
    pub fn pqfold_send(ctx: *mut pqfold_ctx, data: *const u8, data_len: usize, now_ms: u64) -> pqfold_status_t;
    pub fn pqfold_recv(ctx: *mut pqfold_ctx, out_buf: *mut u8, out_cap: usize, out_len: *mut usize) -> pqfold_status_t;
    pub fn pqfold_rx_cell(ctx: *mut pqfold_ctx, cell: *const u8, src_addr: *const u8, src_addr_len: usize, now_ms: u64) -> pqfold_status_t;
    pub fn pqfold_tx_cell(ctx: *mut pqfold_ctx, out_cell: *mut u8, now_ms: u64) -> pqfold_status_t;
    pub fn pqfold_tx_cell_to(ctx: *mut pqfold_ctx, out_cell: *mut u8, out_dst_addr: *mut u8, dst_cap: usize, out_dst_len: *mut usize, now_ms: u64) -> pqfold_status_t;
    pub fn pqfold_get_info(ctx: *const pqfold_ctx, out_info: *mut pqfold_info) -> pqfold_status_t;
}

pub mod safe {
    use super::*;

    pub struct Session {
        raw: *mut pqfold_ctx,
    }

    impl Session {
        /// # Safety
        /// The pointers in `cfg` must satisfy the C ABI contract. Callback
        /// contexts must remain valid until this session is dropped.
        pub unsafe fn create(mut cfg: pqfold_config) -> Result<Self, pqfold_status_t> {
            cfg.struct_size = std::mem::size_of::<pqfold_config>() as u32;
            cfg.abi_version = PQFOLD_ABI_VERSION;
            let mut raw = ptr::null_mut();
            let status = unsafe { pqfold_create(&cfg, &mut raw) };
            if status == pqfold_status_t::PQFOLD_OK && !raw.is_null() {
                Ok(Self { raw })
            } else {
                Err(status)
            }
        }

        pub fn identity(&self) -> Result<([u8; PQFOLD_ED25519_PK_LEN], Vec<u8>), pqfold_status_t> {
            let mut ed = [0u8; PQFOLD_ED25519_PK_LEN];
            let mut ml = vec![0u8; PQFOLD_MLDSA_PK_LEN];
            let status = unsafe { pqfold_get_identity(self.raw, ed.as_mut_ptr(), ml.as_mut_ptr()) };
            if status == pqfold_status_t::PQFOLD_OK { Ok((ed, ml)) } else { Err(status) }
        }

        pub fn trust_peer(&mut self, id: &[u8], ed: &[u8], ml: &[u8]) -> pqfold_status_t {
            if ed.len() != PQFOLD_ED25519_PK_LEN || ml.len() != PQFOLD_MLDSA_PK_LEN {
                return pqfold_status_t::PQFOLD_STATUS_INVALID_ARG;
            }
            unsafe { pqfold_trust_peer(self.raw, id.as_ptr(), id.len(), ed.as_ptr(), ml.as_ptr()) }
        }

        pub fn connect(&mut self, peer_addr: &[u8], now_ms: u64) -> pqfold_status_t {
            unsafe { pqfold_connect(self.raw, peer_addr.as_ptr(), peer_addr.len(), now_ms) }
        }

        pub fn send(&mut self, data: &[u8], now_ms: u64) -> pqfold_status_t {
            unsafe { pqfold_send(self.raw, data.as_ptr(), data.len(), now_ms) }
        }

        pub fn recv(&mut self, output: &mut [u8]) -> Result<usize, pqfold_status_t> {
            let mut len = 0usize;
            let status = unsafe { pqfold_recv(self.raw, output.as_mut_ptr(), output.len(), &mut len) };
            if status == pqfold_status_t::PQFOLD_OK { Ok(len) } else { Err(status) }
        }

        pub fn rx_cell(&mut self, cell: &[u8], source: &[u8], now_ms: u64) -> pqfold_status_t {
            if cell.len() != PQFOLD_CELL_SIZE {
                return pqfold_status_t::PQFOLD_STATUS_INVALID_ARG;
            }
            unsafe { pqfold_rx_cell(self.raw, cell.as_ptr(), source.as_ptr(), source.len(), now_ms) }
        }

        pub fn tx_cell(&mut self, now_ms: u64) -> Result<Vec<u8>, pqfold_status_t> {
            let mut cell = [0u8; PQFOLD_CELL_SIZE];
            let status = unsafe { pqfold_tx_cell(self.raw, cell.as_mut_ptr(), now_ms) };
            if status == pqfold_status_t::PQFOLD_OK { Ok(cell.to_vec()) } else { Err(status) }
        }

        pub fn info(&self) -> Result<pqfold_info, pqfold_status_t> {
            let mut info: pqfold_info = unsafe { std::mem::MaybeUninit::zeroed().assume_init() };
            let status = unsafe { pqfold_get_info(self.raw, &mut info) };
            if status == pqfold_status_t::PQFOLD_OK { Ok(info) } else { Err(status) }
        }
    }

    impl Drop for Session {
        fn drop(&mut self) {
            unsafe { pqfold_destroy(self.raw) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::safe::Session;

    fn pump(from: &mut Session, to: &mut Session, source: &[u8], now: u64) -> bool {
        match from.tx_cell(now) {
            Ok(cell) => {
                let status = to.rx_cell(&cell, source, now);
                matches!(status, pqfold_status_t::PQFOLD_OK |
                    pqfold_status_t::PQFOLD_STATUS_DUPLICATE |
                    pqfold_status_t::PQFOLD_STATUS_REPLAY |
                    pqfold_status_t::PQFOLD_STATUS_TOO_OLD |
                    pqfold_status_t::PQFOLD_STATUS_BUFFERED)
            }
            Err(pqfold_status_t::PQFOLD_STATUS_NO_DATA) => true,
            Err(_) => false,
        }
    }

    #[test]
    fn handshake_and_data_transfer() {
        let mut bad = pqfold_config::default();
        bad.node_id = b"rust-X".as_ptr();
        bad.node_id_len = 6;
        bad.role = pqfold_role_t::PQFOLD_ROLE_INITIATOR;
        bad.flags = 1 << 3;
        assert_eq!(unsafe { Session::create(bad) }.err(), Some(pqfold_status_t::PQFOLD_STATUS_INVALID_ARG));

        let mut ac = pqfold_config::default();
        ac.node_id = b"rust-A".as_ptr();
        ac.node_id_len = 6;
        ac.role = pqfold_role_t::PQFOLD_ROLE_INITIATOR;
        let mut bc = pqfold_config::default();
        bc.node_id = b"rust-B".as_ptr();
        bc.node_id_len = 6;
        bc.role = pqfold_role_t::PQFOLD_ROLE_RESPONDER;
        let mut a = unsafe { Session::create(ac) }.unwrap();
        let mut b = unsafe { Session::create(bc) }.unwrap();
        let (a_ed, a_ml) = a.identity().unwrap();
        let (b_ed, b_ml) = b.identity().unwrap();
        assert_eq!(a.trust_peer(b"rust-B", &b_ed, &b_ml), pqfold_status_t::PQFOLD_OK);
        assert_eq!(b.trust_peer(b"rust-A", &a_ed, &a_ml), pqfold_status_t::PQFOLD_OK);
        assert_eq!(a.connect(b"rust-addr-B", 60000), pqfold_status_t::PQFOLD_OK);
        let mut active = false;
        for now in 60000u64..69000 {
            assert!(pump(&mut a, &mut b, b"rust-addr-A", now));
            assert!(pump(&mut b, &mut a, b"rust-addr-B", now));
            if a.info().unwrap().state == pqfold_state_t::PQFOLD_STATE_ACTIVE &&
               b.info().unwrap().state == pqfold_state_t::PQFOLD_STATE_ACTIVE {
                active = true;
                break;
            }
        }
        assert!(active);
        let payload = b"rust in-process payload";
        assert_eq!(a.send(payload, 69000), pqfold_status_t::PQFOLD_OK);
        let mut output = [0u8; 64];
        let mut len = 0usize;
        for now in 69000u64..72000 {
            assert!(pump(&mut a, &mut b, b"rust-addr-A", now));
            assert!(pump(&mut b, &mut a, b"rust-addr-B", now));
            match b.recv(&mut output) {
                Ok(received) => { len = received; break; }
                Err(pqfold_status_t::PQFOLD_STATUS_NO_DATA) => {}
                Err(status) => panic!("unexpected receive status: {:?}", status),
            }
        }
        assert_ne!(len, 0);
        assert_eq!(&output[..len], payload);
        assert_eq!(a.trust_peer(b"bad", &b_ed, &b_ml), pqfold_status_t::PQFOLD_STATUS_INVALID_ARG);
    }
}
