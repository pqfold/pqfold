<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# PQ-Fold v2.4.1 Quickstart

PQ-Fold ships as three layers. Pick the highest layer that fits your product:

| Layer | Component | Use it when |
|---|---|---|
| 0 — Audited core | `libpqfold_v2` (`pqfold_v2::pqfold_v2`, [`pqfold_v2.h`](../pqfold_v2_cpp/include/pqfold_v2.h)) | You own transport, clocks and storage and want the frozen sans-IO C11 ABI v2 (13 functions, 41 files, 7,637 LOC, no OpenSSL API calls). |
| 1 — Modular host library | `pqfold_host` (`pqfold_v2::pqfold_host`, [`pqfold_host.h`](../pqfold_v2_cpp/include/pqfold_host.h)) | You want the ready UDP engine (framing, credit-based flow control, UDP roaming, atomic 168-byte A/B file or TPM 2.0 monotonic store, statistics) and only write an endpoint module through the versioned `pqfold_endpoint_ops` vtable. |
| 2 — Ready-to-use consumers | `pqfold_tunnel` CLI; safe Rust crate [`pqfold`](../pqfold_v2_cpp/bindings/rust/pqfold/README.md) | You want a tunnel today (`--stdio`, TCP, UDP, Linux TUN) or a safe offline Rust API over [`pqfold-sys`](../pqfold_v2_cpp/bindings/rust/pqfold-sys/README.md). |

No independent external audit has been completed; see the
[scope and open gates](../README.md#scope--open-gates).

## Step 0. Build

Layers 1 and 2 (`pqfold_host`, `--stdio`, `--peer-file`, `--help` and the
`pqfold` crate) ship since `v2.3.0`. `v2.4.0` fixed idle `pure_ack` scheduling
(0 B/s idle), and `v2.4.1` is the wire-compatible LTS patch fixing DeepKEM
drain ownership (`BUG-001`), deep-FEC NACK timing (`OBS-016`), and atomic
168-byte A/B `.counter` persistence with `v2.4.0` migration. Build from
`v2.4.1` (or `main`); the earlier `v2.2.2` tag contains only Layer 0, the
original tunnel, and `pqfold-sys`.

Tagged GitHub Releases attach prebuilt host archives
(`pqfold-host-v2.4.1-linux-x86_64.tar.gz`,
`pqfold-host-v2.4.1-linux-arm64.tar.gz`,
`pqfold-host-v2.4.1-windows-x64.tar.gz`) and `SHA256SUMS-host.txt` alongside
the verification bundle (audit documents, SBOM and checksums); these archives
are unsigned (`R24` remains open). Per-run CI builds are also uploaded by the
[Host artifacts workflow](https://github.com/pqfold/pqfold/actions/workflows/host-artifacts.yml).

Build liboqs 0.17.0 with the three required algorithms, then PQ-Fold.

**Linux / macOS**

```sh
git clone https://github.com/pqfold/pqfold.git && cd pqfold
git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git ../liboqs
cmake -S ../liboqs -B ../liboqs-build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$HOME/opt/liboqs" \
  -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF \
  "-DOQS_MINIMAL_BUILD=KEM_ml_kem_1024;KEM_hqc_5;SIG_ml_dsa_87"
cmake --build ../liboqs-build && cmake --install ../liboqs-build
cmake -S pqfold_v2_cpp -B build-pqfold -DCMAKE_BUILD_TYPE=Release -DPQFOLD_OQS_DIR="$HOME/opt/liboqs"
cmake --build build-pqfold
cmake --install build-pqfold --prefix "$HOME/opt/pqfold"
export PATH="$HOME/opt/pqfold/bin:$PATH"
pqfold_tunnel --help
```

If the loader cannot find `liboqs`, add `$HOME/opt/liboqs/lib` (and
`$HOME/opt/pqfold/lib`) to `LD_LIBRARY_PATH` (Linux) or `DYLD_LIBRARY_PATH`
(macOS).

**Windows (Developer PowerShell for VS 2022)**

```powershell
git clone https://github.com/pqfold/pqfold.git; cd pqfold
git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git ..\liboqs
cmake -S ..\liboqs -B ..\liboqs-build -DCMAKE_INSTALL_PREFIX=C:\opt\liboqs `
  -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF `
  "-DOQS_MINIMAL_BUILD=KEM_ml_kem_1024;KEM_hqc_5;SIG_ml_dsa_87"
cmake --build ..\liboqs-build --config Release
cmake --install ..\liboqs-build --config Release
cmake -S pqfold_v2_cpp -B build-pqfold -DPQFOLD_OQS_DIR=C:\opt\liboqs
cmake --build build-pqfold --config Release
cmake --install build-pqfold --config Release --prefix C:\opt\pqfold
$env:PATH = "C:\opt\pqfold\bin;C:\opt\liboqs\bin;$env:PATH"
pqfold_tunnel --help
```

## Step 1. Keys

Each host creates its **own** 32-byte raw wrapping key, an encrypted identity,
and a public `.keys` file. Never copy `.wrap` or `.identity` files between
hosts. Run as the user that will run the tunnel; on the client, replace
`server` with `client`.

**Linux / macOS**

```sh
umask 077
head -c 32 /dev/urandom > server.wrap && chmod 600 server.wrap
pqfold_tunnel --generate-identity --key-file server.identity --wrap-key-file server.wrap
pqfold_tunnel --print-identity --key-file server.identity --wrap-key-file server.wrap > server.keys
```

On POSIX the wrapping key must be a regular file owned by the current user
with no group/other permissions.

**Windows PowerShell**

```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes); $rng.Dispose()
[System.IO.File]::WriteAllBytes((Join-Path $PWD 'server.wrap'), $bytes)
[Array]::Clear($bytes, 0, $bytes.Length)
icacls server.wrap /inheritance:r /grant:r "${env:USERNAME}:(R,W)"
pqfold_tunnel --generate-identity --key-file server.identity --wrap-key-file server.wrap
pqfold_tunnel --print-identity --key-file server.identity --wrap-key-file server.wrap | Out-File -Encoding ascii server.keys
```

> **Warning:** do not use `> server.keys` in Windows PowerShell 5.1. It writes
> UTF-16LE, whose `NUL` bytes are rejected by the `--peer-file` parser. Use
> `| Out-File -Encoding ascii` as shown.

**Exchange and authenticate.** Send only `server.keys` to the client and
`client.keys` to the server. Verify them through a trusted channel (in person,
a signed message, or a comparison of `sha256sum server.keys` /
`Get-FileHash server.keys` over an authenticated call). A substituted `.keys`
file is a man-in-the-middle.

**`--peer-file` format.** Plain text, one `key=value` per line, LF or CRLF:

```text
ed_pk=<64 hex chars>
mldsa_pk=<5184 hex chars>
peer_id=server
```

`ed25519_pk` is accepted as an alias of `ed_pk`; `peer_id` is optional (without
it, `--peer-id` or the role default `server`/`client` applies). Duplicate or
unknown keys, bad hex or lengths, NUL bytes and oversized files are rejected.
Do not combine `--peer-file` with `--peer-ed`/`--peer-mldsa`, or `peer_id`
with `--peer-id`.

## Step 2. Run

In every scenario the server listens on UDP port 4000 (open it in the
firewall); replace `192.0.2.1` with the server address. Each command is a
single line in PowerShell too; on Windows replace `\` line continuations with
`` ` ``.

### A. OpenSSH `ProxyCommand` (`--stdio`, no root, no TUN)

Server — forward to the local `sshd`:

```sh
pqfold_tunnel --server 0.0.0.0 4000 --peer-file client.keys \
  --key-file server.identity --wrap-key-file server.wrap --tcp-connect 127.0.0.1:22
```

Client — `~/.ssh/config` (absolute paths):

```sshconfig
Host pqfold-ssh
    HostName ssh-server.example
    ProxyCommand pqfold_tunnel --client 192.0.2.1 4000 --peer-file /home/alice/.ssh/server.keys --key-file /home/alice/.ssh/client.identity --wrap-key-file /home/alice/.ssh/client.wrap --stdio
```

Then `ssh pqfold-ssh`, and verify the SSH host key as usual. In `--stdio`
mode stdout carries only payload; identity output is suppressed and errors or
`--stats-ms` reports go to stderr.

### B. Forward a TCP service

Server — exposes its local web service:

```sh
pqfold_tunnel --server 0.0.0.0 4000 --peer-file client.keys \
  --key-file server.identity --wrap-key-file server.wrap \
  --tcp-connect 127.0.0.1:80 --allow-roaming --stats-ms 2000
```

Client — local applications connect to `127.0.0.1:8080`:

```sh
pqfold_tunnel --client 192.0.2.1 4000 --peer-file server.keys \
  --key-file client.identity --wrap-key-file client.wrap \
  --tcp-listen 127.0.0.1:8080 --allow-roaming --stats-ms 2000
```

`--allow-roaming` lets an authenticated peer change IP/port without a new
handshake (with a 3x anti-amplification cap; no `PATH_CHALLENGE`).

### C. Forward UDP datagrams (MAVLink / C2)

Datagram boundaries are preserved. Create a private state directory first
(`mkdir -m 700 state`; on Windows `mkdir state`) and a 32-byte store key per
host:

```sh
STORE_KEY=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
```

```powershell
$k = New-Object byte[] 32; $r = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $r.GetBytes($k); $r.Dispose()
$STORE_KEY = -join ($k | ForEach-Object { $_.ToString('x2') })
```

Vehicle / server side — delivers datagrams to the local service (for example
a MAVLink router on `127.0.0.1:14551`):

```sh
pqfold_tunnel --server 0.0.0.0 4000 --peer-file client.keys \
  --key-file server.identity --wrap-key-file server.wrap \
  --udp-forward 127.0.0.1:14551 --allow-roaming \
  --store state/server.counter --store-key "$STORE_KEY" --store-lease 64
```

Ground / client side — the local application sends to `127.0.0.1:14550`;
the first local sender becomes the reply address:

```sh
pqfold_tunnel --client 192.0.2.1 4000 --peer-file server.keys \
  --key-file client.identity --wrap-key-file client.wrap \
  --udp-listen 127.0.0.1:14550 --allow-roaming \
  --store state/client.counter --store-key "$STORE_KEY" --store-lease 64
```

Keep each store key stable for its store file and private: a value on the
command line is visible to local process listings. `--store-lease` accepts
1–1024 (default 64; `1` persists every sequence number).

## Step 3. Embed your own module

### C11: `pqfold_v2::pqfold_host`

```cmake
find_package(pqfold_v2 CONFIG REQUIRED COMPONENTS host)
target_link_libraries(my_host PRIVATE pqfold_v2::pqfold_host)
```

Configure with `-DCMAKE_PREFIX_PATH=$HOME/opt/pqfold`. Fill a versioned
`pqfold_endpoint_ops` (`struct_size`, `abi_version = PQFOLD_HOST_ABI_VERSION`,
`poll_prepare`, `on_poll_event`, `on_remote_frame`, `on_remote_eof`,
`can_accept_remote`, `close`), pass it to `pqfold_host_create`, then drive
`pqfold_host_run` or `pqfold_host_step` and finish with `pqfold_host_close`.
Queue data with `pqfold_host_queue_frame`. The complete, buildable example is
[`tests/host_consumer`](../pqfold_v2_cpp/tests/host_consumer/main.c); the
contract (ownership, callback order, credit and EOF rules) is in the
[embedding guide](../pqfold_v2_cpp/docs/EMBEDDING_GUIDE.md#host-endpoints-c11).

### Rust: safe `pqfold` crate

```toml
[dependencies]
pqfold = { path = "pqfold_v2_cpp/bindings/rust/pqfold" }
```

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
    let _mine = session.identity()?; // publish to the peer over a trusted channel
    session.trust_peer(b"server", peer)?;
    session.connect(b"192.0.2.1:4000", now_ms)?;
    let (mut cell, mut addr) = ([0u8; CELL_SIZE], [0u8; 64]);
    match session.tx_cell_to(&mut cell, &mut addr, now_ms) {
        Ok(len) => { /* send `cell` over UDP to the address in &addr[..len] */ let _ = len; }
        Err(Status::PQFOLD_STATUS_NO_DATA) => {}
        Err(status) => return Err(status),
    }
    Ok(())
}
```

Point `PQFOLD_LIB_DIR` and `PQFOLD_OQS_LIB_DIR` at the
installed components (see [`pqfold-sys`](../pqfold_v2_cpp/bindings/rust/pqfold-sys/README.md)),
then run the crate tests with:

```sh
cargo test --offline -- --test-threads=1
```

`--test-threads=1` is recommended because the Unix integration test calls
`fork()` to prove `FORK_LOCKED` detection.

## Security notes

- Authenticate every `.keys` file through a trusted channel before use.
- Keep `.wrap`, `.identity`, store files and their `.lock` files private and
  per host; a shared or restored identity defeats fork detection.
- In production use `--store FILE --store-key HEX` (or the experimental TPM
  2.0 store) for anti-rollback protection. File storage does not protect
  against full VM/storage rollback; R21 remains open.
- Roaming has no `PATH_CHALLENGE`: an on-path interceptor of a first
  undelivered packet may act as a NAT proxy.
