<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# S2B netem benchmark

The comparison is **system-level**, not a comparison of equivalent protocols:
PQ-Fold f0/f20 (UDP, IR-RS FEC, X25519/ML-KEM-1024/ML-DSA-87, optionally
HQC-5), OpenSSL 3.5.10 PQ-TLS over TCP, OpenSSL 3.5.10 PQ-QUIC over UDP,
and kernel WireGuard carrying TCP. WireGuard uses classical X25519 and
ChaCha20-Poly1305, with no post-quantum KEM or signatures. Run from the
repository root with Docker Compose, Python 3,
`CAP_NET_ADMIN` and `/dev/net/tun`:

```sh
python3 pqfold_v2_cpp/apps/netem_demo/bench.py --runs 15 --store-fs overlayfs --store-lease 64 --output /outside/repository/arena.jsonl
```

`--output PATH` selects a new JSONL output file. Existing results are never
overwritten. Each network trial is flushed as a separate JSONL record; a
companion `.summary.json` records configuration, functional checks and the
separate storage control. The audited core must match `HEAD`. The recorded
commit identifies that core, while SHA-256 fingerprints of the benchmark
sources identify the working-tree harness used for the run. For pre-commit
experiments, `--allow-dirty-core` records the base commit, modified core paths,
and LF-normalized SHA-256 fingerprints for all 41 core files and nested
headers in the summary.
The run fails if those fingerprints change during the measurement.

For a selected network-only matrix, use for example
`--runs 10 --profiles 30% gemodel --systems pqfold_f0 pqfold_f20`. Filtered
runs skip the separate fsync and functional controls; an unfiltered run
retains the full matrix and those controls.

### Evaluator preset

One command runs a fair 4-way comparison: 3 runs at `30%` and `gemodel` for
`openssl_pqtls`, `openssl_pqquic`, `wireguard_tcp` and `pqfold_f0`:

```sh
python3 pqfold_v2_cpp/apps/netem_demo/bench.py --preset evaluator
```

`--preset` cannot be combined with `--runs`, `--profiles`, `--systems`,
`--scenario` or `--smoke`. Add `--allow-dirty-core` to evaluate an
uncommitted core. Every run ends with a Markdown table
(System | Profile | Success/Runs | Median ms | Wire overhead) and, when
functional scenarios ran, a scenario table. A full preset run takes about
10-12 minutes on a typical Docker host (716 s measured for v2.4.0).

With `--preset evaluator` the exit code is 0 when every `pqfold_*` run
completes and the harness raised no runtime or infrastructure error.
Baseline failures (for example `wireguard_tcp` or `openssl_pqtls` timing
out at `30%`) are expected demo outcomes; they stay visible in the table but
do not change the exit code. Any `pqfold_*` failure returns 1. All other
modes keep the strict rule: any failed trial returns 1.

### Counter rollback check

`--scenario rollback` runs only the live `.counter` rollback check on
`pqfold_f0` (default profile `0%`, one run; `--profiles` and `--runs` apply):

```sh
python3 pqfold_v2_cpp/apps/netem_demo/bench.py --scenario rollback
```

The tunnel uses `--store-lease 1` for this trial, so every sequence number
reaches the store's on-disk comparison; the record stores the lease. The
client sends two 64 KiB transfers, saves the counter after the first,
atomically restores that older file at the path used by the running tunnel
(`/run/pqfold-store` or `/tmp` for `--store-fs overlayfs`), then attempts a
third transfer for up to 20 seconds. The scenario passes only if that
transfer is not delivered (`fail_closed=true`); the record includes the
transfer outcome, tunnel exit status and the reported store error. An
unfiltered run includes this check once at `0%`. `--scenario roaming tun`
runs the other functional checks alone.

The image builds OpenSSL 3.5.10 and iproute2 6.6.0 from pinned, SHA-256
verified upstream archives. TLS uses the native default provider, an
ML-DSA-87 certificate and the `SecP384r1MLKEM1024` group. TLS and QUIC
verify the server certificate, protocol, negotiated group and peer handshake
signature. QUIC uses `OSSL_QUIC_server_method` and
`OSSL_QUIC_client_method` with a bidirectional stream. No oqsprovider is used.
WireGuard gets new keys and fresh kernel interfaces for each trial, then
cleans up both interfaces; its TCP connection initiates a fresh handshake.

Two router egress interfaces each apply 10 ms netem delay. Profiles add
random loss of 0%, 15%, 30%, or 40%, or `loss gemodel 5% 25% 90% 10%`.
Per-profile, per-repetition and per-direction PRNG seeds derive from
`--seed` (default 202603); the same repetition uses the same seeds for
each system. Every record contains both actual `tc qdisc show` outputs and
the seeds. The seed reproduces the configured random sequence, not exact
timings or identical packets across protocols and operating-system schedules.

The payload is one 65,536-byte stream with SHA-256 confirmation and a
90-second trial deadline. `wire_bytes_tx` is the sum of endpoint `eth0`
transmit-byte counter deltas from before worker launch through shutdown,
including both directions, headers, retransmissions and control traffic.
The server remains running until the orchestrator confirms that the client
received the SHA-256 response; no fixed post-transfer grace period is used.
`wire_overhead_ratio` is
`wire_bytes_tx / payload_bytes`, not the fraction of extra bytes alone.
Latency ends at client SHA-256 confirmation.

Results are grouped by profile and system. Latency p50 is the median; p95
and p99 use the nearest-rank method. Latency and overhead aggregates cover
successful trials only, while failure counts and the one-sided 95% exact
Clopper-Pearson upper bound use all trials. With 30/30 passes the upper
failure bound is approximately 9.5%, not zero.

The default network matrix uses a fresh monotonic store on tmpfs for each
trial. Use `--store-fs overlayfs --store-lease 64` for the disk-backed
comparison above. With `--trace-store`, `store_renames` records successful
atomic replacements separately for client and server using inotify. Each
replacement follows the file fsync; it is not an independent measurement of
successful directory fsync or physical-media durability. Monitoring adds
overhead.
**tmpfs does not protect against rollback or restart.** A separate control
performs a file write, file `fsync`, rename and directory `fsync` on `/tmp`
overlayfs and records every sample and the number of calls. This measures
the container filesystem layer, not a guarantee of physical-media durability.
An unfiltered run also checks live IPv4 UDP IP/port roaming and Linux TUN
with ICMP and a 64 KiB TCP stream at 0% and 30%, plus the deterministic
`FORK_LOCKED` session regression. The Compose topology does not provide an
IPv6 roaming test. These tests do not establish WinTun or utun readiness.

### Arena results on core `827a77f`

The [compact summary](results/arena-v21-827a77f.summary.json) identifies the
benchmark sources and external raw artifacts. Each cell below is
`completed/n; p50/p95 ms`, with quantiles only for successful transfers.
All runs used 64 KiB, 10 ms per direction and a 90-second deadline;
PQ-Fold used an overlayfs store with lease 64. These are measurements of
different complete systems, not equivalent cryptographic protocols.

| Loss | PQ-Fold f0 | PQ-Fold f20 | PQ-TLS | PQ-QUIC | WireGuard/TCP |
|---|---|---|---|---|---|
| 0% | 15/15; 255.36/256.64 | 15/15; 337.51/364.40 | 15/15; 126.95/129.62 | 15/15; 347.15/356.15 | 15/15; 104.07/104.58 |
| 15% | 15/15; 2396.78/6712.49 | 15/15; 2733.82/9261.98 | 15/15; 420.30/6373.02 | 15/15; 1202.00/6271.41 | 15/15; 1298.96/16148.46 |
| 30% | 15/15; 7552.45/10942.36 | 15/15; 6343.25/10792.06 | 10/15; 6406.34/84790.82 | 13/15; 3919.00/15815.00 | 10/15; 9533.40/59647.10 |
| 40% | 15/15; 9303.62/15733.57 | 15/15; 10183.37/14111.27 | 0/15; — | 6/15; 17250.37/59149.65 | 2/15; 63173.38/87826.45 |
| gemodel | 15/15; 3977.13/9299.05 | 15/15; 3680.14/9581.32 | 13/15; 1428.54/52616.54 | 13/15; 3152.96/38814.24 | 14/15; 2537.59/52866.99 |

#### Wire-overhead ratio

The following values use successful (`PASS`) trials only. Each cell is
`n/15; p50/p95 ratio`; p50 is the median and p95 uses nearest rank
(`sorted[ceil(0.95*n)-1]`). A dash means no successful trial. The ratio is
total endpoint transmit bytes in both directions divided by the 65,536-byte
payload; it includes protocol/control traffic, retransmissions and the
measured link-layer framing, not merely bytes above the payload.

| Loss | PQ-Fold f0 | PQ-Fold f20 | PQ-TLS | PQ-QUIC | WireGuard/TCP |
|---|---:|---:|---:|---:|---:|
| 0% | 15/15; 2.37/2.38 | 15/15; 4.14/4.17 | 15/15; 1.31/1.32 | 15/15; 1.42/1.42 | 15/15; 1.20/1.21 |
| 15% | 15/15; 4.47/6.06 | 15/15; 6.12/8.71 | 15/15; 1.58/1.76 | 15/15; 1.71/1.97 | 15/15; 1.40/1.53 |
| 30% | 15/15; 7.01/9.16 | 15/15; 10.17/11.00 | 10/15; 1.88/2.31 | 13/15; 2.03/2.31 | 10/15; 1.64/1.93 |
| 40% | 15/15; 8.86/11.02 | 15/15; 12.68/14.71 | 0/15; — | 6/15; 2.50/3.09 | 2/15; 1.97/1.98 |
| gemodel | 15/15; 5.47/7.21 | 15/15; 7.10/9.96 | 13/15; 1.62/1.98 | 13/15; 1.85/2.05 | 14/15; 1.41/2.11 |

`f0` disables the count-triggered fold interval. `f20` triggers a fold after
20 outgoing C0 application cells (up to 452 application bytes each, about
9,040 bytes before the next fold) and resets the count on commit. This is a
specific configuration comparison, not a universal cost per fold or a claim
that every 20 cells carry identical payload.

With 15/15 successes, the one-sided 95% upper failure bound is still 18.1%.
The summary separately records any endpoint timeout: a server timeout can
also produce a client EOF classified as `ERROR`, so those counts can overlap
the aggregate error count.

The main run and preflight both passed the 64 KiB Linux TUN and live IPv4
IP/port roaming checks at 0% and 30%, and `FORK_LOCKED` passed. IPv6 roaming,
WinTun and utun were not tested. A separate tmpfs f0 control passed 5/5 at
each loss level: p50/p95 246.17/246.53 ms at 0% and 6522.51/8892.82 ms at
30%. The historical
[Iter 3 summary](results/iter3-28800bf.summary.json) remains separate.

At 40% loss, the nine `openssl_pqquic` failures fall into three distinct runtime
failure modes confirmed in `arena-v21-827a77f.jsonl`: four QUIC channel failures
at `quic_channel.c:2713` with
`INTERNAL_ERROR "internal error (txp generate)"`, four shutdown failures at
`quic_impl.c:2001/3037`, and one
`dgram_recvmmsg: Connection refused` arriving after server shutdown. These
are complete-system transport failures, not failures of `pqquic_bench.c`
certificate or PQ-hybrid negotiation.

### Isolated PMTU check

Build the image from the repository root and run the test in an isolated
container. It creates network namespaces and veth devices only inside that
container; `/dev/net/tun`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, and packet
capture capability are required. The source mount is read-only.

```sh
docker build -f pqfold_v2_cpp/apps/netem_demo/Dockerfile -t pqfold-pmtu .
docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --device /dev/net/tun:/dev/net/tun \
  --mount "type=bind,source=$(pwd)/pqfold_v2_cpp/apps/netem_demo/pmtu_check.py,target=/pmtu_check.py,readonly" \
  pqfold-pmtu python3 /pmtu_check.py
```

The IPv4 DF probe retransmits an actual captured initialization cell. The
IPv6 TCP and TUN tests use `--pmtu-df`, check delivered payloads, capture
outer packet sizes and check kernel fragmentation counters. TUN tests carry
IPv4 inner packets over both IPv4 and IPv6 outer paths. This local lab is
not a guarantee for other path MTUs or extra encapsulations.

The base image tag and Ubuntu packages are not pinned, so image builds are
not bit-reproducible. The core commit, benchmark-source hashes, kernel,
qdiscs, OpenSSL version and raw results must be considered together when
reproducing a run.
