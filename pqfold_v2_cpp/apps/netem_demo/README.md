<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# S2B netem benchmark

The comparison is **system-level**, not a comparison of equivalent protocols:
PQ-Fold (UDP, IR-RS FEC, X25519/ML-KEM-1024/ML-DSA-87, optionally HQC-5)
versus OpenSSL 3.5/3.6 (TLS 1.3 over TCP). NLM-512 is disabled. Run from
the repository root with Docker Compose and Python 3:

```sh
python3 pqfold_v2_cpp/apps/netem_demo/bench.py --runs 30
```

`--output PATH` selects a new JSONL output file. Existing results are never
overwritten. Each network trial is flushed as a separate JSONL record; a
companion `.summary.json` records configuration, functional checks and the
separate storage control. The audited core must match `HEAD`. The recorded
commit identifies that core, while SHA-256 fingerprints of the benchmark
sources identify the working-tree harness used for the run.

For a selected network-only matrix, use for example
`--runs 10 --profiles 30% gemodel --systems pqfold_f0 pqfold_f20`. Filtered
runs skip the separate fsync and functional controls; an unfiltered run
retains the full matrix and those controls.

The image builds OpenSSL 3.5.10 and iproute2 6.6.0 from pinned, SHA-256
verified upstream archives. TLS uses the native default provider, an
ML-DSA-87 certificate and the `SecP384r1MLKEM1024` group. Every trial checks
the protocol, negotiated group and peer handshake signature. No oqsprovider
is used.

Two router egress interfaces each apply 10 ms netem delay. Profiles add
random loss of 0%, 15%, or 30%, or `loss gemodel 5% 25% 90% 10%`.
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

The network matrix uses a fresh monotonic store on tmpfs for each trial.
For an overlayfs comparison use `--store-fs overlayfs --store-lease 1` or
`--store-lease 64`. With `--trace-store`, `store_renames` records successful
atomic replacements separately for client and server using inotify. Each
replacement follows the file fsync; it is not an independent measurement of
successful directory fsync or physical-media durability. Monitoring adds
overhead.
**tmpfs does not protect against rollback or restart.** A separate control
performs a file write, file `fsync`, rename and directory `fsync` on `/tmp`
overlayfs and records every sample and the number of calls. This measures
the container filesystem layer, not a guarantee of physical-media durability.
Separate loss-free functional checks cover live UDP IP and port roaming, TUN with
ICMP and an 8 KiB TCP stream, and the deterministic `FORK_LOCKED` session
regression. TUN requires `/dev/net/tun` and `CAP_NET_ADMIN`.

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
