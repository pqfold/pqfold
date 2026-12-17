# S2B netem benchmark

Run from the repository root with Docker Compose and Python 3:

```sh
python3 pqfold_v2_cpp/apps/netem_demo/bench.py
```

The script builds a disposable image and starts client, router and server
containers on two isolated IPv4 bridge networks. It installs routes and
applies netem to both router egress interfaces, with 10 ms delay on each.
It prints the actual qdiscs, runs three trials per matrix cell and writes
the individual results and stderr samples to a temporary JSON file outside
the repository. Compose containers, networks and the temporary image are
removed on exit. A nonzero exit indicates at least one failure.

## Observed results

On Docker Desktop with WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`, the
image reported OpenSSL **3.0.13** and oqsprovider **0.12.0**. Both router
interfaces used `delay 10ms`; the burst profile was
`loss gemodel 5% 25% 90% 10%`, reported by `tc` as
`p 5% r 25% 1-h 90% 1-k 10%`.

Times are milliseconds: elapsed median `[min..max]`, followed for PQ-Fold by
separately computed median INIT / transfer. The latter medians need not sum
to the median elapsed. The pass count is out of three; aggregates use only
successful trials.

| Loss | PQ-Fold f0 tmpfs | PQ-Fold f20 tmpfs | PQ-TLS |
|---|---|---|---|
| 0% | 3/3: 268.91 [267.69..286.78]; 102.37 / 166.54 | 3/3: 396.69 [384.27..401.25]; 102.64 / 294.51 | 3/3: 109.33 [108.91..109.62] |
| 15% | 3/3: 2995.67 [2725.42..4073.55]; 1005.74 / 2169.17 | 3/3: 4018.02 [2737.15..4077.20]; 854.41 / 3164.19 | 3/3: 1157.13 [171.77..16319.46] |
| 30% | 3/3: 5434.00 [5257.96..8745.60]; 1911.07 / 4130.66 | 3/3: 9442.76 [7808.08..10113.84]; 2212.83 / 7229.93 | 2/3: 2483.93 [919.16..4048.70] |
| gemodel | 3/3: 2997.54 [2992.02..6532.73]; 861.49 / 2438.72 | 3/3: 4532.99 [3347.18..4545.96]; 1608.12 / 2630.74 | 2/3: 13214.07 [8764.70..17663.43] |

The one `/tmp` overlayfs control passed in **1956.31 ms** (INIT **101.55** /
transfer **1854.76 ms**). The failed TLS trials at 30% and gemodel had a
server pipe timeout and client TLS EOF; their elapsed times are excluded
from the medians. These small, unseeded samples do not establish a loss
threshold or a statistically reliable performance comparison.

In the resilience checks, roaming passed: the relay switched UDP port
59443 to 41515 and received 35 server datagrams on the new port; all
65,536 bytes matched. TUN passed: ping received 3/3 and the 8 KiB TCP
payload matched SHA-256. **Live counter rollback did not fail closed**:
after two successful 64 KiB transfers, the test restored an older valid
record and a third transfer also passed SHA-256, with no rollback error.
The benchmark marks that check as `ERROR` and exits nonzero. This observes
failure to detect the file replacement, not proof that the running process
reused old in-memory sequence state.

## Method and limitations

The comparison sends one 65,536-byte stream and verifies its SHA-256 at both
ends. PQ-Fold uses fresh tmpfs counters for each trial, with fold intervals
zero and 20; a separate loss-free trial uses `/tmp` on overlayfs. The TLS
baseline uses TLS 1.3, `p521_mlkem1024`, and an ECDSA `secp384r1`
certificate, not a post-quantum signature. This is a single-stream
measurement, not an assertion of equivalent protocol security.

`init_ms` is measured from the client trial start to its first 50 ms
statistics sample with `state == 1`; `transfer_ms` is the remaining time
through SHA-256 confirmation. Sampling introduces up to roughly one sample
period of uncertainty. TLS elapsed time includes its handshake and transfer.
Each result retains status, elapsed time, SHA-256 outcome and raw telemetry;
failed repetitions are not included in the timing aggregates.

Resilience checks run on the loss-free netem profile. The roaming relay
switches its outbound UDP port after the receiver acknowledges the first
16 KiB, and verifies that the server replies on the new port. The rollback
check copies a valid live `.counter`, advances it with another 64 KiB
transfer, restores the old record and attempts a third transfer. The TUN
check creates `tun0` on both endpoints, configures MTU 1200, runs three
ICMP probes and transfers 8 KiB over TCP.

The file-backed monotonic store is not an independent monotonic authority:
tmpfs is not rollback-resistant and restoring a valid record after process
restart is not protected by a TPM or HSM. The live rollback check does not
establish restart or whole-machine rollback protection. The base image tag
and Ubuntu packages are not pinned, so full image builds are not
bit-reproducible; liboqs and oqsprovider source versions are pinned in the
Dockerfile.
