<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# PQ-Fold v2.4.1

Wire-compatible LTS patch for v2.4.0.

- Fix `BUG-001`: retain and service an in-flight DeepKEM response while draining
  its source epoch, bounded by the response's FEC deadline. An unconfirmed offer
  stays replaceable, and one C0 slot is reserved for core control traffic.
- Fix `OBS-016`: repeat deep-FEC NACK requests using
  `min(rto_ms, srtt_ms)` when an RTT sample is available; ordinary C0 RTO
  behavior is unchanged.
- Make the `.counter` monotonic store an authenticated 168-byte A/B file using
  two independently tagged 84-byte records. The first file is published
  atomically, updates alternate slots without a per-update rename, and a damaged
  or interrupted slot is recovered from the valid peer.
- Preserve read compatibility and first-write migration for 84-byte v2.4.0
  `.counter` files, including an interrupted migration, with anti-rollback and
  anti-clobber checks unchanged.

Licensed under `AGPL-3.0-or-later`; see `REUSE.toml` for repository-wide
licensing metadata.
