<!-- SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Contributing

Contributions require the [Developer Certificate of Origin 1.1](https://developercertificate.org/).
Add a `Signed-off-by: Name <email>` trailer to each contribution commit to
certify the DCO; `git commit -s` adds it. No CLA or copyright assignment is
required, and the DCO does not grant proprietary relicensing rights.

Project-code contributions are accepted under `AGPL-3.0-or-later`;
contributions to the architecture specification and formal models are
accepted under `BSD-2-Clause`. Third-party material retains its applicable
licenses and notices; identify its provenance and obtain necessary rights.

Bug reports, tests, benchmarks, and wrappers are welcome. To preserve a
single audit and authorship boundary for the cryptographic core, the author
implements changes to `pqfold_v2_cpp/src/internal/` in clean-room fashion
from external reports rather than incorporating external core patches.
