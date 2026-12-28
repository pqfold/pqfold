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

## Dependency pins

`deps.json` is the source of truth for the liboqs, Monocypher and demo OpenSSL
pins. After editing it, run `python3 tools/sync_deps.py --apply` and
`python3 tools/sync_deps.py --check`. For a Monocypher update, vendor the sources
at the recorded commit first and record their LF-normalized hashes. A stable
liboqs bump updates only the version label in the KAT, never its vector bytes;
the update workflow runs strict Docker verification before reporting the result
in a PR. Enable **Allow GitHub Actions to create and approve pull requests** in
the repository settings for the workflow to open PRs; it never approves or
merges them. GitHub may not start CI for a bot-created PR; close and reopen it
if no checks appear. The bot token cannot edit workflow files, so
`host-artifacts.yml` and `timing-r13.yml` read the liboqs pin from
`pqfold_v2_cpp/Dockerfile.verify`. Only the upstream radar opts out of exact
liboqs version matching.
