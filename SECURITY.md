# Security policy

## Supported profile

PQ-Fold v2 exposes a C11 ABI at `PQFOLD_ABI_VERSION 1`. Deployments should
use the library's default protocol profile and keep experimental options
unchanged: X25519 and Ed25519 with ML-KEM-1024 and ML-DSA-87, the additional
HQC-5 KEM contribution, and AES-256-GCM-SIV cells. In particular,
`PQFOLD_FLAG_ENABLE_NLM512_EXPERIMENTAL` is off by default; enabling NLM-512
is not recommended for production before independent cryptanalysis.

The current PQ backend uses the liboqs 0.15.0 integration. Its HQC-5
implementation is recorded as revision `161cd4f`; this provenance is not a
claim of validation against the final NIST HQC v5.0.0 specification. Recheck
the exact backend revision and its official known-answer vectors before
production adoption or a release that changes the HQC implementation.

The built-in drain timeout is 10,000 ms. Applications requiring rollback
protection must supply a fail-closed monotonic-counter backend backed by a
platform facility such as TPM 2.0 NV storage or an HSM; the SDK reference
store alone is not protection against a full VM snapshot rollback.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through
[GitHub Security Advisories](https://github.com/andykostin1-maker/PI-LABYRINTH/security/advisories/new)
or by email to [pqfold@proton.me](mailto:pqfold@proton.me).
Include the affected version or commit, platform, impact, and a minimal
reproduction where possible. Do not publish exploit details before maintainers
have had a reasonable opportunity to investigate and coordinate a fix.

This policy describes the current project posture; it is not a security
certification or a guarantee that every implementation or deployment is
secure.
