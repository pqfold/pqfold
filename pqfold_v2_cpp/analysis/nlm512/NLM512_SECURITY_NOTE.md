# NLM-512 security note

## Scope and status

This note analyzes the implementation in `src/internal/nlm512.cpp`, not an
idealized replacement. The 512-bit state uses 12 rounds with the source's fixed
round constants, four 64-bit modular additions and rotations
`rho={19,28,37,51}`, bitwise `chi_5`/`chi_3`, the fixed word permutation
`sigma={0,3,6,1,4,7,2,5}`, multiplication by
`0x9e3779b97f4a7c15 mod 2^64`, and `tau={7,13,23,31,41,47,53,59}`.
The reproducibility script checks Python against C++ for 1, 2, and 12 rounds
and checks the stream generator against C++ output. It requires a C++20
compiler, Python with NumPy/SciPy/Z3, and PractRand; if `RNG_test` is not
installed, the script fetches and builds the versioned 0.94 source archive in
its temporary directory. The script accepts `PRACTRAND_MAX=1GB` for a short
smoke test; the historical 64 GiB evidence is retained on subsequent runs.

**NLM-512 remains experimental and disabled by default** behind
`PQFOLD_FLAG_ENABLE_NLM512_EXPERIMENTAL` pending independent cryptanalysis and
audit. These automated checks do not establish a security level.

## Key-schedule composition

`src/internal/key_schedule.cpp`, `epoch_key()`, frames
`SS_fold || NLM_squeeze` as a 64-byte IKM when the 32-byte NLM squeeze is
present. The salt is `RK_g`; the info fields are
`PQFOLD_V2_EPOCH_RK_NLM`, `H0`, and the big-endian generation. Its `derive()`
uses HMAC-SHA-256 for both extract and expand, with a framed info value and a
final counter byte. It is **not HKDF-SHA3**.

If `NLM_squeeze` becomes predictable, the construction still receives
`SS_fold`; a conservative argument is conditional on the secrecy and sufficient
entropy of that independent fold input and the extraction/PRF properties of
HMAC-SHA-256. This is a structural observation, not a proof of robust
combination against correlated or adversarial inputs, nor a substitute for
review of the 3-KEM combiner and key-schedule call sites.

## Local nonlinear analysis and global bounds

The exhaustive local results are: both chi maps are bijective, have algebraic
degree 2, maximum DDT count 8/32 (`p=1/4`) for `chi_5` and 2/8 (`p=1/4`) for
`chi_3`, and maximum absolute linear correlation 16/32 (`1/2`) and 4/8
(`1/2`), respectively. The exact local MILP finds minimum nonzero output
differential weight 1 for each map. These high local differential
probabilities are a concrete structural limitation, not a full-round attack.

The full-round table gives only the proven lower bound of at least one active
chi bit-slice per round:
the pre-chi ARX map, each chi map, and the post-chi map are bijections, so a
nonzero state difference cannot become zero between rounds.

This local MILP is **not** a full-round model. No full 64-bit Lipmaa-Moriai
addition constraints, full-round SAT/SMT minimum search, linear trail search,
or boomerang search is claimed. Consequently global `p_diff(r)`, `c_lin^2(r)`,
boomerang bounds, and margins against `2^-256` or `2^-512` remain
**unestablished**. An unavailable bound is not evidence that a weak trail
exists or does not exist.

The bit-vector optimizer proved one active chi slice for one round. The exact
minimum search for 2, 3, and 4 rounds timed out at 60 seconds each; no optimum
is claimed for them. Bit-blasting the 64-bit multiplication by
`0x9e3779b97f4a7c15` contributes to the multi-round solver workload, but the
timeout alone does not establish its precise cause or a growth rate. It is not
a discovered characteristic. The universally proven lower bound remains `r`
active slices over `r` rounds, with no global differential probability attached.

| Rounds | Proven active chi-slice lower bound | Bit-vector optimizer |
|---:|---:|---|
| 1 | 1 | 1, optimal |
| 2 | 2 | unknown, 60 s timeout |
| 3 | 3 | unknown, 60 s timeout |
| 4 | 4 | unknown, 60 s timeout |
| 5–12 | `r` | not run |

| Diffusion measurement | Result |
|---|---|
| Fixed zero baseline, 12 rounds | 131,544 / 262,144 bits toggled (50.180%); this is single-baseline toggle density, not pair coverage |
| 16 seeded random baselines, rounds 1–4 | Missing pairs: 169,889; 3,755; 5; 3 |
| 128 seeded random baselines, round 3 | 0 missing pairs in this finite sample |

For one fixed input state, the matrix counts input-bit/output-bit toggles.
An ideal random permutation has an expected toggle density of 50%, or
131,072/262,144 entries. The independent-Bernoulli approximation gives a
standard deviation of 256 entries; this is only a scale reference, not a
strict acceptance interval, because entries of a permutation's avalanche
matrix are dependent. The raw per-round values for rounds 3–12 are
130,943; 131,040; 131,103; 131,470; 130,817; 130,639; 131,051; 131,064;
130,956; 131,544. Their actual range is 130,639–131,544
(49.835%–50.180%), roughly centered on the ideal 50% toggle density.
The round-12 count has a nominal z-score of +1.84 under that approximation.
Non-toggling entries at one baseline are not uncovered input/output pairs and
are not a counterexample to multi-baseline diffusion.

Separately, `test_nlm512_filters` found 169,889, 3,755, 5, and 3 unobserved
input/output pairs after 1–4 rounds over 16 seeded random base states, and
zero missing pairs after 3 rounds over 128 seeded bases. This is complete
coverage in that finite sample only; it does not establish worst-case
diffusion over all input states.

The C++ filter test passed its KATs, 10,000 two-way inverse checks, and
chi-bijection checks. Its 51.2-million-flip SAC estimate had mean avalanche
255.993970 bits, worst pooled output-bit bias 0.518000%, and worst
input/output-pair bias 0.731000%. The smaller Python SAC/BIC results are
screening diagnostics; only sample sizes and observed deviations are
established.

| Statistical check | Samples | Result |
|---|---:|---|
| C++ strict SAC | 100,000 per each of 512 inputs | mean 255.993970; worst pair bias 0.731000% |
| Python pooled SAC | 32 per each of 512 inputs | mean 255.895203; pooled bias 1.275635% |
| Python sampled BIC | 1,024 each for 8 selected inputs | maximum toggle correlation 0.164699 |

For the BIC screen, `M=1,046,528` input/output-pair comparisons and `N=1,024`
samples yield the white-noise maximum scale
`sqrt(2*log(2*M)/N)=0.168600`; the observed maximum corresponds to
`0.164699*sqrt(N)=5.27` nominal standard deviations. This approximation gives
context for multiple comparisons, not a significance test or proof of BIC:
the comparisons are dependent.

## PractRand

The results file includes the complete raw PractRand output for the actual
`nlm512_stream` byte stream, tested to the recorded limit, along with version,
runtime, and anomaly counts. PractRand tests the stream generator's
counter-to-permutation mapping; it does not test the protocol's framed
`nlm512_init()`/`nlm512_step()` lifecycle or prove cryptographic security.
Any `FAIL`, `very suspicious`, `suspicious`, `mildly suspicious`, or `unusual`
result must be treated as a finding and retained verbatim.

The 64 GiB PractRand 0.96 run completed in 476 seconds. It reported two
`unusual` results (at 2 GiB and 32 GiB), with zero `FAIL`, `very suspicious`,
`suspicious`, or `mildly suspicious` results. The findings were
`[Low1/64]BCFN(2+1,13-4U)` (`p=1-1.5e-4`) and
`[Low4/64]FPF/16:cross` (`p=3.2e-4`). A separate 1 GiB sink benchmark measured
186.47 MB/s. The archived 64 GiB run is historical and was not rerun here.

| PractRand run | Volume / time | Throughput | FAIL | Very suspicious | Suspicious | Mildly suspicious | Unusual |
|---|---:|---:|---:|---:|---:|---:|---:|
| 0.96, `nlm512_stream` | 64 GiB / 476 s | 186.47 MB/s standalone | 0 | 0 | 0 | 0 | 2 |
| Ubuntu 24.04, patched 0.94 | 1 GiB / 8.7 s | 464.46 MB/s standalone | 0 | 0 | 0 | 0 | 0 |

The full Linux `verify_nlm512.sh` run exited 0. The unpatched 0.94 source
falls off the end of non-void `show_checkpoint`, which is undefined behavior:
GDB caught a crash in that function at an invalid `free`. The pinned 0.94
fallback now adds the missing return only to the temporary extracted source.
The clean 1 GiB run validates this specific configuration, not all inputs or
compilers. Other source warnings and potential defects are not ruled out.

## Limitations

Statistical tests cannot establish resistance to differential, linear,
integral, cube, meet-in-the-middle, related-input, or implementation attacks.
The current analysis must not be used to claim a number of secure rounds or a
security level. External, independent cryptanalysis remains a release gate.
