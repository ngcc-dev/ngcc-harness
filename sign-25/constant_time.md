# Constant-time review — 25 SQIsign2D2

Scope: initial source triage covered the representative reference instance `Implementations/Reference_Implementation/SQISign2Dsquare-Level2-sec/sqisign/sign.c`; the dated checks below extend across all sixteen Reference and Optimized trees. This is a targeted review, not a constant-time certification.

Secret: ideal/isogeny trapdoor, signing randomness and intermediate quaternion/curve values. Public: verification key, challenge and final signature.

- Branch/loop trace: `Implementations/Reference_Implementation/SQISign2Dsquare-Level2-sec/sqisign/sign.c:253` — A search loop exits when `found` becomes true during isogeny response construction; secret ideal inputs reach this path, but no observable secret-dependent value is yet isolated.
- Table lookups and division/remainder: this source triage does not certify their absence or constant-time compilation. Only the explicitly traced operands above are classified. Public lengths, fixed parameters and verifier checks are not findings.

Assessment: Every signature computes a Hermite normal form over an intersection with the secret ideal with GMP's variable-time extended Euclid, and inverts and takes square roots modulo the secret ideal norm with variable-time GMP code, filed from the source as `sign-25-7` (Medium, because the Hermite normal form has no local repair). A compiler/architecture-specific timing and cache test is still needed before claiming constant-time behavior or exploitable leakage.

Recheck the cited source line and its caller before reusing this result. A timing claim requires controlled same-public-input tests with changed secret state and a public-value control.

Checks of 2026-12-28:
- `xDBLMUL_3` (`ec.c:520,529`, byte-identical across all 16 Reference and Optimized trees by static audit): branches on secret `mu`-derived 3-torsion scalars via `memcmp` under GCC 15.2.0 and Clang 21.1.8 (dynamically confirmed on 3 representative built trees—Optimized `Level1-eff`, Reference `Level5-eff`, and Reference `Level1-eff`—plus disassembly of prebuilt `Level1-eff` and `Level5-eff` uncompressed harness `.so`s), with multi-word short-circuiting prefixes for `NWORDS_ORDER_3 ∈ {3..9}` (24–72 B in source; dynamically verified at `NWORDS_ORDER_3 = 8` on Reference `Level5-eff`) and a dead `THREEpF` copy overwritten back to `0` by `select_ct` when `k == 0` or `l == 0`; `ec_biscalar_mul_bounded` and `ec_ladder3pt` controls are clean on Optimized `Level1-eff` and Reference `Level5-eff`, and a branchless zero-mask patch is clean on Optimized `Level1-eff` GCC. Reference `Level1-eff` under GCC `-O2` additionally emits conditional branches at `ec_arithmetic/fp_p255.c:293` (`fiat_p255_mul_uint128`). Filed as `sign-25-14` (Low); no timing measurement has been made.
