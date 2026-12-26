# Constant-time review — 02 BiT

Scope: reference implementation, representative instance only: `Implementations/Reference_Implementation/BiT-128/sign.c`. Other instances and optimized implementations have not been proven source-equivalent. This is a source-level triage, not a constant-time certification.

Secret: signing-key polynomials/basis, per-signature masks and sampler state. Public: verification key, algorithm parameters, message and serialized signature.

- Branch/loop trace: `Implementations/Reference_Implementation/BiT-128/sign.c:154` — `check_reject_sample_z0z1` controls retry on a masked response derived from secret polynomials.
- Branch/loop trace: `sample.c:141-171` and `197-227` — `reject_sample_coeffs` and `reject_sample_coeffs_sparse` branch per coefficient on `|z_j|` and on a comparison involving `|v_j|` (a coefficient of `s_0·c`, `e·c` or `c`), and squeeze the XOF only for coefficients outside the fast-accept range; `sample.c:246,271` stop at the first rejecting polynomial. `poly.c:26-29` (`rej_S1`, key generation) branches on and indexes `map_S1` with the 2-bit values that become secret coefficients.
- Branch/loop trace (AVX2, 2026-12-26): `Optimized_Implementation/BiT-{128,256,512}-avx2/sample.c` (plus all three embedded AVX2 copies in `kex-03`) implement `reject_sample_coeffs_pool`, `reject_sample_coeffs_sparse_pool`, `check_reject_sample_z0z1` and `check_reject_sample_z2` with AVX2 `vpmovmskb` fast-accept skips (`if (mask == 0xFFFFFFFFu) continue;`), sparse `while (fail_bits)` / `__builtin_ctz` (`tzcnt`) loops, secret-indexed loads (`z->coeffs[idx]`, `v[idx]`), per-coefficient branches, lazy XOF refills and polynomial short-circuiting on secret `z` and strictly secret `c*s`/`c*e` across GCC `-O2`/`-O3`(shipped)/`-Os` and Clang `-O2`/`-O3`/`-Os` (Valgrind `secret_z=22/70/134` GCC, `23/71/135` Clang, `secret_cs=1`, `ctrl=0`; Callgrind `+21,017`–`+39,690 Ir` on 1 boundary coefficient). Filed as `sign-02-9` (Medium, 2026-12-26; GH #431).
- Table lookups and division/remainder: this source triage does not certify their absence or constant-time compilation. Only the explicitly traced operands above are classified. Public lengths, fixed parameters and verifier checks are not findings.

Assessment: AVX2 rejection sampling (`BiT-{128,256,512}-avx2/sample.c`) is confirmed and filed as `sign-02-9` (Medium, on the material-rewrite remediation floor), noting the shared scalar Reference `sample.c` rejection branches above and the three embedded AVX2 copies in `kex-03`. A physical timing/cache evaluation across all routines remains open.

Recheck the cited source line and its caller before reusing this result. A timing claim requires controlled same-public-input tests with changed secret state and a public-value control.
