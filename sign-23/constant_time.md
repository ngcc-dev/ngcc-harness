# Constant-time review — 23 Shuttle

Scope: initial source triage covered the representative reference instance `Implementation codes and test vectors/Shuttle 算法实现源代码及测试向量/Implementations/Reference_Implementation/SHUTTLE-256/sign.c`; the dated checks below extend across Reference, Optimized (AVX2), and Additional (AVX-512) trees. This is a targeted review, not a constant-time certification.

Secret: signing-key polynomials/basis, per-signature masks and sampler state. Public: verification key, algorithm parameters, message and serialized signature.

- Branch/loop trace: `Implementation codes and test vectors/Shuttle 算法实现源代码及测试向量/Implementations/Reference_Implementation/SHUTTLE-256/sign.c:302` — This `if (!ok)` branch is in key generation (`keygen_from_xi`), not signing: it restarts the attempt when the norm-window test on `StretchS(1, s, e')` (`:285-303`) fails. `s` and `e'` are secret, so the number of key-generation attempts depends on secret key material, although the source comment at `:219-220` calls it a public-data branch. The signing loop restarts at `:578-581` (norm gate on `(z1, z2')`) and at `:599-610` (`pack_sig` failure; the Makefile does not define `SIG_RAW`); the secret/public dependence of those two restarts is not yet established.
- Table lookups and division/remainder: this source triage does not certify their absence or constant-time compilation. Only the explicitly traced operands above are classified. Public lengths, fixed parameters and verifier checks are not findings.

Assessment: The representative source triage itself promotes no report; the 2026-12-06 results below were filed separately. A compiler/architecture-specific timing and cache test is still needed before claiming constant-time behavior or exploitable leakage.

Recheck the cited source line and its caller before reusing this result. A timing claim requires controlled same-public-input tests with changed secret state and a public-value control.

Size-build follow-up: `ntt_ref_fqmul` (`ntt_ref.c:50`) computes `a*b % NTT_Q` on a signing path that includes secret mask `y′`; GCC `-Os` emits hardware division, unlike the reviewed `-O2` build. A timing channel and EUF-CMA forgery path remain unshown, so this is a lead rather than a confirmed break.

Checks of 2026-12-06:
- Compiled code: the ApproxLog row fetch is written with masks (`approx_log.h:186-204`, `approx_log_poly.h:42-47`), but Clang 21.1.8 with the Makefile flags compiles it into compare-and-branch on the secret segment index in all six x86 reference and optimized builds; GCC keeps it branch-free. This is filed as sign-23-5 (Low).
- Source level: SampleY branches on each candidate's acceptance and stores to `dst[coefcnt++]` (`polyvec.c:574-577`, `:610-616`; optimized `:1006-1007`, `:1078-1079`). Because the zero-fold bit is the sign of the output being drawn, the rejection counts depend on the mask's signs. Valgrind memcheck with only the master seed undefined reports the branch under GCC 15 and Clang 21. This is filed as sign-23-7 (Low).
- No timing measurement through `sig_sign` has been made for either.

Checks of 2026-12-28:
- N-way DRBG carry propagation (Optimized AVX2 and Additional AVX-512, default NGCC SM3 Hash-DRBG mode): all three Optimized `Makefile`s ship `-DUSE_AVX2_XOF_NWAY` and all three Additional `Makefile`s ship `-DUSE_AVX512_XOF_NWAY`. Candidate-owned `irs_inc_bn` (`irs.c:132`, shared across all 6 Optimized+Additional trees) and `inc_Big_Number` (`drng_avx2.c:50`, `drng_avx512.c:48`) exit early on non-wrapping bytes of secret `seed_y`-derived `V+i`, contradicting `sign-23-spec.pdf` §4.4.1 (pp. 95–100) and `irs.h:97–106`. Valgrind memcheck on Optimized `SHUTTLE-256` (GCC 15.2.0 and Clang 21.1.8) confirms hits at `drng_avx2.c:50` (~2,474–2,476/sig) and `irs.c:132` (~32–33/sig); `0` hits at `irs.c:216` (`reseed_counter`, inside `DRNG_ctx` at `drng.h:22–27`) reflect only that `seed_y` / `K` alone were tainted (while `irs.h:97–104` classifies the whole IRS context as secret). `objdump` confirms conditional jumps in Additional AVX-512 `irs.c:132` and `drng_avx512.c:48`; on isolated `reject_sample` (`irs.c` only, not exercising `drng_avx2.c:50` or `drng_avx512.c:48`), a branchless ripple-carry `irs_inc_bn` patch and non-default `-DSHA3_MODE` are clean. Filed as `sign-23-10` (Low); no timing measurement has been made.
