# Constant-time review — 23 Shuttle

Scope: reference implementation, representative instance only: `Implementation codes and test vectors/Shuttle 算法实现源代码及测试向量/Implementations/Reference_Implementation/SHUTTLE-256/sign.c`. Other instances and optimized implementations have not been proven source-equivalent. This is a source-level triage, not a constant-time certification.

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
