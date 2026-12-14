# MQOM-9 — Low: RIJNDAEL_EXTERNAL builds leave cipher contexts uninitialized and crash allocating backends

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 18 parameter sets across all 36 Reference_Implementation and Optimized_Implementation directories (byte-identical common.h, prg.c, rijndael/rijndael_external.h, and Makefile RIJNDAEL_EXTERNAL=1 rules) when built with RIJNDAEL_EXTERNAL=1 without USE_ENC_CTX_CLEANSING=1 and linked against an allocating external AES backend; in-tree Rijndael backends, liboqs (which forces USE_ENC_CTX_CLEANSING), and RIJNDAEL_EXTERNAL=1 USE_ENC_CTX_CLEANSING=1 builds are unaffected (runtime witnesses run on mqom3_cat1_gf16_fast_ct and mqom3_cat1_gf16_fast_ot)
Discovery: Moderate
Exploitation: Deterministic memory-safety crash with zero fault injection under RIJNDAEL_EXTERNAL=1 and a clean allocating external AES backend (matching enc_liboqs.h re-key semantics): uninitialized stack-residue opaque pointers cause crypto_sign_keypair and crypto_sign_verify on valid signatures to call free() on unowned pointers and terminate with SIGABRT or SIGSEGV on both CT and OT sets
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); independent verification across CT and OT modes and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

Under the documented `RIJNDAEL_EXTERNAL=1` build option
(`Makefile:172-175` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/Makefile#L172-L175`)),
every external Rijndael context is `{ void *opaque }`
(`rijndael/rijndael_external.h:56-66` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/rijndael/rijndael_external.h#L56-L66`)).
Because a full AES/Rijndael key schedule does not fit in a pointer, an external
backend stores allocated schedule state behind `opaque`. Moreover, MQOM re-keys
live contexts without cleansing them first (`102` times in `Sign`, `102` in
`Verify`, and `1,477` in `Prepare+Finalize` on `cat1_gf16_fast_ct`; `2,885` in
`Prepare+Finalize` on `cat1_gf16_fast_ot`), so an allocating backend must
release a previously allocated schedule on re-key — matching the package's own
libOQS adapter at
`enc_liboqs.h:33-37` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/enc_liboqs.h#L33-L37`)
(`/* Free the context if it has already been previously allocated */`).

However, cipher contexts across the codebase are declared with `DECL_VAR(x)`,
which zero-initializes only when `USE_ENC_CTX_CLEANSING` is defined
(`common.h:71-75` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/common.h#L71-L75`)):

```c
#if defined(USE_ENC_CTX_CLEANSING)
#define DECL_VAR(x) x = { 0 }
#else
#define DECL_VAR(x) x
#endif
```

`common.h:51-52,66-69` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/common.h#L51-L69`)
auto-enables `USE_ENC_CTX_CLEANSING` only for `MQOM3_FOR_LIBOQS`, not for
`RIJNDAEL_EXTERNAL`, and `Makefile:172-175` defines `-DRIJNDAEL_EXTERNAL`
without `-DUSE_ENC_CTX_CLEANSING`. The authors already noted this exact hazard
at
`blc/blc_ct_memopt.c:46-49` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/blc/blc_ct_memopt.c#L46-L49`)
(*"On backends whose contexts hold allocated state (libOQS, RIJNDAEL_EXTERNAL)
cleaning an indeterminate context is a free() on a garbage pointer"*) and
`sign_memopt.c:110-113` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_memopt.c#L110-L113`),
but left all other `DECL_VAR(ctx)` sites uninitialized (such as
`prg.c:64,69` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/prg.c#L64-L69`),
`ggm_tree/ggm_tree_small.c:97,169` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/ggm_tree/ggm_tree_small.c#L169`),
and error-path cleans in `ggm_tree_small_incr_batch.c:137` and
`blc_convert.h:221,373`), and the external-backend contract comment in
`rijndael/rijndael_external.c:12-24` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/rijndael/rijndael_external.c#L12-L24`)
documents only input/output aliasing, not context initialization.

Consequently, in a default `RIJNDAEL_EXTERNAL=1` build, every API call hands
uninitialized stack-residue `opaque` pointers to `setkey` (and to cleanup hooks
on error exits). With a clean allocating backend (zero fault injection),
`crypto_sign_keypair` corrupts the heap / frees live stack-resident pointer
values (such as `A_hat` from `keygen.c:32,55` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/keygen.c#L32-L55`))
and aborts, and `crypto_sign_verify` on a **valid** signature calls `free()` on
garbage stack residue and crashes with `SIGSEGV`.

Reported in [ngcc-harness#254](https://github.com/ngcc-dev/ngcc-harness/issues/254)
and [mqom-v3#9](https://github.com/mqom/mqom-v3/issues/9).

## Evidence

The standalone reproducer pins eight shared source files and all 18 `Makefile`
variants across all 36 `Reference_Implementation` and
`Optimized_Implementation` directories, compiles unmodified
`Reference_Implementation/mqom3_cat1_gf16_fast_ct` and
`Reference_Implementation/mqom3_cat1_gf16_fast_ot` in a temporary directory
with `RIJNDAEL_EXTERNAL=1 USE_WEAK_LOW_LEVEL_API=1` and a clean allocating
FIPS-197 AES-128 backend (zero fault injection), and confirms:

- **Tracking proof of stale pointers and live re-keys (no cleansing):** on
  `mqom3_cat1_gf16_fast_ct`, unowned non-NULL `opaque` values reach `setkey`
  `8` times in `KeyGen`, `8` in `Sign`, `35` in `Verify`, and `588` in
  `Prepare+Finalize`, while live re-keys occur `102` times in `Sign`, `102` in
  `Verify`, and `1,477` in `Prepare+Finalize`. On `mqom3_cat1_gf16_fast_ot`,
  unowned non-NULL `opaque` values reach `setkey` `8` times in `KeyGen`, `8` in
  `Sign`, `51` in `Verify`, and `11` in `Prepare+Finalize`, with `2,885` live
  re-keys in `Prepare+Finalize`.
- **Deterministic crashes with allocating backend (default `RIJNDAEL_EXTERNAL=1`,
  isolated child processes, zero fault injection):** on both
  `mqom3_cat1_gf16_fast_ct` and `mqom3_cat1_gf16_fast_ot`,
  `crypto_sign_keypair` terminates with `SIGABRT` (`malloc(): corrupted top
  size`, `rc = -6`) and `crypto_sign_verify` on a valid signature terminates
  with `SIGSEGV` (`rc = -11`).
- **`USE_ENC_CTX_CLEANSING=1` control:** on both CT and OT, `KeyGen`, `Sign`,
  `Verify`, and `Prepare+Finalize` return `0` (`rc = 0`) with `0` stale
  pointers passed to `setkey`.
- **Repaired 1-line `common.h` control:** forcing `USE_ENC_CTX_CLEANSING` under
  `RIJNDAEL_EXTERNAL` in a temporary copy of `common.h` makes default
  `RIJNDAEL_EXTERNAL=1` (without passing `USE_ENC_CTX_CLEANSING=1`) pass
  `KeyGen`, `Sign`, and `Verify` cleanly (`rc = 0`) on both CT and OT.

## Classification and limits

Low / Confirmed / Implementation. Under the project's
[methodology](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), a memory-safety crash reachable
through `crypto_sign_keypair` and `crypto_sign_verify` on valid signatures in a
documented `Makefile` build configuration without fault injection is `Low`
(parallel to [SNOVA-10](/nist/reports/SNOVA-10.html) for optional OpenSSL builds). No
external Rijndael backend ships inside the NIST archive (the weak placeholders
in `rijndael_external.c` spin in `PANIC()`), so triggering requires an
integrator supplying an allocating `RIJNDAEL_EXTERNAL` backend without manually
adding `USE_ENC_CTX_CLEANSING=1`. In-tree Rijndael backends, `liboqs 0.17.0`
(which forces `USE_ENC_CTX_CLEANSING`), and `RIJNDAEL_EXTERNAL=1
USE_ENC_CTX_CLEANSING=1` builds are unaffected. Companion to [MQOM-7](/nist/reports/MQOM-7.html)
(same build interface, independent defect and fix).

## Remediation

Auto-enable `USE_ENC_CTX_CLEANSING` whenever `RIJNDAEL_EXTERNAL` is defined in
`common.h`:

```c
#if (defined(MQOM3_FOR_LIBOQS) || defined(RIJNDAEL_EXTERNAL)) && !defined(USE_ENC_CTX_CLEANSING)
#define USE_ENC_CTX_CLEANSING
#endif
```

Document the external context lifecycle explicitly in
`rijndael/rijndael_external.h` (zero-initialized contexts, release of previous
schedule on re-key, `enc_uninit_ctx` dropping a shared handle, and
`enc_clean_ctx` releasing allocated state).

## Reproduction

```sh
python3 MQOM/reproduce_mqom_9.py
```

Requires Python 3, a C compiler, and `make`. Builds strictly in a temporary
directory and leaves `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-9
```
