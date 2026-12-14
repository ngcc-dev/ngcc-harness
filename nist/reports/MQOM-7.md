# MQOM-7 — Low: Incremental batched GGM expansion swallows external key-schedule errors and signs fail-open

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All nine correlated-tree (-ct) parameter sets in Reference_Implementation and Optimized_Implementation (byte-identical ggm_tree/ggm_tree_small_incr_batch.c across all 36 C directories) when built with RIJNDAEL_EXTERNAL=1 and linked against a fallible external key-schedule backend, via crypto_sign_prepare/crypto_sign_finalize (any build) or crypto_sign/crypto_sign_signature under SIGN_MEMOPT=1, VERIFY_MEMOPT=1, or MEMORY_EFFICIENT_BLC=1; default crypto_sign, SMALL_GGM_TREE_NO_BATCHING=1, -ot sets, in-tree Rijndael backends, liboqs, and mupq are unaffected
Discovery: Moderate
Exploitation: Environment-fault witness under a custom fallible RIJNDAEL_EXTERNAL backend: SmallGGMTree_GetNextLeafs_batch returns 0 after a failed key schedule and signing emits a non-verifying signature; in 3.71% of fail-open cat1_gf16_fast_ct runs (58 / 1,564 fail-open; 58 / 4,518 = 1.28% of all single-fault runs), public-only reconstruction recovers all 16 bytes of x[16:] (half of x), while delta_preserved == 0 and duplicated hidden leaves in distinct slots prevent pre-solve sig_id filtering of the fault index K
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); independent verification, public-only x[16:] recovery witness, sig_id filter refutation, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

In `ggm_tree/ggm_tree_small_incr_batch.c` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/ggm_tree/ggm_tree_small_incr_batch.c`)
(SHA-256 `cdd6cbe5645b383fcc8a2d3c3cb446936e8c412029a4a98f922fa15b176c503e`,
byte-identical across all 36 `Reference_Implementation` and
`Optimized_Implementation` directories; reported in
[ngcc-harness#250](https://github.com/ngcc-dev/ngcc-harness/issues/250) and
[mqom-v3#5](https://github.com/mqom/mqom-v3/issues/5)),
`SmallGGMTree_GetNextLeafs_batch()` retrieves a per-level cipher context via
`recover_enc_ctx()` (lines 79–91), which returns `NULL` when
`enc_key_sched_ecb()` fails. Both call sites check the pointer with
`ERR_NULL(ctx_enc_ptr, err)` at
`ggm_tree_small_incr_batch.c:161-162,175-176` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/ggm_tree/ggm_tree_small_incr_batch.c#L161-L176`):

```c
ctx_enc_ptr = recover_enc_ctx(ctx->salt, ctx->e, j, &ctx_enc, ctx->ctx_enc);
ERR_NULL(ctx_enc_ptr, err);
```

`common.h:252` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/common.h#L252`)
defines `#define ERR_NULL(r, e) if(r == NULL) { goto e; }` without updating
`ret`. Whenever an earlier `SeedDerive_ecb()` or `SeedDerive_nb_ecb()` inside
the same call has already set `ret = 0`, jumping to `err:` returns `0`
(success) while leaving `lseeds` holding stale leaves from the previous batch
(line 162) or a partially expanded subtree (line 176).

`CT_BLC_Commit_memopt_partial()`
(`blc/blc_ct_memopt.c:92-114` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/blc/blc_ct_memopt.c#L92-L114`))
then commits and folds those stale/partial `lseeds`, and signing completes with
return code `0` while emitting a non-verifying signature (`crypto_sign_verify == -1`).

The bug is reachable only on the nine correlated-tree (`-ct`) parameter sets
when built with `RIJNDAEL_EXTERNAL=1` and linked against a custom external AES
backend whose key schedule (`aes128_external_setkey_enc`, etc.) can return an
error, through:

- `crypto_sign_prepare()` + `crypto_sign_finalize()` in any build
  (`sign_pre.h:31` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.h#L31`)
  always routes pre-signatures to `CT_BLC_Commit_memopt`), or
- `crypto_sign()` / `crypto_sign_signature()` in builds setting
  `SIGN_MEMOPT=1`, `VERIFY_MEMOPT=1`, or `MEMORY_EFFICIENT_BLC=1`
  (`blc/blc_ct.h:4-7` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/blc/blc_ct.h#L4-L7`),
  `Makefile:361,418,421` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/Makefile#L360-L422`)).

The non-batch twin
(`ggm_tree/ggm_tree_small_incr.c:73-78` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/ggm_tree/ggm_tree_small_incr.c#L73-L78`),
selected under `SMALL_GGM_TREE_NO_BATCHING=1`), default `crypto_sign()`
(`CT_BLC_Commit_default`), all nine `-ot` parameter sets, every in-tree
Rijndael backend, `liboqs 0.17.0`, and `mupq` are unaffected (none of the
shipped or integrated backends returns a key-schedule error). The verifier
twins at `ggm_tree_small_incr_batch.c:250,265` share the same `ERR_NULL` pattern
but fail safe (mismatched commitment digest causes verification to reject).

## Witness exposure and `sig_id` filter analysis

During `CT_BLC_Open_memopt()`, MQOM recomputes the opening path from the honest
GGM tree rather than the faulted `lseeds`, whereas `partial_delta_x[e]` in the
signature equals `x[16:] XOR acc_x[16:]` computed over the faulted `lseeds`
(`blc/blc_memopt_folding.h:599-606` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/blc/blc_memopt_folding.h#L599-L606`)).
For any single-fault key-schedule index `K`, the resulting slot-to-tree-node
layout in the faulted repetition `e` is a deterministic, key-independent
function of `K`. Whenever that layout places no unopened ancestor or unknown
value into any slot and places the hidden leaf `i*[e]` an even number of times,
the hidden leaf's `SeedExpand` masks cancel in characteristic 2, leaving every
remaining mask recomputable purely from the signature's public `path[e]` and
`salt`. XORing that public accumulator with `partial_delta_x[e]` exposes all 16
bytes of `x[16:]` (32 of 64 GF(16) witness coordinates for `cat1_gf16_fast_ct`;
32 of 160 bits for `cat1_gf2_shorter_ct`).

Two important nuances govern any key-recovery assessment:

1. **`sig_id` does not pre-filter `K` before solving:** contrary to the
   reporter's initial sketch, candidate values of `K` cannot be checked against
   `sig_id` prior to solving for `x[0:16]`. First, `com1` is absent from v3
   signatures (`sign.c:288`) and `ls_com[e]` commits only to the single honest
   hidden leaf `i*[e]`. Second, on **100%** of exposed single-fault runs in our
   sweep, `delta_preserved == 0` (`XOR_s lseed_used[s] != x[0:16]`) and
   `hid == 2` with the hidden leaf landing in **two distinct slots** `s1 != s2`
   (`hid0 == 0`). While those two copies cancel in `acc_x`, their polynomial
   folding weights `phi(s1) != phi(s2)` do not cancel in `x0_faulted` and
   `u0_faulted`, so `alpha0`, `com2`, and `sig_id` still depend on the unknown
   secret leaf (and hence on `x[0:16]`) until the remaining system is solved.
2. **Public `i*` still narrows candidate `K`:** because the fault layout is
   public, the public challenges `i*[0..tau-1]` restrict exposed candidates to
   an average of `~33` (`~2^5`) values of `K` across all 17 repetitions (not
   all 2,259). Per specification §5.3.1 (physical p.90), solving the residual
   64-equation, 32-variable GF(16) system is estimated at `~2^60` (so `~2^65`
   over candidate `K`), which was not executed.

## Evidence

The standalone reproducer pins six shared source files across all 36 C
directories, compiles unmodified `Reference_Implementation/mqom3_cat1_gf16_fast_ct`
in a temporary directory with `RIJNDAEL_EXTERNAL=1 USE_WEAK_LOW_LEVEL_API=1
USE_ENC_CTX_CLEANSING=1` (cleansing enabled to isolate this defect from
[MQOM-9](/nist/reports/MQOM-9.html)) and a clean FIPS-197 AES-128 arena backend, and confirms:

- **Cross-verifier sanity:** an unmodified in-tree Rijndael verifier accepts
  fault-free signatures (`0`) and rejects fail-open signatures (`-1`).
- **`Sign_Prepare` + `Sign_Finalize` full sweep (2 victim keys, `K = 1..2259`):**
  exact **`782 / 2259`** fail-open per key (`1564 / 4518` total; `100%` return
  `SmallGGMTree_GetNextLeafs_batch == 0`, `Sign_Prepare == 0`, `Sign_Finalize == 0`,
  and `crypto_sign_verify == -1`; `0` harmless), plus confirmed public
  `crypto_sign_prepare` + `crypto_sign_finalize` fail-open witness.
- **`SIGN_MEMOPT=1 USE_PIOP_CACHE=0` and `MEMORY_EFFICIENT_BLC=1` sweeps:**
  exact **`782 / 4012`** fail-open on both builds through `Sign`, with `100%`
  rejected by `crypto_sign_verify == -1`.
- **Public-only `x[16:]` recovery and `sig_id` refutation:** building the
  key-independent layout table on an unrelated dummy key (`layout_key_independent
  == true`), public-only reconstruction recovers all 16 bytes of `x[16:]`
  **byte-exact on `58 / 58` (`3.71%` of the `1,564` fail-open runs; `1.28%` of
  all `4,518` injected single-fault runs)** exposed fail-open runs; simultaneously,
  **`delta_preserved == 0`**, **`hid0 == 0`**, and **`hid2 == 58`** in distinct
  slots across all `58 / 58` exposed runs (`avg_exposed_K_all_reps_given_istar = 32.66`).
- **Default `crypto_sign_signature` control:** `0 / 255` fail-open (`255 / 255`
  fail closed).
- **Repaired 2-line control:** replacing both signer `ERR_NULL(ctx_enc_ptr, err)`
  sites at lines 162 and 176 with `if (ctx_enc_ptr == NULL) { ret = -1; goto err; }`
  yields **`0 / 2259`** fail-open (`2259 / 2259` fail closed with `-1`).

## Classification and limits

Low / Confirmed / Implementation. Under the project's
[methodology](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), an ignored primitive failure in a
non-default external backend that emits non-verifying signatures is `Low`,
directly matching the [FAEST-3](/nist/reports/FAEST-3.html) precedent (where an ignored
OpenSSL AES failure in a shipped OpenSSL path leaked the full 128-bit secret
key in non-verifying signatures yet remained `Low`). No shipped or integrated
backend (`RIJNDAEL_*`, `liboqs 0.17.0`, `mupq`) returns a key-schedule error,
triggering requires a custom fallible `RIJNDAEL_EXTERNAL` backend failing
mid-sign plus a caller releasing the non-verifying signature, and no residual
MQ solve was executed.

## Remediation

Replace both signer checks at `ggm_tree/ggm_tree_small_incr_batch.c:162` and
`:176` (and symmetrically the verifier checks at `:250` and `:265`) with:

```c
if (ctx_enc_ptr == NULL) { ret = -1; goto err; }
```

or define an error-setting macro `ERR_NULL_RET(r, err_val, e)` so `ret` cannot
remain `0` across an early exit.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_7.py
```

Requires Python 3, a C compiler, and `make`. Builds strictly in a temporary
directory and leaves `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-7
```
