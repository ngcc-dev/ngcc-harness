# MQOM-16 — Low: Default One-Tree signing fails open on leaf-seed allocation failure and emits uninitialized heap and stack bytes

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All nine One-Tree (-ot) parameter sets across the 18 OT Reference_Implementation and Optimized_Implementation directories (the affected sources blc/blc_ot_default.c, blc/blc_ot_default.h, common.h, sign.c, and crypto_sign.c are shipped byte-identical across all 36 C directories) on default Sign_default / crypto_sign / crypto_sign_signature paths with default in-tree Rijndael backends (both default BLC_KEEP_ALL_TREES_IN_MEMORY and -DBLC_DEFAULT_NO_KEEP_TREES); the 18 correlated-tree (-ct) directories, SIGN_MEMOPT=1, MEMORY_EFFICIENT_BLC=1, and Sign_Prepare/Sign_Finalize are unaffected (disjoint from MQOM-7)
Discovery: Moderate
Exploitation: Environment-fault witness on default One-Tree signing (in-tree Rijndael backends, no external backend needed): when lseed_e allocation fails in OT_BLC_Commit_default, crypto_sign_signature and crypto_sign return 0 with a non-verifying signature (verify == -1) emitting uninitialized heap (key->ls_com, key->delta_x) and stack (u1 via alpha1) bytes verbatim — 1,360 / 3,316 B on cat1_gf16_fast_ot (272 B stack under -DBLC_DEFAULT_NO_KEEP_TREES), 680 / 2,492 B on cat1_gf2_shorter_ot, 2,280 / 6,556 B on cat3_gf16_short_ot, and 5,760 / 13,380 B on cat5_gf16_fast_ot (up to 43.0% of signature bytes); no secret key x is exposed directly unless heap/stack residue holds secrets, and a 1-line ret = -1 fix fails closed with zero uninitialized bytes emitted
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

## Defect

In `blc/blc_ot_default.c` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ot/blc/blc_ot_default.c`)
(SHA-256 `d0ffdbf9d06439bd51de2d194c9856bbcebec5f4904340cf37cd775e3b1cb602`,
active in the 18 One-Tree `Reference_Implementation` and
`Optimized_Implementation` directories and shipped byte-identical across all
36 C directories), `OT_BLC_Commit_default()` initializes
`int ret = -1;` (line 24), checks its first allocation(s) with `ERR_NULL`,
then expands the large GGM tree — overwriting `ret` with `0` — before
allocating the per-execution leaf buffer `lseed_e` and checking it with
`ERR_NULL` at
`blc/blc_ot_default.c:63-74` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ot/blc/blc_ot_default.c#L63-L74`):

```c
	__BENCHMARK_START__(BS_BLC_EXPAND_TREE);
#ifndef BLC_KEEP_ALL_TREES_IN_MEMORY
	ret = LargeGGMTree_ExpandLeavesOnly(salt, mseed, lseed_all);
#else
	ret = LargeGGMTree_Expand(salt, mseed, key->node, lseed_all);
#endif
	ERR(ret, err);
	__BENCHMARK_STOP__(BS_BLC_EXPAND_TREE);

	/* Leaf seed buffer for one execution: lseed_e[i] = lseed_all[tau*i + e] */
	lseed_e = mqom_malloc((size_t)MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_SEED_SIZE);
	ERR_NULL(lseed_e, err);
```

`common.h:252` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ot/common.h#L252`)
defines `#define ERR_NULL(r, e) if(r == NULL) { goto e; }` without setting
`ret = -1`. Because `LargeGGMTree_Expand*()` has just set `ret = 0`, an
allocation failure on `lseed_e` (`4`–`128` KiB depending on `N` and `lambda`)
jumps to `err:`, cleanses and frees `lseed_all`, safely no-ops on `lseed_e ==
NULL`, and **returns `0` (success)** without executing the `BLC_ConvertToLine`
or `Hash_7` loops.

Control then returns to `Sign_default()`
(`sign.c:42-194` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ot/sign.c#L42-L194`)),
where `ERR(ret, err)` at line 123 sees `ret == 0` and finishes signing over
unwritten buffers:

1. **Zero `x0` forces `alpha1 == u1` verbatim (uninitialized stack bytes):** in
   default builds (`SIGN_X0_IN_SIGNATURE == 0`), `Sign_default()`
   zero-initializes `x0_xof_workspace = { 0 }` (`sign.c:91`) and zeroes
   `xof_ctx` via `xof_clean_ctx()` (`sign.c:116`) before `BLC_Commit()`.
   Because `OT_BLC_Commit_default()` skips `BLC_ConvertToLine()`, `x0` remains
   all zero while `u1` (`sign.c:64`, aliased to `alpha1` at line 67) remains
   **uninitialized stack memory**. Inside `ComputePAlpha_default()`
   (`piop/piop_default.c:46-63,124-137` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ot/piop/piop_default.c#L46-L63`)),
   `x0[e] == 0` makes `t0 = A_i * x0[e] = 0`, hence `z_0 = 0` and
   `z_1 = t_0^T x + t_1^T x0[e] = 0`, so `alpha1[e] = Gamma * z_1 + u1[e] =
   u1[e]` copies the uninitialized stack buffer `u1` **verbatim** into the
   signature's `alpha1` section (`tau * lambda / 8` bytes).
2. **Uninitialized heap `key` leaks `out_ls_com` and `delta_x` verbatim
   (default `BLC_KEEP_ALL_TREES_IN_MEMORY`):** at `sign.c:42`,
   `blc_key_t *key = mqom_malloc(sizeof(*key))` allocates `279` KiB–`11.5` MiB
   of uninitialized heap memory (`OT_blc_key_default_t`,
   `blc/blc_ot_default.h:30-42` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ot/blc/blc_ot_default.h#L30-L42`)).
   `LargeGGMTree_Expand()` populates `key->node`, so `LargeGGMTree_Open()` in
   `OT_BLC_Open_default()` (`blc/blc_ot_default.c:160-165`) succeeds, and
   `OT_BLC_Open_default()` then copies the unwritten heap fields
   `key->ls_com[e][i_star[e]]` (`tau * 2 * lambda / 8` bytes) and
   `key->delta_x[e]` (`tau * n * log2(|F|) / 8` bytes) verbatim into the
   emitted signature.
3. **`-DBLC_DEFAULT_NO_KEEP_TREES` variant still fails open and leaks stack
   memory:** when built with `-DBLC_DEFAULT_NO_KEEP_TREES` (`Makefile:363-364`),
   `sign.c:50` zero-initializes `blc_key_t key_buf = { 0 }` on the stack (so
   `delta_x` is all zeros) and `OT_BLC_Open_default()` recomputes
   `ls_com_hidden` from `LargeGGMTree_ExpandPath()`, but `u1` (`sign.c:64`)
   remains uninitialized stack memory and `alpha1` still leaks `tau * lambda /
   8` stack bytes verbatim while returning `0`.

Both `crypto_sign_signature()` and `crypto_sign()`
(`crypto_sign.c:67-115` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ot/crypto_sign.c#L67-L115`))
therefore return `0` with full-length signatures that fail verification
(`crypto_sign_verify == -1`, `crypto_sign_open == -1`) and carry up to `43.0%`
raw process heap and stack bytes.

**Disjointness from [MQOM-7](/nist/reports/MQOM-7.html) and complete `ERR_NULL` census:**
Across all `18` `ERR_NULL(...)` invocations in the shared C tree, `13` occur
before any `ret = ...` assignment (while `ret == -1`, failing closed), `4` are
in `ggm_tree/ggm_tree_small_incr_batch.c:162,176,250,265` ([MQOM-7](/nist/reports/MQOM-7.html),
which affects only `-ct` memopt/presign paths under optional
`RIJNDAEL_EXTERNAL=1` with a fallible external key-schedule backend), and
**`blc/blc_ot_default.c:73`** is the **sole** fail-open `ERR_NULL` site on the
default NIST `crypto_sign` / `crypto_sign_signature` signing path with default
in-tree Rijndael backends.

## Leaked byte counts across all nine One-Tree parameter sets

| Parameter set | `|sig|` (B) | `lseed_e` (B) | `out_ls_com` heap (B) | `delta_x` heap (B) | `alpha1` stack (B) | Default leak (B / %) | `NO_KEEP` leak (B) | Tested live |
|---|---:|---:|---:|---:|---:|---:|---:|:---:|
| `mqom3_cat1_gf16_fast_ot` | `3,316` | `4,096` | `544` | `544` | `272` | `1,360` (`41.0%`) | `272` | Yes (both) |
| `mqom3_cat1_gf16_short_ot` | `2,932` | `32,768` | `384` | `384` | `192` | `960` (`32.7%`) | `192` | Formula |
| `mqom3_cat1_gf2_shorter_ot` | `2,492` | `131,072` | `320` | `200` | `160` | `680` (`27.3%`) | `160` | Yes |
| `mqom3_cat3_gf16_fast_ot` | `7,660` | `6,144` | `1,248` | `1,248` | `624` | `3,120` (`40.7%`) | `624` | Formula |
| `mqom3_cat3_gf16_short_ot` | `6,556` | `49,152` | `912` | `912` | `456` | `2,280` (`34.8%`) | `456` | Yes |
| `mqom3_cat3_gf2_shorter_ot` | `5,890` | `98,304` | `816` | `510` | `408` | `1,734` (`29.4%`) | `408` | Formula |
| `mqom3_cat5_gf16_fast_ot` | `13,380` | `8,192` | `2,304` | `2,304` | `1,152` | `5,760` (`43.0%`) | `1,152` | Yes |
| `mqom3_cat5_gf16_short_ot` | `11,716` | `65,536` | `1,600` | `1,600` | `800` | `4,000` (`34.1%`) | `800` | Formula |
| `mqom3_cat5_gf2_shorter_ot` | `10,804` | `131,072` | `1,408` | `880` | `704` | `2,992` (`27.7%`) | `704` | Formula |

## Evidence

The standalone reproducer [`reproduce_mqom_16.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MQOM/reproduce_mqom_16.py) pins
`blc/blc_ot_default.c`, `blc/blc_ot_default.h`, `common.h`, `sign.c`, and
`crypto_sign.c` across all `36` C directories, checks the exact bug-site line
anchors and full `18`-site `ERR_NULL` census, and compiles unmodified
`Reference_Implementation` OT builds in a temporary directory with GCC
(`-O2 -DNDEBUG -DFIELDS_REF -DRIJNDAEL_CT64`, default in-tree Rijndael) and
`-Wl,--wrap=malloc`. The wrapper poisons allocated heap chunks with the 8-byte
marker `"MQOMHEAP"`, a pre-call `noinline` stack frame poisons stack memory
with `0x5C`, and only the first `malloc(NB_EVALS * SEED_SIZE)` (`lseed_e`)
allocation returns `NULL`. All `7 / 7` test configurations pass:

- **`mqom3_cat1_gf16_fast_ot` (default):** healthy control returns `0` and
  verifies `0` on both APIs; under `lseed_e` OOM (`4,096` B), both
  `crypto_sign_signature` and `crypto_sign` return `0` with `verify == -1` /
  `open == -1`, leaking **`1,360 / 3,316` B** verbatim (`out_ls_com` `544` B
  heap + `delta_x` `544` B heap + `alpha1` `272` B stack).
- **`mqom3_cat1_gf16_fast_ot` (`-DBLC_DEFAULT_NO_KEEP_TREES`):** healthy
  control returns `0` / verifies `0`; under `lseed_e` OOM, both APIs return `0`
  with `verify == -1` / `open == -1`, `delta_x` is `544 / 544` zero bytes,
  `out_ls_com` leaks `0` heap bytes, and `alpha1` leaks **`272 / 3,316` B** of
  stack memory verbatim.
- **`mqom3_cat1_gf2_shorter_ot` (default):** healthy control `0 / 0`; under
  `lseed_e` OOM (`131,072` B), both APIs return `0` with `verify == -1` and
  leak **`680 / 2,492` B** verbatim (`320` B + `200` B heap, `160` B stack).
- **`mqom3_cat3_gf16_short_ot` (default):** healthy control `0 / 0`; under
  `lseed_e` OOM (`49,152` B), both APIs return `0` with `verify == -1` and
  leak **`2,280 / 6,556` B** verbatim (`912` B + `912` B heap, `456` B stack).
- **`mqom3_cat5_gf16_fast_ot` (default):** healthy control `0 / 0`; under
  `lseed_e` OOM (`8,192` B), both APIs return `0` with `verify == -1` and
  leak **`5,760 / 13,380` B** verbatim (`2,304` B + `2,304` B heap, `1,152` B
  stack).
- **Repaired 1-line controls (default and `-DBLC_DEFAULT_NO_KEEP_TREES` on
  `mqom3_cat1_gf16_fast_ot`):** replacing `ERR_NULL(lseed_e, err);` at
  `blc/blc_ot_default.c:73` with `if (lseed_e == NULL) { ret = -1; goto err; }`
  preserves healthy signing (`0 / 0`) while causing both
  `crypto_sign_signature` and `crypto_sign` to return `-1` under `lseed_e` OOM,
  set `siglen = 0` / `smlen = 0`, zero all `3,316` bytes of `sig`, and leak
  `0` heap or stack bytes.

## Classification and limits

Low / Confirmed / Implementation under the classification policy. Triggering
the defect requires a heap allocation failure (`malloc` returning `NULL`)
precisely on `lseed_e` after the larger `key` and `lseed_all` allocations
succeed, which is an environment/memory-pressure fault outside the standard
EUF-CMA attacker model; the emitted signature always fails verification
(`-1`) and does not directly expose the MQOM secret key `x` (though recycled
process heap chunks or prior stack frames in a multi-tenant or long-lived
process can carry unrelated secrets into the emitted output if the caller
transmits the returned `rc == 0` buffer). This matches the `Low` environment-fault
precedent of [MQOM-7](/nist/reports/MQOM-7.html), [FAEST-3](/nist/reports/FAEST-3.html), and
[FAEST-7](/nist/reports/FAEST-7.html).

## Remediation

Replace `ERR_NULL(lseed_e, err);` at
`blc/blc_ot_default.c:73` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ot/blc/blc_ot_default.c#L73`)
with:

```c
if (lseed_e == NULL) { ret = -1; goto err; }
```

More broadly, eliminate the hazard from `common.h:252` by defining an
error-setting macro (e.g., `#define ERR_NULL_RET(r, val, e) if ((r) == NULL) { ret = (val); goto e; }`)
and auditing every `ERR_NULL` call site (including [MQOM-7](/nist/reports/MQOM-7.html)), or
pre-allocating `lseed_e` before `LargeGGMTree_Expand*()` runs.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_16.py
```

Requires Python 3 and GCC with GNU/LLD `-Wl,--wrap=malloc` linker support (no
OpenSSL dependency). Compiles strictly in a temporary directory and leaves
`submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-16
```
