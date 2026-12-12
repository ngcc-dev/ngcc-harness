# SNOVA-12 — Medium: Shared static verifier buffer in the AVX2 tree rejects honest signatures and permits cross-key race forgeries

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Default build (ARCH=x86_avx2, GFNI=0, SNOVA_WRAPPER_STACK=1) of all twelve recommended Category I and III directories in Additional_Implementations/AVX2 (rct_verify_avx2.h:91), plus ARCH=ref and ARCH=portable_opt (rct_verify_scalar.h:10,21), RCT_TILE4_PREBAKE=1 (rct_verify_tile4.h:175), and odd-q AVX2 paths
Discovery: Moderate
Exploitation: In a multithreaded process verifying concurrently under two public keys, honest signatures are rejected and a public-key-only crafted attacker key makes crypto_sign_open accept a keyless fresh-message signature under the victim's public key; single-threaded verification is unaffected
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; static verifier-buffer race pattern in NGCC TSUOV by LK-PQC-Hunter
Date: 2026-12-11

## Defect

The `Additional_Implementations/AVX2` and `GFNI` codebases enable stack-local
scratch state by default (`WRAPPER_STACK ?= 1` at
`makefile:142-143` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/makefile#L142`),
passing `-DSNOVA_WRAPPER_STACK=1`). Under `SNOVA_WRAPPER_STACK=1`,
`snova_rect.h:22-26` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L22`)
expands `RCT_SCRATCH` to empty so scratch arrays are automatic stack locals, and
`snova_crypto_sign_open`
(`snova_rect_api.h:29-44` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_api.h#L29`))
places the expanded public key `pkx_l` on the caller's stack.

In the non-GFNI `l = 4` AVX2 verification kernel `rct_vf_contract_nonaq`
(`rct_verify_avx2.h:86-175` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/platforms/x86_avx2/rct_verify_avx2.h#L86`)),
line 91 omits `RCT_SCRATCH`:

```c
static uint16_t rct_vf_ppair[SNOVA_m1 * SNOVA_n * SNOVA_n * 8];
RCT_SCRATCH _Alignas(32) uint16_t rct_vf_wpair[SNOVA_n * SNOVA_l * 16];
```

Lines 92 (`rct_vf_wpair`) and 126 (`sum_t0`) use `RCT_SCRATCH`, whereas
`rct_vf_ppair` (81,920 bytes on `SNOVA_I_K`) is unconditionally a single
process-wide mutable `static` buffer. Every Category I and III directory in
`Additional_Implementations/AVX2` (`SNOVA_{I,III}_{K,B,S}` and their `_AES`
counterparts — twelve of the eighteen directories benchmarked in
[SNOVA-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/SNOVA_specifications.pdf) Table 7, physical p. 31) configures
`ARCH=x86_avx2`, `GFNI=0`, and `SNOVA_L=4` in
`snova_config.mk:1-6` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/snova_config.mk#L1`),
so `RCT_VF_AQ == 0`, `RCT_VF_JOG == 0`, and `RCT_VF_MTK2 == 1`, routing every
`crypto_sign_open` call through `rct_vf_contract_nonaq`. (By default,
`Additional_Implementations/GFNI` sets `GFNI=1` -> `RCT_VF_AQ=1`, and the six
Category V `l = 5` sets select `RCT_VF_JOG=1`, avoiding line 91 unless built
with `GFNI=0` on `l = 4`.)

Several non-default paths in the same `src/` tree have the same missing
`RCT_SCRATCH` defect even under `SNOVA_WRAPPER_STACK=1`:

- `ARCH=ref` and `ARCH=portable_opt` (`rct_vf_contract_ref` in
  `rct_verify_scalar.h:10,21` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/platforms/generic/rct_verify_scalar.h#L10`))
  declare `static gf_t whipped_sig[...]` and `static gf_t sum_t0[...]`.
- `RCT_TILE4_PREBAKE=1`
  (`rct_verify_tile4.h:175` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/platforms/x86_avx2/rct_verify_tile4.h#L175`))
  stores prebaked public-key tables in `static uint8_t rct_t4_qall[...]`.
- The odd-`q` AVX2 kernels declare mutable `static` scratch buffers in
  `rct_oddq_avx2.h:115-116,160,177` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/platforms/x86_avx2/rct_oddq_avx2.h#L115`),
  `rct_verify_oddq.h:7,9,105` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/platforms/x86_avx2/rct_verify_oddq.h#L7`),
  and
  `rct_sign_oddq.h:126-804` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/platforms/x86_avx2/rct_sign_oddq.h#L126`).

### Cross-key verification substitution

In `snova_crypto_sign_open`, `rct_pk_expand(&pkx_l, pk_A)` stores `pk_A`'s
48-byte public-key hash `pkx_l.pk_hash = SHAKE256(pk_A)` on the thread's own
stack. Inside `rct_vf_contract_nonaq`, lines 98–113 pack all
`m1 * n * n` blocks of `pkx->P` into the shared `rct_vf_ppair`, and lines
125–175 read `rct_vf_ppair` sequentially across `mi = 0 .. m1 - 1` to compute
`hash_in_GF`, which `rct_verify`
(`snova_rect_verify.h:178-190` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_verify.h#L178`))
compares against `expand_gf(SHAKE256(pkx_l.pk_hash || SHAKE256(m) || salt))`.

For any fixed target public key `pk_A = seed_A || P22_A`, fresh message `m*`,
and fixed non-degenerate candidate `(X*, salt*)`, choosing a second public key
`pk_C = seed_A || P22_C` with the same 16-byte `seed_A` makes `P11`, `P12`,
`P21`, and `ABQ` identical to `pk_A`'s. Over `GF(16)`, the verifier output
`hash_in_GF` at `X*` is then an `F_2`-affine function of the `P22_C` nibbles
(`96` `GF(16)` nibbles = `384` `F_2` equations in `720` nibbles = `2,880` bits
on `SNOVA_I_K`, full rank `384`; varying only the last 150 nibbles in
`mi in {3, 4}` already has full rank `384` while leaving the first 80% of
`rct_vf_ppair` identical to `pk_A`). Whenever another thread verifying under
`pk_C` overwrites the tail of `rct_vf_ppair` before `pk_A`'s thread reaches
`mi = 3`, `crypto_sign_open(..., pk_A)` evaluates `P22_C` against `pk_A`'s
stack-local `pk_hash` and returns `0` (`Accept`) on `(X*, salt*, m*)` without
`sk_A`.

## Evidence

The reproducer checks pinned SHA-256 hashes across all twelve Category I and III
`Additional_Implementations/AVX2` directories, compiles unmodified
`Additional_Implementations/AVX2/SNOVA_I_K` with its `snova_config.mk` and
`makefile` flags, solves a `384 x 600` `F_2` linear system from `pk_A` alone for
the last 150 `P22` nibbles on an ephemeral fresh message, and runs four checks:

- **Single-threaded baseline:** `crypto_sign_open` accepts an honest signature
  under `pk_A` and rejects the race candidate `(X*, salt*, m*)` in `0 / 500`
  calls.
- **Concurrent honest-key race (4 threads):** verifying valid signatures under
  `pk_A` concurrently with an independent honest key `pk_B` causes `pk_A`
  verifications of its own valid signature to fail repeatedly (e.g.,
  `621 / 1,500` rejections), while the race candidate is still rejected
  (`0 / 1,500`).
- **Concurrent crafted-key race (4 threads):** verifying concurrently with
  `pk_C` makes unmodified `crypto_sign_open(..., pk_A)` accept the keyless
  fresh-message candidate `(X*, salt*, m*)` (`> 0 / 2,000` calls, e.g.,
  `549 / 2,000`, recovering the exact message bytes), while a 1-bit-altered
  message control is rejected in `0 / 2,000` calls.
- **Repaired control:** a temporary copy replacing `static` at
  `rct_verify_avx2.h:91` with `RCT_SCRATCH _Alignas(32)` records `0 / 1,500`
  honest verification failures and `0 / 2,000` race-candidate acceptances under
  the identical 4-thread workload.

## Classification and limits

Medium / Confirmed / Implementation: NIST's C API notes do not mandate thread
safety and single-threaded EUF-CMA verification is unaffected, so this is not a
single-threaded EUF-CMA break. However, in the default `SNOVA_WRAPPER_STACK=1`
configuration specifically structured to place verifier state on the stack, a
single forgotten `RCT_SCRATCH` qualifier causes concurrent multi-key
verification both to reject valid signatures and to accept keyless fresh-message
candidates when an untrusted public key is verified concurrently in the same
process.

Qualify `rct_vf_ppair` at `rct_verify_avx2.h:91` with
`RCT_SCRATCH _Alignas(32)`, and apply `RCT_SCRATCH` consistently to the scratch
arrays in `rct_verify_scalar.h`, `rct_verify_tile4.h`, and the odd-`q` AVX2
headers.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_12.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-12
```
