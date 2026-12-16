# SNOVA-12 — Medium: Shared static buffers in the AVX2/GFNI tree cause cross-key verification acceptance and static-mode state races

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Default native build (ARCH=x86_avx2, GFNI=0, SNOVA_WRAPPER_STACK=1) of all twelve recommended Category I and III directories in Additional_Implementations/AVX2 (rct_verify_avx2.h:91), plus ARCH=ref and ARCH=portable_opt (rct_verify_scalar.h:10,21), RCT_TILE4_PREBAKE=1 (rct_verify_tile4.h:175), odd-q AVX2 paths, and all 36 Additional_Implementations/AVX2 and GFNI directories (shared src/ tree) whenever compiled with SNOVA_WRAPPER_STACK=0 or undefined (the C source default outside makefile's SNOVA_FLAGS, also used by the shipped single-threaded wasm and build_wasmapi targets)
Discovery: Moderate
Exploitation: Under the default SNOVA_WRAPPER_STACK=1 build, concurrent multi-key verification rejects honest signatures and a public-key-only crafted attacker key makes crypto_sign_open accept a keyless fresh-message signature under the victim's public key; when compiled with SNOVA_WRAPPER_STACK=0 or undefined, steady-state concurrent key generation emits inconsistent keys and keyless-forgeable P22 = 0 keys, concurrent signing corrupts signatures, and concurrent verification accepts an honest signature under a different honest public key with no crafted key; single-threaded execution is unaffected
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; SNOVA_WRAPPER_STACK=0/undefined static-mode extension by Bhabani Sankar Das (@007bsd), with AI assistance; static verifier-buffer race pattern in NGCC TSUOV by LK-PQC-Hunter
Date: 2026-12-16

## Defect

The `Additional_Implementations/AVX2` and `GFNI` codebases (36 directories
sharing a byte-identical 113-file `src/` tree and `makefile`) enable
stack-local scratch state in native `make` targets (`WRAPPER_STACK ?= 1` at
`makefile:142-143` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/makefile#L142`),
passing `-DSNOVA_WRAPPER_STACK=$(WRAPPER_STACK)` via `SNOVA_FLAGS`). Under
`SNOVA_WRAPPER_STACK=1`,
`snova_rect.h:22-26` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L22`)
expands `RCT_SCRATCH` to empty so scratch arrays are automatic stack locals, and
`snova_crypto_sign_open`
(`snova_rect_api.h:29-44` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_api.h#L29`))
places the expanded public key `pkx_l` on the caller's stack.

### Default build (`SNOVA_WRAPPER_STACK=1`): forgotten `static rct_vf_ppair`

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

In `snova_crypto_sign_open` under `SNOVA_WRAPPER_STACK=1`,
`rct_pk_expand(&pkx_l, pk_A)` stores `pk_A`'s 48-byte public-key hash
`pkx_l.pk_hash = SHAKE256(pk_A)` on the thread's own stack. Inside
`rct_vf_contract_nonaq`, lines 98–113 pack all `m1 * n * n` blocks of `pkx->P`
into the shared `rct_vf_ppair`, and lines 125–175 read `rct_vf_ppair`
sequentially across `mi = 0 .. m1 - 1` to compute `hash_in_GF`, which
`rct_verify`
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

### Static-mode global `.bss` state when `SNOVA_WRAPPER_STACK` is `0` or undefined

The same `src/` tree has a broader static-storage mode controlled by
`SNOVA_WRAPPER_STACK` that is distinct from the forgotten `rct_vf_ppair` buffer
above:

- Zero files anywhere in `src/` contain `#define SNOVA_WRAPPER_STACK`. Only
  `makefile:142-143` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/makefile#L142`)
  defines `WRAPPER_STACK ?= 1` and passes
  `-DSNOVA_WRAPPER_STACK=$(WRAPPER_STACK)` in `SNOVA_FLAGS`. Consequently, any
  external build or integration that compiles `src/` outside the makefile's
  `SNOVA_FLAGS` evaluates `#if SNOVA_WRAPPER_STACK` as `0` (static mode).
- Within the shipped makefile itself, the `wasm` and `build_wasmapi` targets
  (`makefile:455-490` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/makefile#L455`))
  omit `$(SNOVA_FLAGS)` and therefore build in static mode (those WebAssembly
  targets are single-threaded, without `-pthread`, and expose a synchronous
  API). Passing `WRAPPER_STACK=0` selects static mode explicitly. Upstream PR
  #19 removed only the `rct_vf_ppair` static above and did not change
  `SNOVA_WRAPPER_STACK`.

When `SNOVA_WRAPPER_STACK` is `0` or undefined, `RCT_SCRATCH` expands to
`static` at all `74` `RCT_SCRATCH` use sites across 11 headers, and every
`#if SNOVA_WRAPPER_STACK` wrapper guard places per-call state in unsynchronized
global `.bss`:

- **Key generation**
  (`snova_rect_keygen.h:42-49, 53-58, 195-212, 369-375` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_keygen.h#L42`);
  `snova_rect.h:724-726` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L724`)):
  `T12`, `P22`, `F12`, and `rct_pub_Pmatrix` are global statics. Because each
  call zeroes `P22` (`:47`), writes its trapdoor into `T12` (`:49`), compresses
  `P22` into `pk` (`:369`), and clears `T12` and `F12` (`:374-375`),
  concurrent steady-state key generation (after single-threaded warm-up,
  distinct from the cold-start lazy-init race in [SNOVA-13](/nist/reports/SNOVA-13.html))
  returns `0` with inconsistent `(pk, sk)` pairs and emits `P22 = 0` public
  keys that are signable on fresh messages from `pk` alone with `T12 = 0` (as
  established in [SNOVA-13](/nist/reports/SNOVA-13.html) and directly verified with
  `crypto_sign_open == 0` in `reproduce_snova_12.py`).
- **Signing**
  (`snova_rect_sign.h:525-533` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_sign.h#L525`);
  `rct_sign_cm.h:23, 82, 337` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/platforms/x86_avx2/rct_sign_cm.h#L23`)):
  `rct_sign` expands `sk` into static `skx`, signs using static `RCT_SCRATCH`
  buffers (including `wF12w`, `wF12s`, `wF12sb`, `gauss`, `signature_in_GF`,
  and `sum_t1`), and wipes `skx`. Concurrent signing corrupts signatures or
  exhausts the 255-attempt retry limit.
- **Verification**
  (`snova_rect_api.h:2-4, 32-40` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_api.h#L2`);
  `snova_rect_verify.h:181-190` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_verify.h#L181`);
  `rct_pkx.h:64-68, 73-77, 152-158` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/platforms/generic/rct_pkx.h#L64`)):
  `snova_crypto_sign_open` expands `pk` into the global static `rct_nist_pkx`
  (including `pk_hash`). Unlike the default `WRAPPER_STACK=1` build where
  `pk_hash` stays on the stack and a crafted `pk_C` is required, a concurrent
  call verifying under `pk_A` can overwrite `rct_nist_pkx` completely —
  `pk_hash` included — between another thread's `rct_pk_expand(pk_B)` and
  `rct_verify`, causing unmodified `crypto_sign_open(..., pk_B)` to accept an
  honest signature `(sig_A, m)` under the unrelated honest public key `pk_B`
  with no crafted key. The exported `snova_keygen`, `snova_pk_expand`,
  `snova_sign_digest_skx`, and `snova_verify_digest_pkx` entry points
  (`snova.h:28-44` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova.h#L28`))
  share the same helpers and `RCT_SCRATCH` buffers.

## Evidence

The reproducer checks pinned SHA-256 digests of the full 113-file `src/` tree
and `makefile` across all 36 `Additional_Implementations/{AVX2,GFNI}`
directories (including `snova_config.mk` checks across all twelve Category I
and III AVX2 directories), compiles unmodified
`Additional_Implementations/AVX2/SNOVA_I_K` for all raced key generation,
signing, and verification runs, and verifies both regimes (using a documented
temporary source adaptation only for the repaired `RCT_SCRATCH` control and
the attacker-side public-key-only `T12 = 0` signing constructor). All
race counts below are scheduler-dependent witness occurrences under the test
harness, not failure probabilities.

### Default `SNOVA_WRAPPER_STACK=1` (`rct_vf_ppair` race)

Solving a `384 x 600` `F_2` linear system from `pk_A` alone for the trailing
150 `P22` nibbles on an ephemeral fresh message confirms:

- **Single-threaded baseline:** `crypto_sign_open` accepts an honest signature
  under `pk_A` and rejects the race candidate `(X*, salt*, m*)` (`0`
  acceptances in `500` calls).
- **Concurrent honest-key race (4 threads):** verifying valid signatures under
  `pk_A` concurrently with an independent honest key `pk_B` produces repeated
  honest-signature rejections (`> 0` in `1,500` calls, e.g., `1,340` witnessed
  rejections), while the race candidate is still rejected (`0` in `1,500`).
- **Concurrent crafted-key race (4 threads):** verifying concurrently with
  `pk_C` causes unmodified `crypto_sign_open(..., pk_A)` to accept the keyless
  fresh-message candidate `(X*, salt*, m*)` (`> 0` in `2,000` calls, e.g.,
  `951` witnessed acceptances, every acceptance recovering exact message
  bytes), while a 1-bit-altered message control records `0` acceptances in
  `2,000` calls.
- **Repaired control:** a temporary copy replacing `static` at
  `rct_verify_avx2.h:91` with `RCT_SCRATCH _Alignas(32)` records `0` honest
  verification failures (`1,500 / 1,500` accepted) and `0` race-candidate
  acceptances (`2,000` calls) under the identical 4-thread workload.

### Static mode (`SNOVA_WRAPPER_STACK=0` or undefined)

- **Source, `make -n`, and `nm -S` checks:** `src/` has `0`
  `#define SNOVA_WRAPPER_STACK` occurrences and `74` `RCT_SCRATCH` use sites
  across 11 headers. `make -n build_wasmapi EMCC=emcc FUZZ_LF_OK=0` and
  `make -n wasm EMCC=emcc FUZZ_LF_OK=0` emit `emcc` commands with `0` mentions
  of `SNOVA_WRAPPER_STACK`, while `make -n PQCgenKAT FUZZ_LF_OK=0` passes
  `-DSNOVA_WRAPPER_STACK=1`. On `SNOVA_I_K`, `nm -S` on `snova.o` reports `46`
  `.bss` symbols (`738,548` B) when `SNOVA_WRAPPER_STACK` is undefined or `0`
  — including `T12` (`1,408` B), `P22` (`720` B), `F12` (`6,976` B), `skx`
  (`130,080` B), `rct_nist_pkx` (`96,960` B), `rct_pub_Pmatrix` (`96,176` B),
  `wF12s` (`3,840` B), and `wF12w` (`3,840` B) — versus `11` `.bss` symbols
  (`120,260` B, none of those symbols present) under `SNOVA_WRAPPER_STACK=1`.
- **Live 2-thread steady-state witness (`SNOVA_I_K`, gcc `-O3`, OS `getrandom`,
  after single-threaded warm-up):**
  - **Serial control (`100` keypairs each):** `WRAPPER_STACK=1`,
    `WRAPPER_STACK=0`, and undefined all record `0` inconsistent keypairs and
    `0` `P22 = 0` keys.
  - **`WRAPPER_STACK=1` control (2 threads):** `0` inconsistent keypairs and
    `0` `P22 = 0` keys in `1,000` concurrent keygens, `0` invalid/failed
    signatures in `24` concurrent signs, and `0` wrong-key acceptances
    `ACCEPT(sig_A, pk_B)` in `3,000` concurrent verifications.
  - **`WRAPPER_STACK=0` and undefined (2 threads):** both modes witness
    inconsistent keypairs and `P22 = 0` public keys (e.g., `954` inconsistent /
    `166` `P22 = 0` for `ws0` and `983` / `160` for `undef` in `1,000`
    keygens), invalid concurrent signatures (e.g., `17` invalid + `7` retry
    errors for `ws0` and `14` invalid + `10` retry errors for `undef` in `24`
    signs), and honest wrong-key acceptances `ACCEPT(sig_A, pk_B)` with exact
    message recovery and no crafted key (e.g., `248` and `405` witnessed
    acceptances in `3,000` calls). For each captured raced `P22 = 0` public key
    (`pk[0..15]` nonzero, `P22` bytes all zero) generated by unmodified `ws0`
    and `undef`, an attacker-side helper built with a documented temporary
    source adaptation (`expand_T12` replaced by zeroing `skx->T12` in a
    temporary copy of `snova_rect_sign.h`) constructs a `T12 = 0` signature on
    an ephemeral fresh message from `pk` alone (cf. [SNOVA-13](/nist/reports/SNOVA-13.html)),
    and unmodified `WRAPPER_STACK=1` `crypto_sign_open` accepts it (`rc == 0`)
    with exact message recovery (while rejecting under an independent honest
    public key and on a 1-bit-altered message). Unstaggered 2-thread
    runs on both `SNOVA_I_K` and `SNOVA_V_K` similarly witnessed inconsistent
    keypairs, `P22 = 0` keys, and `ACCEPT(sig_A, pk_B)` under
    `WRAPPER_STACK=0`, with `0` on every count under `WRAPPER_STACK=1`.

## Classification and limits

Medium / Confirmed / Implementation: NIST's C API notes do not mandate thread
safety and single-threaded EUF-CMA execution is unaffected, so this is not a
single-threaded EUF-CMA break. Under the default native `SNOVA_WRAPPER_STACK=1`
build specifically structured to place verifier state on the stack, a single
forgotten `RCT_SCRATCH` qualifier on `rct_vf_ppair` causes concurrent multi-key
verification both to reject valid signatures and to accept keyless
fresh-message candidates when an untrusted crafted key is verified concurrently
in the same process. When compiled with `SNOVA_WRAPPER_STACK=0` or undefined,
the shared `.bss` state expands the same race class to steady-state keygen
(`P22 = 0` keys), signing corruption, and wrong-key acceptance of honest
signatures with no crafted key.

Scope limits for the static-mode extension: the native `make` default
(`WRAPPER_STACK=1`) is safe against the `T12`/`P22`/`F12`/`skx`/`rct_nist_pkx`
extension; the shipped `wasm` and `build_wasmapi` targets that omit
`$(SNOVA_FLAGS)` are single-threaded and were verified via `make -n` rather
than run under Emscripten; `Additional_Implementations/GFNI` was checked by
`src/` and `makefile` byte-identity rather than executed with `GFNI=1`; and
`Reference_Implementation`, `Optimized_Implementation`, and
`Additional_Implementations/generic` do not use `SNOVA_WRAPPER_STACK`.

Remediation: qualify `rct_vf_ppair` at `rct_verify_avx2.h:91` with
`RCT_SCRATCH _Alignas(32)` and apply `RCT_SCRATCH` consistently to the scratch
arrays in `rct_verify_scalar.h`, `rct_verify_tile4.h`, and the odd-`q` AVX2
headers; default `SNOVA_WRAPPER_STACK` to `1` inside
`src/snova_core/snova_rect.h` (`#ifndef SNOVA_WRAPPER_STACK` /
`#define SNOVA_WRAPPER_STACK 1`), pass `-DSNOVA_WRAPPER_STACK=1` in the `wasm`
and `build_wasmapi` targets, and remove static mode (or reject static mode in
threaded builds and pass caller-owned contexts).

## Reproduction

```sh
python3 SNOVA/reproduce_snova_12.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-12
```
