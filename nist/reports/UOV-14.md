# UOV-14 — Informational: Off-by-one signing retry discard at ctr=255, dead gf256v_squ_u64 truncation, and §5.2/§5.3 AES-backend mismatches

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: All 60 submitted C directories (ov.c:24,124-126,171-173,240-243,263-266, ov.h:140, sign.c:74,91, utils_prng.c:115-145) and all 48 Optimized_Implementation directories (gf16_u64.h:144-159), plus UOV-spec.pdf §3.2.3 Figure 2 (p. 16), §5.2 (p. 31), and §5.3 (pp. 33–34)
Discovery: Trivial
Exploitation: None through normal honest NIST API execution: forcing 255 singular attempts via linker --wrap on unmodified Reference_Implementation/{Ip,Is} confirms that a valid solution solved on ctr = 255 (256th attempt) is discarded with return -1 while sign.c unconditionally overwrites siglen = OV_SIGNATUREBYTES (honest probability ~2^-998 on Is and ~2^-2039 on Ip/III/V); gf256v_squ_u64 unconditionally zeroes its upper 4 bytes (0x00000000 across 255/256 nonzero byte values) but has 0 callers across all 60 directories; §5.2 OpenSSL AES-128 prose, §5.3 Cortex-A72 Neon bitsliced AES (`neon_aesffs.h` absent), and `_SAVE_MEMORY_` (`ov_publicmap_pkc` undefined) are documentation/dead-config mismatches with no forgery or secret leakage
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

Source audit and clean-checkout runtime checks across all 60 submitted UOV C
directories and [UOV-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf) confirm four low-impact
implementation and documentation defects that do not affect normal honest NIST
API operation: an off-by-one retry termination check in `ov.c` that discards a
valid solution found on attempt `ctr = 255` while `sign.c` still reports a
full signature length on error, a 32-bit accumulator truncation bug in dead
helper `gf256v_squ_u64`, two §5.2/§5.3 AES-backend documentation-vs-code
mismatches (including an omitted `neon_aesffs.h` header), and an undefined
`ov_publicmap_pkc` symbol behind `_SAVE_MEMORY_`.

## Defects

All 60 submitted C directories (`Reference_Implementation` and
`Optimized_Implementation/{amd64,avx2,gfni,neon}` × 12 instances) share
byte-identical
`ov.c` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov.c#L123-L173`)
(`SHA-256` `863e59ecf3838fa8643c3a65e0bfa8cb86eeefaec7a31f1260767b2a7444affc`),
`ov.h` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov.h#L139-L140`)
(`SHA-256` `7c2f08872257239583ecad2c782a9ef9c838578aa945ae3794f08ceea12ca317`),
`sign.c` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/sign.c#L74`)
(`SHA-256` `a17c11cb832d875a050fad444387ce486a5c2b354c54ea7fe687515e0d7ebc5e`),
and
`utils_prng.c` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/utils_prng.c#L115-L145`)
(`SHA-256` `05cbee9e7c6393a56bd5a0fe2109223d2e14844fabe746c4986cc9e9478f6e01`),
and all 48 `Optimized_Implementation` directories share byte-identical
`gf16_u64.h` (`UOV/submission/UOV-R3/Optimized_Implementation/amd64/Ip/gf16_u64.h#L144-L159`)
(`SHA-256` `adb0b12e64bbbc3174266a3266dd0cbd2c790926cd3c1a94cb61cf42bb08d0c6`):

1. **Off-by-one retry discard at `ctr = 255` and unconditional `siglen` write
   (`ov.c:24,124-126,171-173` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov.c#L123-L173`),
   `sign.c:74,91` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/sign.c#L74`)).**
   Specification Figure 2 (p. 16) loops `for ctr = 0 upto 255` (256 usable
   attempts) and returns `σ` whenever `L` is invertible. In `ov_sign_core`,
   `MAX_ATTEMPT_VINEGAR` is `256` (`ov.c:24`), `n_attempt++` executes *before*
   solving (`ov.c:124-126`), and after `break;` line 171 checks
   `if ( MAX_ATTEMPT_VINEGAR <= n_attempt ) { return -1; }`. On the 256th
   iteration (`ctr = 255`), `n_attempt` reaches `256` before Gaussian
   elimination; even when Gaussian elimination succeeds and full
   back-substitution computes a valid oil vector `x_o1`, line 171 evaluates
   `256 <= 256`, discards the valid solution without writing `signature`, and
   returns `-1`. Only 255 attempts (`ctr <= 254`) can ever produce a
   signature. Moreover, `crypto_sign_signature` (`sign.c:74`) unconditionally
   writes `siglen[0] = OV_SIGNATUREBYTES;` (and `crypto_sign`, `sign.c:91`,
   unconditionally writes `smlen[0] = mlen + OV_SIGNATUREBYTES;`) even when
   `r == -1`, reporting a full signature length over unmodified caller buffer
   contents; the same unconditional `siglen`/`smlen` write is also reached
   through the fail-closed `pkc_skc` `ov_malloc` failure path returning `-1`
   in `ov_expand_and_sign`
   (`ov.c:240-243` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov.c#L240-L243`)).
2. **Dead `gf256v_squ_u64` 32-bit truncation
   (`gf16_u64.h:144-159` (`UOV/submission/UOV-R3/Optimized_Implementation/amd64/Ip/gf16_u64.h#L144-L159`)).**
   In all 48 `Optimized_Implementation` directories, `gf256v_squ_u64(uint64_t a)`
   declares its accumulator as `uint32_t r64 = a & 0x0101010101010101ULL;`
   (line 146) instead of `uint64_t r64`, silently truncating all XOR updates to
   32 bits and returning `0x00000000` in the upper 4 bytes for every input.
   However, `gf256v_squ_u64` has `0` callers across all 60 directories (dead
   code).
3. **§5.2 and §5.3 AES-backend prose-vs-code mismatches
   (`utils_prng.c:115-145` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/utils_prng.c#L115-L145`),
   `UOV-spec.pdf` §5.2 p. 31 & §5.3 pp. 33–34).**
   - Section 5.2 (p. 31) states that the implementation calls OpenSSL for
     standard `shake256` and `aes128`. Across all 60 parameter directories,
     `utils_prng.c` contains `0` OpenSSL AES calls (`_UTILS_OPENSSL_` is used
     only for `SHAKE256` in `utils_hash.c` and `RAND_bytes` in
     `utils_randombytes.c`; `Expand_P` uses bundled `aes128_4r_ffs.c` in
     Reference/`amd64`, `x86aesni.c` in `avx2`/`gfni`, and `aes_neonaes.c` in
     `neon`).
   - Section 5.3 (pp. 33–34) describes porting 32-bit bitsliced AES to Arm Neon
     for platforms without AES instructions (Cortex-A72 / Raspberry Pi 4B,
     benchmarked in Tables 9–10), and `utils_prng.c:115-145` guards that path
     under `#elif defined(_UTILS_NEONBSAES_)` with `#include "neon_aesffs.h"`.
     Yet `neon_aesffs.h` and `neon_aesffs.c` are completely omitted from the
     submission package, and all 12 `Optimized_Implementation/neon/*/config.h`
     files hardcode `#define _UTILS_NEONAES_`.
4. **Undefined `ov_publicmap_pkc` under `_SAVE_MEMORY_`
   (`ov.h:140` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov.h#L140`),
   `ov.c:263-266` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov.c#L263-L266`)).**
   All 60 directories declare `ov_publicmap_pkc` in `ov.h:140` and invoke it in
   `ov_expand_and_verify` under `#ifdef _SAVE_MEMORY_` (`ov.c:263-266`), with
   `0` definitions anywhere in the submission.

## Evidence

`UOV/reproduce_uov_14.py` pins `UOV-spec.pdf` (`pdftotext` anchors on physical
pages 16, 31, and 33–34) and all 60/48 source hashes, then runs live C
witnesses and build probes strictly inside a temporary directory:

- **Live `-Wl,--wrap` retry witness on unmodified `Reference_Implementation/{Ip,Is}`**
  (wrapping `gf256mat_gaussian_elim` / `gf16mat_gaussian_elim` and
  `*_back_substitute`):
  - *`ctr = 254` succeeds (`0..253` forced singular):* `crypto_sign_signature`
    returns `0`, `ge_calls = 255`, `real_ge_ret = 1`, `bs_calls = 1`,
    `siglen = 135` (`Ip`) / `96` (`Is`), and unmodified `crypto_sign_verify`
    returns `0`.
  - *`ctr = 255` succeeds (`0..254` forced singular):* runs `ge_calls = 256`,
    solves the linear system (`real_ge_ret = 1`, `bs_calls = 1`), discards the
    solution with `crypto_sign_signature == -1` and `sig` caller prefill
    intact (`crypto_sign_verify == -1`), yet still overwrites
    `siglen = 135` (`Ip`) / `96` (`Is`) (clobbering sentinel `0xdeadbeef`),
    and `crypto_sign` similarly returns `-1` while setting
    `smlen = mlen + OV_SIGNATUREBYTES`.
  - *Repaired temporary control (`unsigned solved = 0;` in `ov.c`, conditional
    `siglen`/`smlen` in `sign.c`):* accepts `ctr = 255` (`r_sig = 0`,
    `ge_calls = 256`, `bs_calls = 1`, unmodified `crypto_sign_verify == 0`) on
    both `Ip` and `Is`, and writes `siglen = 0` / `smlen = 0` when all 256
    attempts fail.
- **Live C unit test of `gf256v_squ_u64` (`Optimized_Implementation/amd64/Ip/gf16_u64.h`):**
  on `0x0203040506070809`, returns `0x0000000014154041` instead of
  `0x0405101114154041`; across all 256 byte values replicated in 8 lanes
  (`v * 0x0101010101010101`), `256/256` lower 4 bytes match exact `GF(256)`
  squaring while `256/256` upper 4 bytes are `0x00000000` (`255/256` nonzero
  values wrong). Changing `uint32_t r64` to `uint64_t r64` in a temporary copy
  fixes all `256/256` lanes (`0x0405101114154041`). Source census confirms `48`
  definitions and `0` callers across all 60 directories.
- **Source audit and compiler/linker probes:** `0` OpenSSL AES calls in
  `utils_prng.c` (or any of the 60 parameter directories); `0` `neon_aesffs*`
  files in the package with all `12/12` `neon/*/config.h` hardcoding
  `_UTILS_NEONAES_` (`gcc -fsyntax-only -D_UTILS_NEONBSAES_` fails with
  `neon_aesffs.h: No such file or directory`); and `60` declarations + `60`
  calls + `0` definitions of `ov_publicmap_pkc` (`gcc -D_SAVE_MEMORY_` on
  `Reference_Implementation/Ip_pkc` fails at link time with
  `undefined reference to 'pqov_uov_Ip_pkc_ref_ov_publicmap_pkc'`).

## Classification and limits

Informational / Confirmed / Implementation under classification policy. Under
honest signing, triggering attempt `ctr = 255` requires 255 consecutive
singular matrices, which has negligible probability `~2^-997.7` on `uov-Is`
(`p_sing ≈ 0.06641`) and `~2^-2038.6` on `uov-Ip`/`III`/`V`
(`p_sing ≈ 0.003922`); `gf256v_squ_u64` is uncalled dead code; and the AES
backend and `_SAVE_MEMORY_` discrepancies do not affect any shipped default
build or KAT. No forgery, verification failure, or secret leakage occurs.

## Remediation

Track success explicitly (`unsigned solved = 0;`) before `break;` in
`ov_sign_core` (`ov.c:123-173`) and guard `siglen`/`smlen` writes in
`sign.c:74,91` on `r == 0`; change `uint32_t r64` to `uint64_t r64` in
`gf16_u64.h:146` (or remove unused `gf256v_squ_u64`); align §5.2/§5.3 prose
with the shipped AES backends (or ship `neon_aesffs.{h,c}` for non-AES-CE
Armv8-A targets); and either define or remove `ov_publicmap_pkc` and its
`_SAVE_MEMORY_` branch.

## Reproduction

```sh
python3 UOV/reproduce_uov_14.py
```

Requires Python 3, `gcc`, OpenSSL development headers (`-lcrypto`), a linker
supporting `--wrap`, and `pdftotext` (exits `77` SKIP if prerequisites are
absent). Builds strictly inside a temporary directory and modifies no
submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py UOV-14
```
