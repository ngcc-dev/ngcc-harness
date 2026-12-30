# SNOVA-8 — Low: clang compiles constant-time pivot masks into branches on secret data

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Clang/LLVM builds of Optimized and portable or WebAssembly AVX2/GFNI backends, all 18 parameter sets (GCC and x86 AVX2 SIMD unaffected)
Discovery: Moderate
Exploitation: Disassembly and Valgrind taint witness of secret-dependent pivot branches in Clang builds of Optimized and portable AVX2/GFNI signers; no timing measurement or key recovery
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; `Additional_Implementations/{AVX2,GFNI}` portable-backend extension (`ARCH=ref`, `ARCH=portable_opt`, and `wasm32`/`aarch64`/`ppc64le` observations) by Bhabani Sankar Das (@007bsd), with AI assistance
Date: 2026-12-19

Extended on 19 December 2026 following Bhabani Sankar Das's report confirming
that the same clang pivot-mask code-generation defect also breaks the portable
backends (`ARCH=ref` and `ARCH=portable_opt`) of all 36
`Additional_Implementations/AVX2` and `GFNI` directories — even though those
backends use the textbook `(0u - v) >> 31` bit-mask idiom — and fails the
tree's own zero-suppression Valgrind constant-time gate `test/ct_test.c`.

## Defect

Specification §5.4 (p. 53) states that the optimized implementation is constant
time apart from rejection sampling, and [SNOVA-5](/nist/reports/SNOVA-5.html) covers the
reference signer. Both submitted constant-time signing cores, however, emit a
secret-dependent conditional jump in Gaussian elimination when compiled with
clang:

1. **`Optimized_Implementation` (18 directories):**
   The optimized signer builds its pivot mask from `ct_is_not_zero`, which is
   `return val != 0;`
   (`snova_opt_16.c:69-72`,
   used at
   `snova_opt_16.c:1184-1189`;
   `snova_opt_16_5.c:1206-1211` for `l = 5`). clang 21 turns the mask into a
   conditional jump that skips the row addition (`test %r15b,%r15b; jne`).
   The gcc 15.2 builds tested emit a branch-free mask.
2. **`Additional_Implementations/AVX2` and `GFNI` portable backends (36 directories):**
   `README.md:3-6`
   documents *"C11 compiler (gcc/clang)"* and instructs users on every
   non-AVX2 platform to build with `ARCH=ref` (or `ARCH=portable_opt`). Because
   `RCT_USE_SIMD` and `RCT_SIGN_JOG` are enabled only when `__AVX2__` is
   defined
   (`snova_rect.h:146-170`),
   `ARCH=ref`, `ARCH=portable_opt`, and the shipped LLVM/`emcc` `wasm` and
   `build_wasmapi` targets
   (`makefile:410-490`,
   exporting `signWithSkx` in
   `wasmapi.c:39`)
   all compile the scalar elimination loop in `rct_sign_gauss_q16`
   (`rct_sign_gfni.h:87-91`):
   ```c
   for (int j = i + 1; j < RCT_OLR; ++j) {
       uint32_t need = (1u - ct_gf_nz((uint32_t)gauss[i][i])) & ct_gf_nz((uint32_t)gauss[j][i]);
       gf_t m = (gf_t)(0u - need);
       for (int k = i; k < RCT_W; ++k) gauss[i][k] = gf_add(gauss[i][k], (gf_t)(gauss[j][k] & m));
   }
   ```
   where `ct_gf_nz(v)` is `(0u - v) >> 31`
   (`snova_rect.h:124`).
   Despite this bit-mask construction and the tree's own zero-suppression
   constant-time gate
   (`test/ct_test.c`
   and intentionally empty
   `test/ct/ct.supp`),
   clang 21 optimizes `need` into a conditional jump (`setne; and; cmp $1; jne`)
   that skips the row addition whenever `need == 0`. (The odd-`q` elimination
   helpers in
   `rct_sign_oddq.h:57,134`
   use the identical `ct_gf_nz` expression.)

## Evidence

The reproducer pins all 18 `Optimized_Implementation` directories and all 36
`Additional_Implementations/{AVX2,GFNI}` directories, builds unmodified sources
with host clang 21 and gcc 15.2, disassembles the reported instruction with
`objdump`, and runs Valgrind Memcheck taint tracking:

- **`Optimized_Implementation` (`SNOVA_I_K` and `SNOVA_V_S`):**
  - clang 21 `-O3`, `SNOVA_I_K`: a conditional jump on undefined data at
    `snova_opt_16.c:1185` (`test %r15b,%r15b; jne`), exactly `4,560` times per
    signing attempt (one per row pair), unchanged when only the 32-byte private
    seed is tainted (`22,810` total reports across 5 attempts / 4 signatures).
    clang `-Os` branches at line 1187 inside the row loop; `SNOVA_V_S` branches
    at `snova_opt_16_5.c:1207` (`11,175` per attempt).
  - Controls: gcc `-O3` builds of the same sources report nothing at the pivot
    (only the intended retry outcome, with the same attempt counts); an
    untainted clang run reports `0` errors. Enabling the commented-out bitwise
    body of `ct_is_not_zero` yields the same branch under clang.
- **`Additional_Implementations/AVX2` (`SNOVA_I_K`, authors' `test/ct_test.c` with 2 iterations = 4 signatures):**
  - clang 21 `-O3` with `ARCH=ref` and `ARCH=portable_opt`: both fail
    `test/ct_test.c` with exactly `18,240` `UninitCondition` reports = `4,560`
    per signature (`9,120` in the 2 NIST API `snova_crypto_sign` calls plus
    `9,120` in the 2 public-salt `snova_sign_digest_skx` calls, confirming the
    branch depends on the secret key alone), all in `rct_sign_gauss_q16`
    inlined into `rct_sign_expanded` (`snova_rect_sign.h:420`), where `objdump`
    confirms `setne %r11b; and %al,%r11b; cmp $0x1,%r11b; jne`.
  - Controls: gcc 15.2 `-O3` on `ARCH=ref` and `ARCH=portable_opt` reports `0`
    errors; clang 21 `-O3` on `ARCH=x86_avx2` (`GFNI=0`, SIMD vector masks)
    reports `0` errors; and adding a value barrier `__asm__("" : "+r"(need));`
    before `gf_t m = (gf_t)(0u - need);` in `rct_sign_gfni.h` reduces clang 21
    `ARCH=ref` from `18,240` errors to `0` (`functional bad=0`).
- **Additional architectures reported by Bhabani Sankar Das (not executed by this x86-64 reproducer):**
  the same clang 21 scalar pivot branch was also observed on `SNOVA_V_S`
  (`44,700` = `4 * 11,175` Memcheck reports), on `aarch64` (`b.eq`) and
  `ppc64le` (`bne cr5`) via `qemu` trace differentials, and in `wasm32`
  assembly (`br_if 0`) under clang 21 `--target=wasm32 -O3 -msimd128`
  (`emcc` was not run).

## Classification and limits

Low / Confirmed / Side-channel: a secret-dependent branch in compiled code with
no measured timing channel and a local repair.

- Native submitted Makefiles default to `CC = gcc` (`CC ?= gcc` in the
  `AVX2`/`GFNI` tree), and x86-64 `ARCH=x86_avx2` SIMD builds are unaffected
  under both gcc and clang.
- **Upstream status:** upstream `SNOVA` `main` (`bad3360841`) removed the
  Round 3 AVX2/GFNI `rct` core (archived at `9b3455c58f`), while the frozen
  NIST On-Ramp Round 3 submission remains affected in both
  `Optimized_Implementation` and `Additional_Implementations/{AVX2,GFNI}`.

Place a compiler value barrier (such as `__asm__("" : "+r"(mask))` or
`__asm__("" : "+r"(need))` / inside `ct_gf_nz`) before computing the row mask,
verify the compiled assembly, and include clang `ARCH=ref`, `ARCH=portable_opt`,
and WebAssembly builds in the `ct_test` matrix.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_8.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-8
```
