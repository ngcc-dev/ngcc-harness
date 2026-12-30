# UOV-6 — Medium: x86-64 Clang signing timing channel and ppc64le GCC secret-pivot branches in portable field arithmetic

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference/amd64 (12 each), x86-64 Clang -O2/-O3 signing; Reference-only ppc64le GCC -O3 Ip/III/V (external Ip/III)
Discovery: Moderate
Exploitation: Replicated one-attempt x86-64 Clang -O3 signing timing channel on Reference Ip/Is with direct-control contrasts; external ppc64le GCC -O3 branch/QEMU witness; no key recovery
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; measured Clang signing timing channel and ppc64le GCC gf256_inv branch finding by Bhabani Sankar Das (@007bsd), with AI assistance
Date: 2026-12-30

## Defect

Two branch-free 0/1-mask sites in the shared field headers are lowered into
secret-dependent conditional branches by particular compiler/target
combinations:

1. **Scalar-by-vector multiplication under x86-64 Clang `-O2`/`-O3`.**
   `gf256v_mul_u32` / `gf16v_mul_u32` and their amd64 `u64` forms use products
   such as `r32 ^= a32 * ((b32 >> k) & 1)` in
   `gf16.h`
   and `gf16_u64.h`.
   Clang emits conditional jumps on bits of the multiplier `b`; during signing
   `b` can be a secret vinegar or elimination multiplier (`ov.c:138,141,146,156`).
   The 12 Reference and 12 amd64 directories share the relevant sources, but
   runtime object/taint coverage is representative rather than a full matrix.
2. **`gf256_inv` under ppc64le GCC `-O3`.** The extended-GCD inversion in
   `gf16.h:117-148`
   is called on secret Gaussian-elimination pivots at
   `blas_matrix_ref.c:228`.
   External GCC 15.2 evidence shows `cmpwi; beq` branches on `g0` and `swap`.
   The nine GF(256) Ip/III/V classic/pkc/pkc_skc Reference variants are
   source-derived ppc64le scope; amd64 preprocesses a distinct `_BLAS_UINT64_`
   translation unit from Reference `_BLAS_UINT32_` and was not built on
   ppc64le. External execution covers Ip/III only; V and `-O2` were not
   demonstrated. GF(16) Is calls `gf16_inv` instead and is outside this
   particular defect, not universally unaffected on every compiler.

The Reference/amd64 Makefiles use `CC ?= clang`, which does not override GNU
make's built-in `CC = cc`; they therefore do not force Clang. The actual
compiler is whatever `cc` resolves to on the host. The reviewed x86-64 controls
used GCC, while the Clang results below used explicit Clang builds. No universal
compiler choice is inferred for x86-64, AArch64, or ppc64le from the Makefile or
architecture alone. The NEON Makefile separately sets `CC = clang`.

## Evidence

### Local object-code and Valgrind witnesses

[`reproduce_uov_6.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/UOV/reproduce_uov_6.py) pins the cited sources across the
Reference/amd64 inventory and executes representative builds, not every cell:

- Reference Ip/Is Clang `-O2`/`-O3` object scans find single-bit conditional
  jumps in field multiplication; the tested GCC `-O2`/`-O3` and Clang `-O1`
  controls do not. Reference Ip, Is, and amd64 Ip Clang taint runs attribute
  the jumps to secret multipliers; untainted and tested GCC/AVX2 controls show
  only the known [UOV-1](/nist/reports/UOV-1.html) retry branch where applicable.
- A separate x86-64 GCC `-O3` scan covers all 18 GF(256) Reference/amd64
  directories and finds zero conditional branches attributed to `gf256_inv`.
  This is a tested-control result, not a universal GCC exclusion for other
  targets or optimization levels.

### External ppc64le evidence — not locally executed in the final run

Bhabani Sankar Das (`@007bsd`, `ngcc-harness#538`) reports:

- GCC 15.2 `-O3` static Ip disassembly with 15 conditional branches attributed
  to `gf256_inv`: one at `gf16.h:129`, one at `:139`, 12 at `:140`, and one at
  `:144`.
- Four-seed QEMU differential sequences: Ip `4/4` distinct (18,401 blocks each)
  and III `4/4` (50,749 blocks each), versus `1/4` for the reported Is and
  x86-64 controls. V was not built, `-O2` was not demonstrated, and no hardware
  ppc64le timing measurement was supplied.

The final local run recorded `PASS_WITH_SKIP` because the optional ppc64le
cross-compiler was unavailable. When installed, the script checks only `-O3`
Reference Ip/III/V, amd64 Ip, Is, and a local-analogue control. The external PR #70
cell results are not independently authenticated by this run.

### Final local measured signing channel

The final counter-review run used Reference Ip (`N = 5,000`) and Is
(`N = 7,000`), two seeds, sequential execution on one pinned CPU, and a local
`fips202.c` SHAKE shim—not the default OpenSSL backend—to select one-attempt
`AUX1` calls. Every warm-up and measured signing return was checked after `t1`;
no verifier ran in a timed region. Statistics were finite with at least 100
samples per class. The acceptance rule requires both `|t| > 4.5` and the direct
contrast `abs(t_T or PC) - max(abs(t_NC1), abs(t_NC2)) > 2.0` for each seed.

| Set / seed | T (`t_crop95`) | T direct contrast | NC1 | NC2 | PC | PC direct contrast |
|---|---:|---:|---:|---:|---:|---:|
| Ip / `0x55A6E001` | -87.49 | 85.58 | +0.35 | +1.91 | -9.14 | 7.23 |
| Ip / `0x55A6E002` | -84.51 | 83.90 | +0.61 | +0.13 | -9.58 | 8.97 |
| Is / `0x55A6E001` | -113.16 | 111.90 | -0.82 | +1.26 | -15.12 | 13.86 |
| Is / `0x55A6E002` | -116.27 | 115.62 | +0.25 | -0.65 | -11.62 | 10.97 |

`T` is Clang `-O3`, `NC1` is GCC `-O3`, `NC2` is Clang `-O3` with a hand-written
local PR #70-style barrier analogue, and `PC` is NC1 plus calibrated secret-bit
work. All 32 script checks passed. Separate detached `crypto_sign_signature` /
`crypto_sign_verify` mode produced identical T/NC1/NC2 signature SHA-256 values
for each set (Ip `e4c8d0f7c49476db…`, Is `b379aea71948a023…`), accepted the
untampered signatures, and rejected one-bit tampering with `-1`.

The timing shift is **consistent with** a branch-predictor-learning hypothesis
for repeated fixed vinegar material, but the experiment does not isolate that
cause from layout, arithmetic, cache, or other microarchitectural effects.

## Classification and limits

Medium / Confirmed / Side-channel because a replicated measured signing timing
channel is present on Reference Ip and Is under x86-64 Clang `-O3`, with no key
or vinegar recovery. The external ppc64le branch witness alone would be Low; it
does not increase the measured-channel rating.

Only Reference Ip/Is were timed. III, V, compressed formats, GFNI, NEON, key
generation, and hardware ppc64le timing were not confirmed. Earlier key-generation
measurements did not meet the replication threshold. Other directories and
compiler/target cells are source-derived or explicitly external as stated above;
they are not universal affected/unaffected certifications.

## Proposed fixes

Use compiler value barriers on the 0/1 masks and recheck object code for each
compiler/target. The script's **hand-written local PR #70-style analogue**
preserves `gf256_inv` on all 256 inputs and eliminates the targeted local object
branches and timing contrast. It is not represented as the authenticated
upstream PR #70/merge diff. External reports attribute similar `gf_bit_mask_u32`
barriers to upstream `pqov` PR #70, but that upstream revision was not evaluated
as a revised submission here.

## Reproduction

```sh
python3 UOV/reproduce_uov_6.py
```

Requires Python 3, GCC, host Clang, objdump, Valgrind/memcheck headers, OpenSSL
development files, and x86-64 Linux single-CPU affinity pinning. Optional AVX2
and ppc64le cross-checks are reported explicitly as SKIP when unavailable;
mandatory timing/prerequisite failure returns `77` SKIP.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py UOV-6
```
