# UOV-6 — Medium: clang compiles reference field multiplication into secret branches with a measured signing timing channel

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference and amd64 trees, all parameter sets, when built with clang at -O2 or -O3 (clang 21 tested; Ip and Is run for taint and signing timing); gcc builds, clang -O1, clang with pqov PR #70 value barriers, and the AVX2 tree are not affected
Discovery: Moderate
Exploitation: Compiled-code, Valgrind taint, and measured one-attempt signing timing channel (Ip and Is under clang -O3, excluding UOV-1 retries); key generation unconfirmed and no key recovery
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; measured signing timing channel by Bhabani Sankar Das (@007bsd), with AI assistance
Date: 2026-12-16

## Defect

`gf256v_mul_u32` and `gf16v_mul_u32` are branch-free C of the form
`r32 ^= a32 * ((b32 >> k) & 1)`
(`gf16.h:255-285` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/gf16.h#L255`),
`gf16.h:187-197` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/gf16.h#L187`); the amd64
tree's `gf16_u64.h` forms are the same). clang 21 at `-O2` and `-O3` compiles
them into conditional jumps on single bits of the multiplier `b`: bits 0 to 6
of a GF(256) multiplier and 0 to 2 of a GF(16) one, the top bit going through
a vector multiply. During signing `b` is a vinegar element or an elimination
multiplier (`ov.c:138, 141, 146, 156`), both secret.

The submitted Makefiles write `CC ?= clang`, which does not override GNU
make's built-in `CC = cc`, so whether clang is used depends on the system's
`cc` (plain `make` on Linux uses `gcc`, whereas `make CC=clang` or systems
whose `cc` is clang, such as macOS, select clang). The NEON Makefile sets
`CC = clang` unconditionally.

## Evidence

### Disassembly and Valgrind taint tracking

- **Object code (`blas_matrix_ref.c`, `Ip` and `Is`):** clang `-O2`/`-O3` emits
  28 single-bit `test`+`je`/`jne` pairs inside `gf256v_mul_u32` on `Ip` (12
  inside `gf16v_mul_u32` on `Is`); gcc `-O2`/`-O3` and clang `-O1` emit none.
- **Valgrind Memcheck taint (one `Ip` signature, clang `-O3`):** 84 contexts in
  the multiplication, 63 of them with a secret multiplier (`ov.c:138, 141, 146`).
  They remain when only the 32-byte secret seed is tainted. `Is` and the amd64
  tree behave the same way.
- **Taint controls:** gcc `-O2`/`-O3`, clang `-O1`, and the AVX2 tree under
  clang report only the known retry branch ([UOV-1](/nist/reports/UOV-1.html)), with the same
  number of attempts.

### Measured one-attempt signing timing channel

A dudect-style fixed-vs-random timing measurement through the public
`crypto_sign_signature` API (with a driver-owned RNG and a local SHAKE shim
over the submission's `fips202.c` counting `EVP_MD_CTX_copy` / `hash_ctx_copy`
so that `AUX1` compares **one-attempt signatures only**, excluding
[UOV-1](/nist/reports/UOV-1.html) retries) confirms a replicated timing shift on Reference `Ip`
and `Is` under `clang -O3`:

- **AMD EPYC-Milan (`clang 21.1.8 -O3`, `rdtsc`/`lfence`, strictly sequential
  execution on one pinned CPU via `os.sched_setaffinity`, pooled top-5% crop):**
  - Reproducer (`N = 5,000` calls on `Ip`, `N = 7,000` calls on `Is` × 2
    independent seeds `0x55A6E001` / `0x55A6E002`, fresh key per run, all 16
    runs serialized on one pinned core):
    - `Ip` (`T`, `clang -O3`): **-7.92% / -7.96%** (`t_crop95 = -100.5 / -101.1`);
      longer runs observed **-7.9%** (`t = -195.6 / -137.7`).
    - `Is` (`T`, `clang -O3`): **-12.83% / -13.25%** (`t_crop95 = -133.4 / -140.1`);
      longer runs observed **-13.0%** (`t = -282.8 / -177.7`).
    - `NC1` (`gcc 15.2.0 -O3`): `Ip t = -0.28 / +0.78`, `Is t = -0.83 / +0.55`
      (every `|t| < 0.9`).
    - `NC2` (`clang 21.1.8 -O3` with `pqov` PR #70-style value barriers in
      `gf16.h`/`blas_u32.h`, `0` single-bit jumps in `gf16.h`): `Ip t = -0.11 /
      +0.28`, `Is t = +0.65 / +0.28` (every `|t| < 0.7`).
    - `PC` (`NC1` + calibrated secret-bit spin work, `K = 5,000` on `Ip` and
      `Is`, ~0.6% on `Ip` and ~1.2% on `Is`): `Ip t = -23.9 / -21.9`,
      `Is t = -19.5 / -18.4`.
- **Intel Xeon E3-1505M v6 (Kaby Lake, `clang 21.1.8 -O3`, `N = 100,000`):**
  - `Ip`: **-0.7%** (`-10.4k` cycles, `t = -46.0 / -62.6`; independent `-Wl,--wrap`
    re-derivation on another core: **-0.85% to -0.97%**, `t = -20.5 / -18.5`).
  - `Is`: **-1.1% to -1.2%** (`-5.9k` to `-6.4k` cycles, `t = -25.4 / -42.9`;
    independent re-derivation: **-1.05% to -1.18%**, `t = -19.4 / -17.4`).
  - `NC1` (`gcc -O3`), `NC2` (`clang -O3` + `pqov` PR #70 value barriers), and
    an A/A test on the leaky clang binary all remained clean (`|t| <= 1.3`
    primary, `<= 2.3` independent), while calibrated positive controls passed
    (`|t| = 11.5–46.9`).

Fixed-vinegar calls run measurably faster under `clang -O3` because the branch
predictor learns the repeated secret multiplier-bit branch sequence across calls
but cannot predict fresh vinegar vectors; removing the branches (`gcc -O3` or
value barriers) eliminates the shift.

## Classification and limits

Medium / Confirmed / Side-channel (upgraded from `Low` on 2026-12-16 under the
measured-channel row of the constant-time ladder: a replicated, strong
measured signing timing channel on both `GF(256)` (`Ip`) and `GF(16)` (`Is`)
with no key recovery and a local repair).

Limits:

- **Key generation unconfirmed:** fixed-vs-random `sk_seed` key generation
  measurements on Kaby Lake did not meet the two-run replicate threshold (`Ip
  |t| <= 1.4`; `Is t = -3.5 / -8.1`, while controls passed).
- **Build-system scope:** on Linux, plain `make` defaults to GNU make's
  `CC = cc` (`gcc`, unaffected); affected builds are explicit `make CC=clang`
  or hosts where `cc` is clang (such as macOS).
- **Fixed-vs-fixed contrast and recovery:** on a second Intel host (i5-8265U,
  clang 18), fixed-vs-random reproduced (`Ip t = -20.6`, `Is t = -20.2`;
  `gcc -0.86`), whereas two fixed vinegars A vs B stayed below threshold
  (`|t| = 2.8–2.9`). Only whole-call timing was measured, with no key or
  vinegar recovery.
- `III`, `V`, compressed key formats, GFNI, and NEON were not measured; only
  Reference `Ip` and `Is` were timed (plus `amd64/Ip` and `avx2/Ip` for taint).

Remediation: insert compiler value barriers in `gf16.h` and `blas_u32.h` (as in
upstream `pqov` PR #70; note that replacing the 0/1 multiplication with a plain
C bitmask without a value barrier still emits 28 branches under clang 21 `-O3`)
and verify branch-free code generation per compiler.

## Reproduction

```sh
python3 UOV/reproduce_uov_6.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py UOV-6
```
