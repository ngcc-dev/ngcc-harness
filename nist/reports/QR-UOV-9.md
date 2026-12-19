# QR-UOV-9 — Low: Secret-operand `x % q` field reductions outside `linsys.c` lower to hardware division on target/flag combinations

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Secret-operand field reductions `gf_reduce(x) = x % QRUOV_q` (`gf.h:7-10`), `fql.h`, `fastop.h`, `qruov_common.c`, `qruov.c`, and `opt/emi_transform.c` outside the `linsys.c` solver (`QR-UOV-1` surface) across all 15 parameter sets (`Reference_Implementation/ref`, `Optimized_Implementation/opt`, and `Optimized_Implementation/avx2`). Triggered at shipped `GNUmakefile` `-O3` on `aarch64` (`udiv`/`sdiv`) and `ppc64le` (`divwu`) under `gcc 15.2` as reported by `@007bsd` (not cross-compiled locally), and locally verified on `x86-64` under `gcc 15.2 -Os` (`div`/`idiv` across all three trees and `opt` `evaluate()` conditional branches on `S`) and `clang-21 -O0`
Discovery: Moderate
Exploitation: Compiled-code witness only; no timing channel measured on `aarch64` or `POWER`, no key recovery claimed, and `@007bsd`'s pre-registered `x86-64` `-Os` timing test on Intel Kaby Lake was negative
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance; independent x86-64 verification and repair control by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

## Defect

Every modular reduction in QR-UOV's scalar and glue arithmetic passes through
`gf_reduce(uint32_t x) { return x % QRUOV_q; }`
(`gf.h:7-10` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/gf.h#L7`),
byte-identical across `ref`, `opt`, and `avx2`) or direct `% QRUOV_q`
expressions in `fastop.h`, `avx2/qruov.c:71,138`, and
`opt/emi_transform.c:75,77,94` (`QR-UOV/submission/QR_UOV - Round3/Optimized_Implementation/opt/emi_transform.c#L75`).
Although `%` by a compile-time constant (`q` in `{7, 31, 127}`) has no C
branch, whether the compiled binary avoids variable-latency hardware division
instructions depends entirely on the compiler, optimization level, and target
tuning model.

The affected secret-operand paths lie **outside** the linear-system solver
surface already registered in [QR-UOV-1](/nist/reports/QR-UOV-1.html) (`linsys.c` and
`qruov_common_sign_solve_oil`):

- **Signing (`qruov_common.c` and `avx2/qruov.c`):** `qruov_common_sig_s`
  (`qruov_common.c:75-86`) computes `sd_o = sd * oil` via `fql_mul_VxM_M` ->
  `fql_dot` (`fql.h:74-95`) and `s = y - sd_o` via `fql_sub_V` -> `gf_sub`
  (`qruov_common.c:82`); `sign_build_system` (`qruov_common.c:39-73`,
  `avx2/qruov.c:101-152`) reduces secret `sdt`/`sd` and vinegar `y` products.
  Exhaustive evaluation over all `q^2` pairs `(y, sd_o)` confirms that the
  dividend `y + q - sd_o` at `qruov_common.c:82` has quotient `0` (`< q`)
  **if and only if** the pre-canonical signature coordinate satisfies
  `s_i > y_i` (with `s` published up to one global sign flip), occurring with
  uniform probability `(q - 1) / (2q)` = `0.49606` (`q = 127`), `0.48387`
  (`q = 31`), and `0.42857` (`q = 7`).
- **Key generation (`qruov.c` and `opt/emi_transform.c`):** `qruov_keygen`
  reduces products of secret `sdt`/`sd`, and `opt/qruov.c:141` invokes
  `evaluate()` (`opt/emi_transform.c`) on secret `S^T`, where `EVALUATE_PAIR`
  and `EVALUATE_AT` use signed `% QRUOV_q` for `L = 10` (`q = 127, 31`) and
  `subq_if_greater` (`:26`) / `if (val < 0) val += QRUOV_q` (`:78`) use C
  conditionals.
- **Blind spot in specification TIMECOP analysis:** Specification Appendix A.3
  (p. 65) reports a TIMECOP (Valgrind Memcheck) analysis identifying only the
  linear-system solver as needing protection. Memcheck flags secret branches
  and memory addresses, not operand-dependent hardware division latency, so
  hardware `div`/`udiv`/`sdiv`/`divwu` sites are invisible to it.

## Evidence and verification scope

**Verified locally on this x86-64 host (`gcc 15.2.0`, `clang 21.1.8`, `valgrind 3.26`):**

- **Pinned source and `GNUmakefile` audit:** verified identical `gf.h`,
  `fql.h`, and `qruov_common.c` across `ref`, `opt`, and `avx2`, direct
  `% QRUOV_q` sites in `fastop.h`, `avx2/qruov.c`, and `opt/emi_transform.c`,
  default `CFLAGS ?= -O3 -Wall -Wextra -Wpedantic` (no `-march`/`-mtune`) in
  all three `GNUmakefile`s, and the Appendix A.3 TIMECOP statement on p. 65.
- **Exact quotient-0 predicate check:** exhaustively confirmed
  `[y + q - sd_o < q] == [pre_s > y]` over all `q^2` pairs for `q = 127, 31, 7`
  (`P = 0.49606 / 0.48387 / 0.42857`, and doubling `gf_add(a, a)` quotient-0
  probability `0.50394 / 0.51613 / 0.57143`).
- **`x86-64 gcc 15.2 -Os` compiled-object disassembly (`objdump -d`):**
  hardware `div`/`idiv` instructions appear in secret non-solver functions
  (explicitly excluding `qruov_common_sign_solve_oil`, `linsys.c`, and public
  `qruov_verify` helpers) across **all three trees and all five tested
  parameter sets** (`1q127L3`, `1q127L10`, `1q31L3`, `1q31L10`, `1q7L10`):
  - `ref`: `10` (`L = 3`) / `6` (`L = 10`) secret non-solver divides
    (`qruov_common.c:fql_sub, fql_dot, qruov_common_sign_scalar`;
    `qruov.c:fql_add, fql_dot, qruov_keygen`);
  - `opt`: `8` (`1q127L3`), `9` (`1q31L3`), `6` (`1q7L10`), and **`23`
    (`1q127L10`) / `24` (`1q31L10`)**, including **`17` `idiv` instructions in
    `emi_transform.c:evaluate`** run on secret `S^T`;
  - `avx2`: `8` (`L = 3`) / `6` (`L = 10`) secret non-solver divides
    (`qruov_common.c` plus `avx2/qruov.c:qruov_sign, fastop_dotprod, qruov_keygen`).
- **Controls on `x86-64`:**
  - `x86-64 gcc 15.2 -O3` emits **`0`** hardware `div`/`idiv` instructions
    across all three trees and all five tested sets.
  - `x86-64 clang 21.1.8` emits `1` `div` in `gf_reduce` at `-O0` (`ref`
    `1q127L3` `qruov_common.c`) and **`0`** at `-Os` and `-O3`.
  - *Note on `opt` `evaluate()` at `gcc -Os` (non-default flag):* Valgrind
    Memcheck on tainted secret input confirms **`7`** (`1q127L3`, `1q31L3`) and
    **`8`** (`1q127L10`, `1q31L10`) secret-dependent conditional branches at
    `gcc -Os` versus **`0`** at `gcc -O3` (where gcc emits `cmov`).
  - *Branchless repair control at `x86-64 gcc -Os`:* replacing `x % QRUOV_q`
    with 5-fold Mersenne reduction (`q = 127`) and 64-bit Barrett
    multiply-shift (`q = 31, 7`) and replacing `emi_transform.c`'s conditional
    fix-ups with masked arithmetic plus a value barrier matches `x % q` and
    original `evaluate()` 100% functionally and reduces secret non-solver
    hardware divides to **`0`** across all three trees and all five sets at
    `-Os` (and `0` Valgrind branches in `evaluate()`).

**Reported by `@007bsd` (not cross-compiled on this verification host):**

`aarch64-linux-gnu-gcc` and `powerpc64le-linux-gnu-gcc` are not installed on
this host (`cross_compile_verified_locally: false` in the reproducer JSON; if
either cross-compiler is present, `reproduce_qruov_9.py` runs and records its
`-O3` check automatically). In the upstream report, `@007bsd` compiled the
unmodified sources at the shipped `GNUmakefile` **`-O3`** with `gcc 15.2`
cross-compilers and reported:

- `aarch64-linux-gnu-gcc -O3` (default `generic-armv8-a` tuning): hardware
  `udiv` by `q` on secret reductions across all 15 parameter sets (`48 / 75 /
  92` `udiv` in `qruov_common.c` for `1q127L3 / 1q31L3 / 1q7L10`, including
  `24` in `qruov_common_sign_scalar` and `18` in `qruov_common_sig_s` for
  `1q127L3`; `18` in `ref` `qruov_keygen`; and `8` `sdiv` in `opt` `evaluate()`
  for `1q127L10` and `1q31L10`), while `-mtune=generic`, `-mtune=cortex-a72`,
  and `aarch64 clang -O3` emitted `0`. Arm's Cortex-A72 Software Optimization
  Guide (UAN 0016A §3.5) documents data-dependent early termination (`4`–`12`
  cycles) for `UDIV`/`SDIV`, so default-tuned `aarch64` binaries run `udiv` on
  such cores.
- `powerpc64le-linux-gnu-gcc -O3`: hardware `divwu` by `q` (`48 / 75 / 124` in
  `qruov_common.c` for `1q127L3 / 1q31L3 / 1q7L10`).
- A pre-registered Welch t-test on `x86-64` Intel Kaby Lake (`gcc -Os`,
  `N = 2e6` per class) on `qruov_common_sig_s` was negative (`|t| <= 1.82`
  against threshold `10`, while a synthetic 156-`divl` control gave `|t| =
  4143`), leaving no measured timing leak on `x86-64`; no timing was measured
  on `aarch64` or `POWER` hardware.

## Classification and limits

Low / Confirmed / Side-channel. This is compiler-introduced secret-operand
hardware division outside the `QR-UOV-1` solver surface, in the same source
class as KyberSlash (Bernstein et al., TCHES 2025(2),
[ePrint 2024/1049](https://eprint.iacr.org/2024/1049)) and compiler-broken
constant-time reductions (Schneider et al., AsiaCCS 2025,
[arXiv:2410.13489](https://arxiv.org/abs/2410.13489)), as well as prior
compiler-CT findings ([UOV-6](/nist/reports/UOV-6.html), [SNOVA-8](/nist/reports/SNOVA-8.html)).
It stays at Low because no timing channel has been measured on `aarch64` or
`POWER` hardware (and the `x86-64` `-Os` test was negative), the vinegar vector
`y` is fresh per signature so comparison bits `[s_i > y_i]` do not yield a
known key-recovery path (cf. Aulbach, Campos, and Krämer,
[ePrint 2024/1818](https://eprint.iacr.org/2024/1818)), the submitted READMEs
disclaim Appendix A countermeasures, and `aarch64`/`ppc64le` `-O3`
cross-compilation was not executed locally on this host.

## Remediation

- Replace `x % QRUOV_q` on secret operands (`gf.h`, `fastop.h`, `avx2/qruov.c`,
  and `opt/emi_transform.c`) with division-free constant-time reductions:
  Mersenne folding plus masked subtraction for `q = 127` (and `q = 31, 7`) or
  64-bit Barrett multiply-shift for `q = 31` and `q = 7`.
- Replace `subq_if_greater` and `if (val < 0) val += QRUOV_q` in
  `opt/emi_transform.c` with masked arithmetic and a compiler value barrier.
- Add a CI disassembly check verifying zero `div`/`idiv`/`udiv`/`sdiv`/`divwu`
  instructions in signing and key-generation objects across `aarch64`,
  `ppc64le`, and `x86-64` (`-O3` and `-Os`).

## Reproduction

```sh
python3 QR-UOV/reproduce_qruov_9.py
```

Requires Python 3, `gcc`, `objdump`, and OpenSSL development headers (uses
`clang`, `valgrind` + `valgrind/memcheck.h`, `pdftotext`, and `aarch64`/`ppc64le`
cross-compilers automatically when installed). Builds strictly inside a
temporary directory and leaves the submitted source trees untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py QR-UOV-9
```
