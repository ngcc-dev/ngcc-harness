# SQIsign-22 — Low: gcc -Os and 32-bit x86 lower constant-time lll bit-count builtins to secret-dependent branches

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: src/quaternion/ref/lvlx/lll/ (shared across Reference_Implementation, broadwell, and arm64 for p324_3, p500_27, and p664_17) under x86-64 gcc -Os (including stock CMake MinSizeRel, measured on p324_3) and 32-bit x86 gcc -m32 (freestanding codegen); default x86-64 gcc Release (-O2) and clang 21 (-O2/-Os) are unaffected
Discovery: Moderate
Exploitation: Compiled-code disassembly and Valgrind Memcheck taint witness of a secret-dependent branch in libgcc __clrsbdi2 called from sizered_msb inside the lll package claimed constant-time (1-bit predicate d in {-1, -2} at x86-64 -Os; 32-bit word-zero branch on __builtin_clzll at -m32); no timing channel or key recovery is shown
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (upstream SQISign/the-sqisign#40); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

Bhabani Sankar Das reported this compiler-lowering side-channel defect on
18 December 2026 (also filed upstream as
[SQISign/the-sqisign#40](https://github.com/SQISign/the-sqisign/issues/40)).
Independent `MinSizeRel`/`Release` builds, disassembly inspection, Valgrind
Memcheck taint runs, branch-free repair verification, and freestanding `-m32`
codegen checks confirm the finding below.

## Defect

[Chapter 7](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical page 100),
[Section 8.5](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical page 112), and
`README.md:122` (`SQIsign/submission/SQIsign/Reference_Implementation/README.md#L122`)
explicitly identify `src/quaternion/ref/lvlx/lll` as a *"deliberately
constant-time"* lattice-reduction package. Inside that package,
`sizered_msb` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/lll/lehmer_xgcd.c#L186`)
computes:

```c
int32_t v1_shift = ct_min((int32_t)__builtin_clzll(b | 1) - 1, (int32_t)__builtin_clrsbll(d | 1));
```

on secret-derived lattice entries reached via `sizered_lehmer` (`:237`) $\to$
`quat_lll_dim2_short_basis` (`:290`–`:292`) $\to$
`quat_qlapoty_dim2_ct_reduce`
(`qlapoty.c:104` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/qlapoty.c#L104`))
during key generation and signing.

Although the C source is branch-free, GCC lowers these builtins to branching
machine code in two configurations:

1. **x86-64 `gcc -Os`, including stock CMake `MinSizeRel`:**
   `.cmake/flags.cmake:31` (`SQIsign/submission/SQIsign/Reference_Implementation/.cmake/flags.cmake#L31`)
   appends `-O2` to `CMAKE_C_FLAGS`, which holds for `Release` and
   `RelWithDebInfo`, but CMake's stock `MinSizeRel` appends `-Os` after
   `CMAKE_C_FLAGS`, so the effective flags are `['-O2', '-Os']` and `-Os` wins.
   Under `-Os`, GCC lowers `__builtin_clrsbll` to a call to libgcc's
   `__clrsbdi2`, whose body branches on the secret-derived operand
   (`je <__clrsbdi2+0x23>`, taken when `d | 1 == -1`, i.e., $d \in \{-1, -2\}$,
   a 1-bit predicate per call).
2. **32-bit x86 (`gcc -m32 -O2` and `-m32 -Os`):** `__builtin_clrsbll` again
   calls `__clrsbdi2`, and `__builtin_clzll` inlines a conditional jump (`je`)
   testing whether the upper 32-bit word is zero (affecting every
   `__builtin_clzll` site in `lehmer_xgcd.c:35-36`, `lll_lg2.c:58,110-111`,
   `gaussian_xgcd.c:137-138,187-190`, and `mp_ct.h:86`). While
   `mp_ct.h:1` (`SQIsign/submission/SQIsign/Reference_Implementation/src/mp/ref/include/mp_ct.h#L1`)–7
   explicitly restricts its constant-time claim to `RADIX_64` and warns of
   32-bit `clz` lowering, `README.md`'s `lll` section does not repeat that
   caveat.

Two testing gaps also keep this hidden from the package's own CT suites:
`lll_ct_ctgrind.c` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/lll/lll_ct_ctgrind.c#L1`)
(`sqisign_test_ct_lattice_<variant>`) never exercises
`quat_lll_dim2_short_basis`, and `test/ct-quaternion.supp` suppresses
quaternion frames by name (the `-Os` taint report surfaces only because the
libgcc frame `__clrsbdi2` matches no suppression).

## Evidence

The standalone reproducer pins `lehmer_xgcd.c`, `lll_lg2.c`, `gaussian_xgcd.c`,
`qlapoty.c`, `lll_ct_ctgrind.c`, `mp_ct.h`, `.cmake/flags.cmake`, and
`README.md` (plus byte-identity of the shared files across `broadwell` and
`arm64` and specification Ch. 7 / §8.5 text), and runs all builds, disassembly
checks, and Valgrind Memcheck taint tests in a temporary directory on x86-64
Linux (`gcc 15.2.0`, `valgrind 3.26.0`):

| Build / probe (`p324_3`, `gcc 15.2.0`) | Effective `-O` flags | `__clrsbdi2` calls / branch (`objdump`) | `sizered` `bsr` count | Valgrind Memcheck `Cond` blocks (`__clrsbdi2` / `lll`) |
|---|---|---|---|---:|
| Stock `MinSizeRel` (unmodified) | `['-O2', '-Os']` | `sizered_lehmer` calls `__clrsbdi2` (`je`) | 1 | **4** (direct `quat_lll_dim2_short_basis`) |
| `RelWithDebInfo` + `-Os -g -DNDEBUG` (`sqisign_test_ct_p324_3`) | `-Os` | `__clrsbdi2` | — | **4** (`__clrsbdi2` $\leftarrow$ `sizered_msb`, `lehmer_xgcd.c:188`) |
| Stock `Release` (control) | `-O2` | **0** | 2 | **0** (direct `quat_lll_dim2_short_basis`) |
| Stock `MinSizeRel` + branch-free `sizered_msb` repair (control) | `['-O2', '-Os']` | **0** | 0 | **0** (direct `quat_lll_dim2_short_basis`) |

Freestanding builtin lowering checks (`gcc -nostdinc -S`):

- `gcc -O2`: `bsrq %rax`, `bsrq %rdi` (no `__clrsbdi2`, no conditional jump).
- `gcc -Os`: `call __clrsbdi2@PLT`, `bsrq %rdi`.
- `gcc -m32 -O2` and `gcc -m32 -Os`: `call __clrsbdi2@PLT` plus `je` on the
  high 32-bit word for `__builtin_clzll`.

The reporter additionally noted that older `clang 18.1.3` emits `je` + `bsrq`
for `__builtin_clrsbll(d | 1)` at both `-O2` and `-Os`, whereas `clang 21`
emits branchless `bsrq`/`cmov`.

## Classification and limits

Low / Confirmed / Side-channel: compiler lowering introduces a confirmed
secret-dependent branch inside a module (`lll`) explicitly claimed
constant-time under stock CMake `MinSizeRel` (`-Os`) and 32-bit x86 `-m32`,
with a clean local repair.

- Default `Release` and `RelWithDebInfo` builds on x86-64 GCC use `-O2` and
  inline branchless `bsrq`; x86-64 `clang 21` at `-Os` also avoids branches.
- The 32-bit x86 check is freestanding codegen only (no 32-bit libc link or
  runtime Valgrind run), and ARMv7e-M (Cortex-M4) / AArch64 toolchains were
  not run.
- No timing side channel was measured; furthermore, the reduced lattice flows
  directly into documented non-constant-time multiprecision/quaternion code
  already covered by [SQIsign-2](/nist/reports/SQIsign-2.html) (Medium).

**Remediation (Local):** replace `__builtin_clzll` and `__builtin_clrsbll` in
`src/quaternion/ref/lvlx/lll/` with branch-free shift-and-mask bit-count
helpers (as verified in the reproducer's `MinSizeRel` control), repeat the
`RADIX_64` caveat from `mp_ct.h` in `README.md`'s `lll` section, and add
`quat_lll_dim2_short_basis` to `sqisign_test_ct_lattice_<variant>` (testing
`-Os` as well as `-O2`).

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_22.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-22
```
