# MAYO-10 — Low: Unmasked `below_pivot` multiplication in generic EF compiles to a secret-dependent branch on RISC-V GCC

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference and Optimized C implementations across MAYO-1, MAYO-2, MAYO-3, and MAYO-5 on RISC-V GCC builds
Discovery: Moderate
Exploitation: RISC-V RV32/RV64 disassembly witness: generic EF compiles to a bge branch on secret pivot_row skipping packed_A loads (22/22 GCC builds); no RISC-V timing measurement or key recovery
Remediation: Local
Credit: Lim, Thing-han (upstream PQCMayo/MAYO-C#14 / commit 412cb8a); Freeman Slaughter, with AI assistance (downstream liboqs observation); Round 3 submission scope discovery and RISC-V RV32/RV64 verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

Lim, Thing-han reported and fixed on 4 November 2026 in upstream
[`PQCMayo/MAYO-C` commit `412cb8a`](https://github.com/PQCMayo/MAYO-C/commit/412cb8a)
(`#14`) that on RV32 (`riscv32-esp-elf-gcc 14.2.0 -O3`, `rv32imc`/`rv32imac`),
GCC compiles the unmasked `below_pivot * elt_to_elim` product in
`src/generic/echelon_form.h` into a conditional `bge` branch on secret
`pivot_row` that skips loading `packed_A`; Freeman Slaughter independently noted
the corresponding downstream `liboqs` history. Verification against the pinned
On-Ramp Round 3 MAYO package here confirms that the pinned submission predates
`412cb8a`, establishes that **both** `Reference_Implementation`
(`MAYO_BUILD_TYPE=ref`) and `Optimized_Implementation` (`MAYO_BUILD_TYPE=opt`)
compile `src/generic/echelon_form.h` unconditionally across all four parameter
sets (`MAYO_1`, `MAYO_2`, `MAYO_3`, `MAYO_5`), and demonstrates via DWARF
line-attributed disassembly in a retained **22-case, single-toolchain matrix**:
11 cases per target with `riscv64-linux-gnu-gcc` 15.2.0 (`REF` and `OPT MAYO_1`
at `-O1`, `-O2`, `-O3`, and `-Os`; `OPT MAYO_2/3/5` at `-O3`). RV64 uses the
compiler default target/ABI without an explicit `-march`; RV32 uses explicit
`rv32imc`/`ilp32` freestanding compile checks.

## Defect

[MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf) §2.1.2 (physical page 9, displayed page 8)
explicitly warns immediately above Algorithm 1 (`EF(B)`):

> *"Remark. As stated in Algorithm 1, the EF algorithm has secret-dependent
> branching to do the pivot selection. The implementer must take care to realize
> this algorithm in a constant-time manner, to avoid leaking information about
> the input matrix."*

Chapter 3 (physical page 21, displayed page 20) further claims for all C
implementations:

> *"All implementations except the Sage textbook implementation are protected
> against side-channel attacks on the software level: they avoid
> secret-dependent data indexing and secret-dependent control flow."*

In `src/CMakeLists.txt`
(byte-identical across all five submitted C trees: `Reference_Implementation`,
`Optimized_Implementation`, and `Additional_Implementations/{AVX2,GFNI,NEON}`),
both `MAYO_BUILD_TYPE=ref` (the default in
`Reference_Implementation/.cmake/target.cmake:29`) and `MAYO_BUILD_TYPE=opt`
(the default in `Optimized_Implementation/.cmake/target.cmake:29`) fall into
`set(INC_PLATFORM ${PROJECT_SOURCE_DIR}/src/generic)` and compile `EF` from the
shared
`src/generic/echelon_form.h`.

While the pivot-selection and conditional-copy loops in
`src/generic/echelon_form.h:78-108` use the volatile-blocker helpers
`ct_compare_64` and `ct_64_is_greater_than` (`src/arithmetic.h:34-54`), the
row-elimination loop at lines `111-117` uses a plain C boolean comparison and
integer multiplication:

```c
        // eliminate entries below pivot
        for (int row = pivot_row_lower_bound; row < nrows; row++) {
            unsigned char below_pivot = (row > pivot_row);
            unsigned char elt_to_elim = m_extract_element(packed_A + row * row_len, pivot_col);

            vec_mul_add_u64(row_len, _pivot_row2, below_pivot * elt_to_elim,
                                    packed_A + row * row_len);
        }
```

(The same unmasked pattern also appears in the unreferenced file
`src/generic/ef_inner_loop.h:48-53`.)
By contrast, all three vector back-ends avoid boolean multiplication and combine
an all-bits comparison mask with bitwise `&`:

- `AVX2` (`src/AVX2/echelon_form_loop.h:60-63`):
  `tbl32_gf16_multab(below_pivot & elt_to_elim)` with vector-derived `gt32[row]`;
- `GFNI` (`src/AVX2/echelon_form.h:192-197`):
  `_mm512_maskz_mov_epi8(gt, ...)` with `_mm512_cmpgt_epu8_mask`;
- `NEON` (`src/neon/echelon_form_loop.h:53-56`):
  `gf16v_get_multab(below_pivot & elt_to_elim)` with `vcgtq_s32`-derived `gt32[row]`.

On the tested x86-64 host GCC, `below_pivot * elt_to_elim` loads `packed_A`
unconditionally and uses a branchless conditional move (`cmp` + `cmovge`, or
`setg` + `imul`), emitting zero conditional branches at this site (consistent
with the x86-64 Valgrind Memcheck taint testing in
`MAYO/constant_time.md`); this control does not establish behavior
for every x86 compiler. In the retained RISC-V GCC objects (RV64 and RV32,
which lack a baseline scalar conditional-move instruction), the compiler recognizes that `below_pivot` is `0`
whenever `pivot_row >= row` and transforms `below_pivot * elt_to_elim` into a
short-circuit conditional branch (`bge`) that skips `m_extract_element`'s memory
load (`ld` / `lw`) from `packed_A` and nibble shift/mask:

```asm
; riscv64-linux-gnu-gcc -O3 (MAYO_BUILD_TYPE_REF / MAYO_BUILD_TYPE_OPT)
53c:  li      a4, 0
53e:  bge     s2, s0, 54e <.L50>      ; secret pivot_row >= public row -> skip load!
542:  sh3add  a4, t5, t3
...   ld      a4, 0(a4)               ; m_extract_element(packed_A + row * row_len, pivot_col)
54c:  andi    a4, a4, 15
.L50:
```

During signing (`sample_solution` -> `EF`), `A` is the secret `m x (ko + 1)`
linearized Oil-and-Vinegar matrix and `pivot_row` (`src/generic/echelon_form.h:61`,
explicitly commented `// pivot row is secret, pivot col is not`) tracks the
number of linearly independent columns found so far (`0 <= pivot_row <= m`).
For every `pivot_col` in `0 .. ko`, the emitted inner-loop `bge pivot_row, row`
makes both control flow and execution of the `packed_A` load depend on the
secret `pivot_row`: the branch is **taken** (skipping the load) for
`row <= pivot_row` and **not taken** (executing the load) for `row > pivot_row`.
This is a potential branch/instruction-trace and memory-access side channel; no
physical channel, timing/cache measurement, or key recovery was demonstrated.

## Evidence

[`reproduce_mayo_10.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MAYO/reproduce_mayo_10.py) pins `MAYO-spec.pdf` (SHA-256 and
`pdftotext` anchors on physical pages 9 and 21), pins all 10 solver and CMake
files across all five submitted C trees, discovers the RISC-V GCC cross-compiler
and `objdump` via `PATH`, and compiles unmodified `src/arithmetic.c` alongside
the 2-line masked repair in a temporary directory. The retained run used
`riscv64-linux-gnu-gcc` 15.2.0 and produced 11 cases per target (22 total):
RV64 used the compiler default target/ABI without an explicit `-march`, while
RV32 used explicit `rv32imc`/`ilp32` freestanding compile checks:

| Target ABI | Build configuration | Optimization levels tested | Unmodified `echelon_form.h:112-116` branches | Repaired (`ct_compare_8` + `&`) branches |
|---|---|---|---:|---:|
| RISC-V RV64 (compiler default target/ABI; no explicit `-march`) | `MAYO_BUILD_TYPE_REF` (`-DENABLE_PARAMS_DYNAMIC`) | `-O1`, `-O2`, `-O3`, `-Os` | `1`, `1`, `2`, `1` (`bge`, skipping `packed_A` load in `4/4`) | `0`, `0`, `0`, `0` |
| RISC-V RV64 (compiler default target/ABI; no explicit `-march`) | `MAYO_BUILD_TYPE_OPT` (`MAYO_1`) | `-O1`, `-O2`, `-O3`, `-Os` | `1`, `1`, `2`, `1` (`bge`, skipping `packed_A` load in `4/4`) | `0`, `0`, `0`, `0` |
| RISC-V RV64 (compiler default target/ABI; no explicit `-march`) | `MAYO_BUILD_TYPE_OPT` (`MAYO_2`, `MAYO_3`, `MAYO_5`) | `-O3` (CMake default) | `2`, `2`, `2` (`bge`, skipping `packed_A` load in `3/3`) | `0`, `0`, `0` |
| RISC-V RV32 (`-march=rv32imc -mabi=ilp32`, freestanding shim headers) | `MAYO_BUILD_TYPE_REF` (`-DENABLE_PARAMS_DYNAMIC`) | `-O1`, `-O2`, `-O3`, `-Os` | `1`, `1`, `2`, `1` (`bge`, skipping `packed_A` load in `4/4`) | `0`, `0`, `0`, `0` |
| RISC-V RV32 (`-march=rv32imc -mabi=ilp32`, freestanding shim headers) | `MAYO_BUILD_TYPE_OPT` (`MAYO_1`) | `-O1`, `-O2`, `-O3`, `-Os` | `1`, `1`, `2`, `1` (`bge`, skipping `packed_A` load in `4/4`) | `0`, `0`, `0`, `0` |
| RISC-V RV32 (`-march=rv32imc -mabi=ilp32`, freestanding shim headers) | `MAYO_BUILD_TYPE_OPT` (`MAYO_2`, `MAYO_3`, `MAYO_5`) | `-O3` (CMake default) | `2`, `2`, `2` (`bge`, skipping `packed_A` load in `3/3`) | `0`, `0`, `0` |
| x86-64 control (host `gcc`) | `MAYO_BUILD_TYPE_REF` (`-DENABLE_PARAMS_DYNAMIC`) | `-O1`, `-O2`, `-O3`, `-Os` | `0`, `0`, `0`, `0` (branchless `cmp` + `cmovge`) | `0` |

(`-O3` reports `2` branch sites per object file because GCC clones/inlines `EF`
into `sample_solution`, emitting `bge` in both copies.) Across all `22 / 22`
RISC-V RV64 and RV32 cases in the retained matrix, unmodified `EF` emits the
secret-dependent `bge` branch skipping the `packed_A` load, and the 2-line repair
reduces those branches at `echelon_form.h:112-116` to `0 / 22`. Separately, local
host-GCC deterministic signature-equivalence controls were byte-identical for
unmodified and repaired `MAYO_1`, `MAYO_2`, `MAYO_3`, and `MAYO_5`; official KAT
vectors were not rerun and no RISC-V code was executed.

## Classification and limits

Low / Confirmed / Side-channel under the classification policy. Unlike
[MAYO-1](/nist/reports/MAYO-1.html) (where the final `full_rank` retry outcome is explicitly
declassified and discussed in the specification), `pivot_row` inside `EF` is
explicitly marked secret in specification §2.1.2 (phys. p. 9 Remark) and
`src/generic/echelon_form.h:59` (`// pivot row is secret, pivot col is not`).
The object-code contradiction is confirmed only in the retained 22-case matrix.
Severity remains Low because no physical or cycle-accurate RISC-V timing, cache,
branch-predictor, or instruction-trace measurement and no key-recovery attack
was executed. The tested x86-64 host control and masked AVX2/GFNI/NEON source
paths do not establish constant-time behavior for every other compiler or
target.

## Proposed fixes

Apply the 2-line constant-time mask repair from upstream
[`PQCMayo/MAYO-C` commit `412cb8a`](https://github.com/PQCMayo/MAYO-C/commit/412cb8a)
(`#14` by Lim, Thing-han, 4 November 2026) in `src/generic/echelon_form.h:112-116`
(and update or remove the unreferenced duplicate in
`src/generic/ef_inner_loop.h:49-53`):

```c
        // eliminate entries below pivot
        for (int row = pivot_row_lower_bound; row < nrows; row++) {
            unsigned char below_pivot = ct_compare_8(row > pivot_row, 0);
            unsigned char elt_to_elim = m_extract_element(packed_A + row * row_len, pivot_col);

            vec_mul_add_u64(row_len, _pivot_row2, below_pivot & elt_to_elim,
                                    packed_A + row * row_len);
        }
```

In the retained 22-case object-code matrix, the `ct_compare_8` +
`below_pivot & elt_to_elim` repair reduced the targeted conditional branches at
`echelon_form.h:112-116` to `0 / 22`; this is not a proof of every side-channel
property or of behavior under other compilers. Local host-GCC deterministic
signature-equivalence controls were byte-identical for `MAYO_1..5`; official KAT
vectors were not rerun and no RISC-V code was executed.

## Reproduction

```sh
python3 MAYO/reproduce_mayo_10.py
```

Requires Python 3, `pdftotext`, host `gcc` and `objdump`, and a RISC-V GCC
cross-compiler with matching `objdump` on `PATH` (`riscv64-linux-gnu-gcc`,
`riscv64-unknown-elf-gcc`, `riscv32-unknown-elf-gcc`, or
`riscv32-esp-elf-gcc`; exits `77` SKIP if any required tool is unavailable).
The retained 22-case witness used `riscv64-linux-gnu-gcc` 15.2.0 with its
default RV64 target plus explicit freestanding RV32 checks. Other discovered
toolchains can produce a different or reduced target set (including RV32-only),
so their case count and target labels must be checked rather than assumed to
match this report. Builds strictly inside a temporary directory and modify no
submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MAYO-10
```
