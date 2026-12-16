# FAEST-11 — Low: Clang compiles AVX2 and AArch64 VOLE mask multiplication into conditional branches on secret masks

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Additional_Implementations/avx2 (local clang++ 21 objdump and Valgrind Memcheck witness across all 12 parameter sets) and Additional_Implementations/aarch64 (verified locally by pinned source/Makefile byte-identity across all 12 dirs; AArch64 tbz static object-code census reported upstream in faest-sign/faest-arch-opt#1, not cross-compiled locally) across all 24 directories sharing byte-identical crt_vole_helpers.inc:215 when compiled with clang (Linux Makefile default g++ across all 24 dirs and Reference_Implementation are unaffected)
Discovery: Moderate
Exploitation: Local AVX2 witness under clang++: objdump branch census (19 bt+jae branches covering all 12 sets) and Valgrind Memcheck taint (10 secret-dependent branch contexts in faest_128f signing), plus 24-directory AVX2/AArch64 pinned source/Makefile verification (AArch64 tbz static object-code census is from upstream faest-sign/faest-arch-opt#1, not disassembled locally); no robustly replicated end-to-end timing channel or key recovery
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (upstream faest-sign/faest-arch-opt#1); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-16

## Defect

In `Additional_Implementations/avx2` and `Additional_Implementations/aarch64`,
`matrix_multiply_row_xor`
(`crt_vole_helpers.inc:202-222` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/crt_vole_helpers.inc#L202`))
is written in masked constant-time C++ style to XOR a row of a constant table
`W[j]` into `row_xor_out` whenever bit `j` of `row_in` is set:

```cpp
const uint8_t mask = ((row_words[word_idx] >> (j & 0x3f)) & 1) * 0xff;
const auto* W_j_bytes = reinterpret_cast<const uint8_t*>(&W[j]);
for (size_t i = 0; i < (COLUMNS + 7) / 8; ++i)
    row_xor_out[i] ^= (mask & W_j_bytes[i]);
```

During signing, `compute_v_gate` calls `F_lift_row_xor<P>(..., u_mask[m])` for
`m = 0 .. N_MASK - 1` (`N_MASK = 10`,
`vole_commit.inc:470-476` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vole_commit.inc#L470`)),
which forwards directly to `matrix_multiply_row_xor`
(`crt_vole_helpers.inc:248-253` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/crt_vole_helpers.inc#L248`))
with the secret VOLE mask `u_mask[m]` (`10 * lambda` secret bits per signature:
`1280`, `1920`, or `2560` bits).

Because LLVM's optimizer recognizes that `mask` takes only the two values
`0x00` and `0xff` and that the inner loop is a no-op when `mask == 0`,
`clang++` (`-O3`, tested locally on AVX2 with `clang++` 21.1.8) collapses the
masked XOR loop into a bit-test and conditional branch (`bt` + `jae`) skipping
the entire inner XOR loop whenever bit `j` of `u_mask[m]` is `0`. All 12
`Additional_Implementations/aarch64` directories carry the byte-identical
`crt_vole_helpers.inc`, `vole_commit.inc`, and `Makefile`; the corresponding
AArch64 `tbz` static object-code census is reported upstream in
`faest-sign/faest-arch-opt#1` and was not cross-compiled or disassembled
locally.

`Reference_Implementation` is unaffected: it implements the corresponding
matrix multiplication via branchless `bf2_matrix_mul_tbl` / `parity64`
(`fields.c:1181-1192` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/fields.c#L1181`)),
and compiling `Reference_Implementation/faest_128f` with `clang -O3
-DWITH_VALGRIND` produces `0` Valgrind Memcheck contexts (the separate upstream
report `faest-sign/faest-ref#36` does not reproduce on the pinned Round 3
reference code). Every Linux
`Makefile` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/Makefile#L1`)
across all 24 `Additional_Implementations/{avx2,aarch64}` directories is
byte-identical and defaults to `CC?=gcc` / `CXX?=g++`, which keeps
`matrix_multiply_row_xor` branch-free.

## Evidence

`reproduce_faest_11.py` verifies the defect across 24-directory pinned source
and Makefile checks plus local AVX2 compiled-object disassembly and dynamic
Valgrind Memcheck taint analysis:

1. **Pinned source and Makefile verification across all 24 AVX2 and AArch64
   directories:** verifies byte-identical SHA-256 hashes of
   `crt_vole_helpers.inc`, `vole_commit.inc`, and `Makefile` across all 12
   `avx2` and 12 `aarch64` parameter-set directories, confirms the masked
   multiplication at `crt_vole_helpers.inc:215` and its secret caller
   `F_lift_row_xor(..., u_mask[m])` at `vole_commit.inc:473`, and verifies
   `CC?=gcc` and `CXX?=g++` across all 24 `Makefile` files.
2. **Local AVX2 compiled-object branch census (`vole_commit.cpp`, all 12 v3
   sets):** compiles `Additional_Implementations/avx2/faest_128f/vole_commit.cpp`
   (`-g -O3 -std=c++23 -march=haswell -maes -mpclmul -DNDEBUG -DHAVE_OPENSSL`)
   with `clang++`, `g++`, and `clang++` + an inline-assembly value barrier
   `__asm__("" : "+r"(mask));` on line 215, and runs a DWARF-attributed
   `objdump -d -l -C` branch census at `crt_vole_helpers.inc:215`:
   - `clang++` (21.1.8): **`19`** `bt` + `jae` conditional branches (`9`
     signer-reachable — 1 out-of-line `matrix_multiply_row_xor<128, 128, 312>`
     shared by all four 128-bit signers plus 8 inlined `compute_v_gate`
     instances covering all four 192-bit and all four 256-bit sets — and `10`
     verifier instances in `compute_q_gate` / `G_lift_row_xor`).
   - `g++` (15.2.0): **`0`** conditional branches.
   - `clang++` + value barrier: **`0`** conditional branches.
3. **Local AVX2 Valgrind Memcheck taint witness (`avx2/faest_128f`):** compiles
   full AVX2 `faest_128f` binaries (all translation units cleanly built for
   each variant) marking `sk` undefined via `VALGRIND_MAKE_MEM_UNDEFINED`
   before `crypto_sign`:
   - `clang++`: **`10`** secret-dependent branch contexts inside
     `matrix_multiply_row_xor` (one per unrolled `F_lift_row_xor` call for
     `m = 0..9` in `compute_v_gate`, `vole_commit.inc:473`), while `sign_rc ==
     0` and `open_rc == 0`.
   - `g++`: **`0`** contexts in `matrix_multiply_row_xor` (`sig_sha256`
     identical).
   - `clang++` + value barrier (all TUs recompiled): **`0`** contexts in
     `matrix_multiply_row_xor` (`sig_sha256` byte-identical, `open_rc == 0`).
   - Positive control: an intentional secret-dependent branch fires Memcheck
     (`1` context).
4. **Upstream AArch64 attribution (`faest-sign/faest-arch-opt#1`):**
   `Additional_Implementations/aarch64` was not cross-compiled or disassembled
   locally; local verification covers pinned byte-identity of
   `crt_vole_helpers.inc`, `vole_commit.inc`, and `Makefile` across all 12
   AArch64 directories, while the AArch64 `tbz` static object-code branch
   census comes from the upstream report (`faest-sign/faest-arch-opt#1`).

## Classification and limits

Low / Confirmed / Side-channel: compiler-introduced secret-dependent branches
in an optional compiler configuration (`clang++`, whereas all 24 submitted
Linux `Makefile` files default to `CC?=gcc` / `CXX?=g++`, which compiles
branch-free). Pre-registered end-to-end signing timing runs remained below
detection threshold in 3/3 trials and no key recovery has been demonstrated;
this matches the Low classification used for verified constant-time / taint
violations without a robustly replicated end-to-end timing channel. Local
binary verification (both `objdump` branch census and Valgrind Memcheck taint)
covers `Additional_Implementations/avx2` only; `Additional_Implementations/aarch64`
is verified locally by pinned byte-identity of `crt_vole_helpers.inc`,
`vole_commit.inc`, and `Makefile` across all 12 directories, while AArch64
`tbz` static object-code disassembly is from upstream
`faest-sign/faest-arch-opt#1` rather than local cross-compilation.

Remediation is local: place an optimizer value barrier (such as
`__asm__("" : "+r"(mask))` or a dedicated constant-time barrier helper) on
`mask` in `crt_vole_helpers.inc:215` (and audit the sibling `matrix_multiply_row`
helpers at lines 172 and 191 for similar LLVM branch folding across target
architectures).

## Reproduction

```sh
python3 FAEST/reproduce_faest_11.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-11
```
