# MAYO-9 — Informational: Internal `sample_solution` 1-byte over-access, NEON AES-CTR prototype mismatch, §3 no-malloc contradiction, Table 2.2 / `mayo.sage` discrepancies, and `ENABLE_PARAMS_DYNAMIC` vector-backend compile break

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Item-scoped: exact-ko callers (5 C trees); AESNEON; OOM/VLA builds; 3 Table-2.2 tuples + Sage; dynamic AVX2/GFNI/NEON
Discovery: Moderate
Exploitation: Direct internal-call/build/documentation defects; no submitted NIST API exploit demonstrated
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; Freeman Slaughter, with AI assistance (addendum: ENABLE_PARAMS_DYNAMIC vector-backend compile break)
Date: 2026-12-30

Independent source, specification, and runtime audit of the pinned On-Ramp
Round 3 MAYO package confirms five distinct Informational implementation,
build-configuration, and documentation defects across all five submitted C
trees (`Reference_Implementation`, `Optimized_Implementation`, and
`Additional_Implementations/{AVX2,GFNI,NEON}`), the submitted Sage textbook
implementation (`Additional_Implementations/sage/mayo.sage`), and
[MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf). Extended on 2026-12-30 with Item 5 covering the
`ENABLE_PARAMS_DYNAMIC=ON` vector-backend compile break. The public verifier
return-contract fail-open consequence initially bundled here is tracked
separately as Low in [MAYO-14](/nist/reports/MAYO-14.html); the `TARGET_BIG_ENDIAN` `const
sk_t *esk` mutation and generic signing dead-stack residue are tracked in
[MAYO-12](/nist/reports/MAYO-12.html) and [MAYO-13](/nist/reports/MAYO-13.html). No exploit through the submitted
NIST Signature API was demonstrated for these five items.
[`reproduce_mayo_9.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MAYO/reproduce_mayo_9.py) source-pins and checks all five,
with runtime coverage and optional-backend SKIPs itemized below.

## Defects

### 1. Internal `sample_solution` 1-byte over-access beyond its `ko`-byte contract

**Scope:** exact-`ko` internal callers in all five C trees; shipped oversized callers are excluded.

The internal `sample_solution` contract in
`src/arithmetic.c`
(byte-identical across all five C trees) states `// - r and x are k*o bytes
long`, yet every back-end accesses one byte past `k * o` on both `r` and `x`:

- **1-byte over-read of `r[ko]`:**
    - Generic (`REF`/`OPT`): `src/arithmetic.c:65` calls
      `mat_mul(A, r, Ar, k * o + 1, m, 1)`, passing `colrow_ab = k * o + 1` so
      `lincomb` (`src/simple_arithmetic.h:73`) dereferences `r[k * o]` on every
      row (even though column `k * o` of `A` was zeroed at line 60).
    - `AVX2`/`GFNI`: `src/AVX2/echelon_form.h`
      (`EF_mat_vec_mul`) sets `#define MV_COLS (K_MAX * O_MAX + 1)` and copies
      `for (int i = 0; i < MV_COLS; i++) rpad[i] = r[i];`, reading `r[k * o]`.
    - `NEON`: `src/neon/echelon_form.h`
      (`EF_mat_vec_mul`) uses the identical `MV_COLS = K_MAX * O_MAX + 1` copy
      loop, reading `r[k * o]`.
- **1-byte over-read and write of `x[ko]`:**
    - Generic (`src/arithmetic.c:99,102,109`), `AVX2`/`GFNI`
      (`src/AVX2/echelon_form.h:451,454,459`), and `NEON`
      (`src/neon/echelon_form.h:194,197,202`) all compute
      `col_upper_bound = MAYO_MIN(row + (32 / (m - row)), ko)` and iterate with
      an **inclusive** upper bound `for (int col = row; col <= col_upper_bound;
      col++)`, executing `x[col] ^= u;` at `col == ko` on the final rows (e.g.,
      `row = m - 1`, where `m - 1 + 32 >= ko` for all four parameter sets).

In-tree callers are safe because
`src/mayo.c`
allocates oversized stack buffers `unsigned char x[K_MAX * N_MAX];` and
`unsigned char r[K_MAX * O_MAX + 1] = { 0 };` (as does
`test/test_various.c:608-609`), so no out-of-bounds access occurs through the
NIST API. Any caller following `src/arithmetic.c:38`'s documented `k * o`-byte
contract triggers deterministic 1-byte buffer overflows on both `r` and `x`.

### 2. `AES_128_CTR_NEON` 3-vs-4-argument C99 UB prototype mismatch

**Scope:** `ENABLE_AESNEON` builds in all five C trees.

Across all five byte-identical C trees, `AES_128_CTR_NEON` is declared and
called with four parameters but defined with three:

- `src/common/aes_ctr.h`
    declares a **4-parameter** prototype under `#ifdef ENABLE_AESNEON`:
    `int AES_128_CTR_NEON(unsigned char *output, size_t outputByteLen, const unsigned char *input, size_t inputByteLen);`
    and aliases `#define AES_128_CTR AES_128_CTR_NEON`.
- `src/mayo.c`
    aliases `#define PK_PRF AES_128_CTR` and calls it with **4 arguments** at
    `src/mayo.c:315`:
    `PK_PRF((unsigned char *)P, PARAM_P1_bytes(p) + PARAM_P2_bytes(p), seed_pk, PARAM_pk_seed_bytes(p));`.
- `src/common/aes_neon.c`
    defines `AES_128_CTR_NEON` with only **3 parameters**—omitting
    `size_t inputByteLen`—and never `#include`s `aes_ctr.h`.

Because `aes_neon.c` does not include its own header, CMake builds that enable
`ENABLE_AESNEON` (enabled automatically for `AppleClang` in
`.cmake/target.cmake:46-53`) compile both translation units separately without
diagnosing the incompatible declarations, invoking C99 §6.2.7/§6.5.2.2
undefined behavior at call time (and failing hard under LTO, CFI, or when
`aes_ctr.h` is included in `aes_neon.c`).

### 3. Contradiction of §3's "no dynamic memory allocation or VLAs" claim

**Scope:** backend-specific allocation/OOM paths in the five C trees and `ENABLE_PARAMS_DYNAMIC` test VLAs.

[MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf) Chapter 3 (physical page 21, displayed page 20)
states for implementations 1–5: *"For portability purposes, the code package
does not make use of dynamic memory allocation or variable length arrays."* In
all five byte-identical C trees:

- `src/common/fips202.c`
    calls `malloc(...)` followed by `if (... == NULL) { exit(111); }` at 14
    sites, including `shake256_absorb` (`line 812`) on every key-generation,
    signing, and verification call.
- `src/common/aes_c.c`
    similarly calls `malloc(...)` + `exit(111)` at lines `638` (`aes128_ecb_keyexp`),
    `654` (`aes192_ecb_keyexp`), and `671` (`aes256_ecb_keyexp`).
- `src/common/aes128ctr.c`
    (enabled by default on x86-64 `opt`/`avx2`/`gfni` via `ENABLE_AESNI`) calls
    `*_schedule = malloc(11 * sizeof(__m128i));` (and `5 * sizeof(__m128i)` at
    line `288`) with commented-out `// assert(*_schedule != NULL);`, immediately
    dereferencing `NULL` on OOM (`SIGSEGV`).
- `src/common/aes_neon.c`
    likewise calls `*_schedule = malloc(11 * sizeof(uint8x16_t));` with
    commented-out `// assert(*_schedule != NULL);`.
- `test/test_kat.c`
    declares four stack VLAs (`pk[PARAM_cpk_bytes(p)]`, `sk[PARAM_csk_bytes(p)]`
    at line `64`; `pk_rsp[...]`, `sk_rsp[...]` at line `69`) whenever
    `ENABLE_PARAMS_DYNAMIC` is enabled (the default for `Reference_Implementation`
    in `.cmake/target.cmake:58`), and also allocates `m`/`m1`/`sm`/`sm_rsp` via
    `calloc` (`lines 100-103`).

### 4. Table 2.2 `esk size` 1-KiB undercounts and `mayo.sage` API discrepancies

**Scope:** Table 2.2 tuples `(98,64,16,4)`, `(151,134,17,8)`, `(192,132,27,5)` and the submitted Sage `mayo.sage`.

- **Table 2.2 `esk size` omission of `sk_seed_bytes`:**
    [MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf) §2.1.1 (physical page 8, displayed page 7) and
    Algorithm 5 (physical page 13, displayed page 12) define
    `esk_bytes = sk_seed_bytes + O_bytes + P1_bytes + L_bytes`. Every one of the
    34 rows in Table 2.2 (physical page 20, displayed page 19) instead computes
    `esk size` as `ceil((O_bytes + P1_bytes + L_bytes) / 1024)`, omitting
    `sk_seed_bytes`. On 31 of the 34 rows (including all four main Table 2.1
    sets), the omitted seed stays inside the same 1024-byte ceiling bucket; on
    three additional parameter sets, it undercounts `esk size` by `1 KiB`:
    - Level 1 `(98, 64, 16, 4)` (`sk_seed_bytes = 24`): `O + P1 + L = 151,536 B`
      (`148 KB` printed) vs. true `esk_bytes = 151,560 B` (`149 KB`).
    - Level 5 `(151, 134, 17, 8)` (`sk_seed_bytes = 40`): `O + P1 + L = 759,780 B`
      (`742 KB` printed) vs. true `esk_bytes = 759,820 B` (`743 KB`).
    - Level 5 `(192, 132, 27, 5)` (`sk_seed_bytes = 40`): `O + P1 + L = 1,200,128 B`
      (exact `1172.0000 KiB`, `1172 KB` printed) vs. true `esk_bytes = 1,200,168 B`
      (`1173 KB`).
- **`Additional_Implementations/sage/mayo.sage` API discrepancies:**
    - `Mayo.sign`
      promises *"outputs a signature sig in B^{sig_bytes}"* (matching Algorithm 7,
      phys. p. 15), yet line `425` returns `encode_vec(sig) + salt + msg`
      (`# TODO: we should remove msg from here`), producing Algorithm 9's attached
      format. Because `Mayo.verify`
      asserts `assert len(sig) == self.sig_bytes` at line `434`, calling
      `verify(sign(msg, esk), msg, epk)` directly raises `AssertionError` for
      every non-empty `msg` (forcing `test_mayo.sage:62-71` to slice
      `sm[:sig_bytes]` at line 65).
    - `Mayo.verify`
      returns `y == t` (`line 498`)—Python `bool` (`True == 1` valid,
      `False == 0` invalid)—which is inverted from both specification Algorithm 8
      (phys. p. 16: `0` valid, `-1` invalid) and its own docstring at line `430`
      (*"outputs 1 (invalid) or 0 (valid)"*).

### 5. `ENABLE_PARAMS_DYNAMIC=ON` compile break on `avx2`, `gfni`, and `neon`

**Scope:** `ENABLE_PARAMS_DYNAMIC=ON` on AVX2/GFNI/NEON only; ref/opt controls pass.

The defect is present in source shipped in all five submitted C trees (reported by Freeman Slaughter and
independently verified here),
`README.md`
documents `-DENABLE_PARAMS_DYNAMIC=ON` (*"Builds the library as a single library
dynamically supporting all mayo parameter sets"*) with no backend restriction,
and
`src/arithmetic.h`
explicitly attempts to fall back from `gfni_arithmetic.h` to
`shuffle_arithmetic.h` when `ENABLE_PARAMS_DYNAMIC` is enabled:

```c
#if defined(MAYO_GFNI) && !defined(ENABLE_PARAMS_DYNAMIC) && (M_MAX >= 64)
    #include <gfni_arithmetic.h>
#elif defined(MAYO_AVX) || defined(MAYO_NEON)
    #include <shuffle_arithmetic.h>
```

However, when `ENABLE_PARAMS_DYNAMIC` is defined, `MAYO_VARIANT` is left
undefined (`src/CMakeLists.txt:57-97`), whereas both
`src/AVX2/shuffle_arithmetic.h`
(included by `avx2` and by `gfni`'s fallback) and
`src/neon/shuffle_arithmetic.h`
(included by `neon`) bypass `PARAM_o(p)`/`PARAM_v(p)`/`PARAM_k(p)` in
`m_calculate_PS_SPS` and invoke `PARAM_NAME(o)`, `PARAM_NAME(v)`, and
`PARAM_NAME(k)` directly—expanding to undeclared `MAYO_VARIANT_o`,
`MAYO_VARIANT_v`, and `MAYO_VARIANT_k`
(`include/mayo_constants.h:240-242`).
Furthermore, all vector multiplication and echelon kernels in
`shuffle_arithmetic.h` and `echelon_form.h` hardcode `V_MAX`, `O_MAX`, `K_MAX`,
and `M_MAX` as loop bounds and packed strides, which under
`ENABLE_PARAMS_DYNAMIC` evaluate to `142 / 13 / 12 / 142`
(`include/mayo_constants.h:267-277`)—a
hybrid of `MAYO_5` (`v = 142, k = 12, m = 142`) and `MAYO_2` (`o = 13`) that
matches no parameter set.

## Evidence

Running [`reproduce_mayo_9.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MAYO/reproduce_mayo_9.py) pins `MAYO-spec.pdf`
(SHA-256 and `pdftotext` anchors on physical pages 8, 13, 15, 16, 20, and 21),
pins 18 distinct relative files across all five submitted C trees (16
byte-identical C/header files, including `src/mayo.c` and `src/mayo_1/api.{c,h}`,
plus per-tree `README.md` and `.cmake/target.cmake`) and `mayo.sage`, and checks
all five items strictly inside a temporary directory:

1. **Live GCC AddressSanitizer (`-fsanitize=address`) on `MAYO_1` (`generic`
    and `AVX2`):**
    - Direct `sample_solution` with exact `ko`-byte heap `r`: deterministic
      `AddressSanitizer: heap-buffer-overflow` (`READ of size 1`) at
      `src/simple_arithmetic.h:73` via `src/arithmetic.c:65` (`generic`) and at
      `src/AVX2/echelon_form.h:334` via `src/arithmetic.c:63` (`AVX2`).
    - Direct `sample_solution` with oversized `r` (`ko + 1`) and exact `ko`-byte
      heap `x`: deterministic `AddressSanitizer: heap-buffer-overflow` (`READ of
      size 1` from `x[col] ^= u`) at `src/arithmetic.c:109` (`generic`) and at
      `src/AVX2/echelon_form.h:459` via `src/arithmetic.c:95` (`AVX2`).
    - Real NIST-wrapper control (submitted `src/mayo_1/api.c`, calling
      `crypto_sign_keypair`, `crypto_sign`, and `crypto_sign_open` in the same
      ASan binaries): exits `0` with `0` sanitizer errors and exact message
      recovery on both `generic` and `AVX2`.
    - ASan proves the cited `READ of size 1`; the accompanying `x[ko]` write is
      source-derived because the invalid read is detected first.
2. **Live GCC C99 prototype-conflict check (`AES_128_CTR_NEON`):**
    - Compiling a temporary stub containing `#define ENABLE_AESNEON 1`,
      `#include <aes_ctr.h>`, and the verbatim function header extracted from
      `src/common/aes_neon.c:192-193` with `gcc -std=c99 -fsyntax-only` fails
      with `error: conflicting types for 'AES_128_CTR_NEON'` citing
      `aes_ctr.h:32` (`int(unsigned char *, size_t, const unsigned char *)` vs.
      `int(unsigned char *, size_t, const unsigned char *, size_t)`).
3. **Live `--wrap=malloc` OOM and `-Werror=vla` checks:**
    - Unhooked control: `mayo_keypair` makes `7` `malloc` calls (`rc = 0`);
      `mayo_expand_pk` makes `1` `malloc` call (`rc = 0`).
    - `REF` (`fips202.c` + `aes_c.c`): failing `malloc` on `mayo_keypair` call
      `6` (`shake256_absorb`) or call `7` (`AES_128_CTR`), or `mayo_expand_pk`
      call `1` (`AES_128_CTR`), terminates fail-closed with `exit(111)`.
    - `OPT`/AES-NI (`fips202.c` + `aes128ctr.c`): failing `malloc` on
      `mayo_keypair` call `6` (`shake256_absorb`) exits `111`, while failing
      `mayo_keypair` call `7` or `mayo_expand_pk` call `1` (`AES_128_CTR_NI`)
      terminates fail-closed with `SIGSEGV` (`rc = -11`).
    - `gcc -std=c99 -DENABLE_PARAMS_DYNAMIC -DMAYO_BUILD_TYPE_REF -Wvla
      -Werror=vla -fsyntax-only` rejects all four stack VLAs at
      `test/test_kat.c:64,69` (while `src/mayo.c` passes cleanly as control).
4. **Table 2.2 arithmetic and `mayo.sage` AST checks:**
    - All `34 / 34` Table 2.2 rows parsed via `pdftotext -layout -f 20 -l 20`
      match `ceil((O_bytes + P1_bytes + L_bytes) / 1024)` exactly and yield the
      exact three `+1 KiB` undercounts `(98, 64, 16, 4)`, `(151, 134, 17, 8)`,
      and `(192, 132, 27, 5)` when `sk_seed_bytes` is included.
    - Python `ast` parsing of pinned `mayo.sage` confirms `Mayo.sign` (lines
      `305-425`) documents `sig in B^{sig_bytes}` while returning
      `encode_vec(sig) + salt + msg`, and `Mayo.verify` (lines `427-498`)
      documents `outputs 1 (invalid) or 0 (valid)` while asserting
      `len(sig) == self.sig_bytes` and returning `y == t`.
5. **Live `ENABLE_PARAMS_DYNAMIC` syntax checks:**
    - `gcc -std=c99 -DENABLE_PARAMS_DYNAMIC -fsyntax-only` on `src/mayo.c`
      succeeds (`rc = 0`) for `ref` and `opt`, and fails (`rc = 1`) for both
      `avx2` and `gfni` with `error: 'MAYO_VARIANT_o' undeclared` in
      `src/AVX2/shuffle_arithmetic.h:476` (with `src/neon/shuffle_arithmetic.h:497`
      pinned across all five trees to the identical `PARAM_NAME(o)` defect).
## Classification and limits

Informational / Confirmed / Implementation under the classification policy.
No exploit through the submitted NIST Signature API was demonstrated for these
five items: `src/mayo.c` oversizes `r` and `x` so `sample_solution`'s 1-byte
over-access cannot trigger via `crypto_sign`; `AES_128_CTR_NEON` is C99 UB
where ABI reasoning indicates the ignored 4th argument (`size_t inputByteLen`,
unused in `aes_neon.c`) is passed in register `x3` under AAPCS64 (first four
arguments in `x0`–`x3`), though no AArch64 cross-compile or runtime test was run
(`reproduce_mayo_9.py` verifies the declaration conflict via `gcc -fsyntax-only`
on x86-64); fixed-size `malloc` failure fails closed (`exit(111)` or
`SIGSEGV`) with no memory disclosure, key recovery, or forgery; the Table 2.2
and `mayo.sage` discrepancies are documentation and textbook-script interface
mismatches with no impact on the four main submitted parameter sets or C KATs;
`ENABLE_PARAMS_DYNAMIC=ON` is off by default on `avx2`/`gfni`/`neon` in
`.cmake/target.cmake:63-73` and fails cleanly at compile time when explicitly
requested. The separate public verifier return-contract consequence is classified
in [MAYO-14](/nist/reports/MAYO-14.html). Runtime coverage is generic/AVX2 for Item 1 and
REF/OPT-AESNI for Item 3; NEON/AArch64 execution and GFNI execution are not
tested, so the reproducer reports `PASS_WITH_SKIP` with those limits rather than
an unqualified PASS. Other trees and parameter sets are source-pinned.

## Remediation

1. In `sample_solution`, compute `A * r` over `k * o` columns instead of
    `k * o + 1` (in `src/arithmetic.c:65`, `src/AVX2/echelon_form.h:325`, and
    `src/neon/echelon_form.h:87`) and clamp back-substitution `col_upper_bound`
    to `k * o - 1` (`BS_KO - 1`) so `x[k * o]` is never accessed.
2. Add `#include "aes_ctr.h"` to `src/common/aes_neon.c` and add the matching
    `size_t inputByteLen` parameter to `AES_128_CTR_NEON`.
3. Replace heap `malloc` contexts in `fips202.c`, `aes_c.c`, `aes128ctr.c`, and
    `aes_neon.c` with fixed-size stack structs (matching §3's portability claim
    and avoiding `exit(111)` / `NULL` dereferences), and replace the four VLAs
    in `test/test_kat.c:64,69` with `CPK_BYTES_MAX`/`CSK_BYTES_MAX` bounds.
4. Update the three Table 2.2 `esk size` entries (`149 KB`, `743 KB`, `1173 KB`)
    to include `sk_seed_bytes`, remove `+ msg` from `mayo.sage:425`, and align
    `mayo.sage:498`'s return value and docstring with Algorithm 8 (`0` / `-1`).
5. Reject `ENABLE_PARAMS_DYNAMIC=ON` explicitly in CMake (and `#error` in
    `src/arithmetic.h`) when `MAYO_BUILD_TYPE` is `avx2`, `gfni`, or `neon`, and
    document in `README.md` that dynamic parameters are supported only for `ref`
    and `opt`.

## Reproduction

```sh
python3 MAYO/reproduce_mayo_9.py
```

Requires Python 3, GCC with AddressSanitizer, linker `--wrap` support, and
`pdftotext` (exits `77` SKIP if any required tool is unavailable; exercises
AVX2 ASan and AES-NI `--wrap=malloc` sub-checks automatically when host CPU
features are available). Unavailable optional backends and non-executed
NEON/GFNI evidence are listed as `PASS_WITH_SKIP`. Builds stay in a temporary
directory and modify no submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MAYO-9
```
