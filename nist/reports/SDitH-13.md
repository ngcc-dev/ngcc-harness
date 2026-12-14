# SDitH-13 — Informational: Optimized_Implementation unconditionally links AVX2-only Keccak on x86-64 Linux, contradicting runtime dispatch claims

Severity: Informational
Status: Confirmed
Layer: Evaluation
Affected: All 12 Optimized_Implementation/<set> directories on x86-64 Linux (byte-identical lib/sha3/CMakeLists.txt and lib/sha3/avx2/KeccakP-1600-AVX2.s, plus matching CMakeLists.txt dispatch comments and top-level README.txt) when built without -DUSE_REFERENCE_CODE_ONLY=ON and executed on x86-64 CPUs lacking AVX2; Reference_Implementation directories are unaffected, and sdith_keygen does not invoke SHAKE
Discovery: Trivial
Exploitation: Build/portability and documentation defect with no attacker trigger or security consequence: default Optimized_Implementation binaries unconditionally execute AVX2 Keccak (vpxor %ymm0,%ymm0,%ymm0 at KeccakP1600_Initialize) on entering signing or verification and fault with SIGILL on x86-64 CPUs without AVX2, while sdith_keygen makes zero Keccak calls
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); independent build, symbol, and disassembly verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

Both the top-level submission documentation
(`README.txt:10-12` (`SDitH/submission/submission_package/README.txt#L10`)) and every
`Optimized_Implementation/<set>/CMakeLists.txt`
(`CMakeLists.txt:21-27` (`SDitH/submission/submission_package/Optimized_Implementation/cat1_fast/CMakeLists.txt#L21`))
claim that `Optimized_Implementation` binaries use runtime CPU feature dispatch
so a single compiled binary also runs on x86-64 machines without AVX2:

- `README.txt:10-12`: `"Both produce identical keys and signatures; the optimized
  folder simply picks the faster backend at run time via __builtin_cpu_supports,
  so its binaries also run on machines without avx2."`
- `Optimized_Implementation/<set>/CMakeLists.txt:21-22`: `"The avx2/aes-ni
  backend is x86-64 only. It is selected at run time through
  __builtin_cpu_supports, so one binary still runs on machines without it."`

In the submitted code, runtime dispatch via `CPU_SUPPORTS` (`__builtin_cpu_supports`,
`src/commons.h:15` (`SDitH/submission/submission_package/Optimized_Implementation/cat1_fast/src/commons.h#L15`))
is implemented **only** in `vole_parameters_init_with_variant`
(`src/vole_parameters.c:156-170` (`SDitH/submission/submission_package/Optimized_Implementation/cat1_fast/src/vole_parameters.c#L156`)),
which selects between the AVX2/AES-NI/PCLMULQDQ and portable C arithmetic/AES
backends (both compiled under distinct symbol names in `libsdith.a` and
`libaes.a`). That dispatch does **not** cover SHA-3 / Keccak
([ngcc-harness#261](https://github.com/ngcc-dev/ngcc-harness/issues/261)):

1. `Optimized_Implementation/<set>/CMakeLists.txt:23-27` sets `X86_LINUX ON`
   for every x86 / x86-64 Linux host.
2. `lib/sha3/CMakeLists.txt:46-49` (`SDitH/submission/submission_package/Optimized_Implementation/cat1_fast/lib/sha3/CMakeLists.txt#L46`)
   (byte-identical across all 12 `Optimized_Implementation` directories) then
   unconditionally builds `libsha3` with `${SHA3_AVX2_SRCS}`
   (`avx2/KeccakP-1600-AVX2.s` and `avx2/KeccakP-1600-times4-SIMD256.c`), with
   **no** `opt64` fallback compiled in and **no** `CPU_SUPPORTS` check anywhere
   under `lib/sha3/`:

```cmake
if (X86_LINUX AND NOT USE_REFERENCE_CODE_ONLY)
    add_library(sha3 STATIC ${SHA3_SRCS} ${SHA3_AVX2_SRCS})
    target_include_directories(sha3 PUBLIC avx2)
    target_include_directories(sha3 PUBLIC .)
else()
    add_library(sha3 STATIC ${SHA3_SRCS} ${SHA3_OPT64_SRCS})
    target_include_directories(sha3 PUBLIC opt64)
    target_include_directories(sha3 PUBLIC .)
endif()
```

3. `lib/sha3/avx2/KeccakP-1600-AVX2.s:34-45` (`SDitH/submission/submission_package/Optimized_Implementation/cat1_fast/lib/sha3/avx2/KeccakP-1600-AVX2.s#L34`)
   starts `KeccakP1600_Initialize` directly with `vpxor %ymm0,%ymm0,%ymm0` and
   `vmovdqu %ymm0, ...`.

Consequently, on an x86-64 CPU without AVX2 (such as pre-Haswell parts or VMs
masking AVX2), default `Optimized_Implementation` binaries still run
`sdith_keygen` — because `sdith_keygen` uses only AES/Rijndael PRGs and makes
**zero** SHAKE/Keccak calls (matching the availability note in
[SDitH-4](/nist/reports/SDitH-4.html)) — but immediately fault with `SIGILL` upon entering
signing (`sdith_sign` / `crypto_sign`) or verification (`sdith_verify` /
`crypto_sign_open`, including verify-only consumers). On x86-64 CPUs that have
AVX2 but lack AES-NI or PCLMULQDQ, the `vole_parameters.c` reference fallback
runs end-to-end without faulting. Note also that passing
`-DUSE_REFERENCE_CODE_ONLY=ON` switches `lib/sha3` and `lib/aes` to portable C,
while top-level `Optimized_Implementation/<set>/CMakeLists.txt` still compiles
`SDITH_SRCS_AVX2` unconditionally (so portable non-AVX2 builds should use
`Reference_Implementation/<set>/` directly unless `CMakeLists.txt` also gates
`SDITH_SRCS_AVX2` on `NOT USE_REFERENCE_CODE_ONLY`).

## Evidence

`reproduce_sdith_13.py` pins `README.txt` and `lib/sha3/CMakeLists.txt`,
`lib/sha3/avx2/KeccakP-1600-AVX2.s`,
`lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c`, `src/vole_parameters.c`, and the
dispatch/build sections of `CMakeLists.txt` across all 12
`Optimized_Implementation` directories, confirms zero `CPU_SUPPORTS` references
inside `lib/sha3/`, builds unmodified `cat1_fast` via CMake (`-DBUILD_KATS=OFF`)
in a temporary directory, and inspects both disassembly and call paths:

- **Default `Optimized_Implementation/cat1_fast` (`bench_sdith` + `libsha3.a`):**
  `objdump -d` confirms `KeccakP1600_Initialize` begins unconditionally with
  `vpxor %ymm0,%ymm0,%ymm0`, `libsha3.a` contains **`21,216`** `%ymm`
  instructions with no `opt64` fallback, and `KeccakWidth1600_SpongeInitialize`
  calls `KeccakP1600_Initialize` directly.
- **Runtime call-path trap (`--wrap=KeccakWidth1600_SpongeInitialize` and
  `--wrap=KeccakWidth1600times4_SpongeInitialize` on unmodified `libsdith.a`):**
  - `sdith_keygen` completes cleanly with **`0`** 1-way and **`0`** 4-way Keccak
    calls (and `objdump -d` confirms zero `Keccak`/`xof` calls in `sdith_keygen`),
    confirming that key generation executes on non-AVX2 x86-64 CPUs (matching
    [SDitH-4](/nist/reports/SDitH-4.html));
  - `sdith_sign` immediately traps at `KeccakWidth1600times4_SpongeInitialize`
    (exit `43`);
  - `sdith_verify` immediately traps at `KeccakWidth1600_SpongeInitialize`
    (exit `42`).
- **Controls:**
  - `Optimized_Implementation/cat1_fast` `sha3` target built with
    `-DUSE_REFERENCE_CODE_ONLY=ON` uses `opt64/KeccakP-1600-opt64.c` with
    **`0`** `%ymm` instructions (`KeccakP1600_Initialize` starts with `endbr64`).
  - `Reference_Implementation/cat1_fast` `bench_sdith` contains **`0`** `%ymm`
    instructions across the entire binary.

The reporter additionally confirmed the exact `SIGILL` (`exit 132`) crash under
`qemu-x86_64 -cpu Westmere` and `-cpu SandyBridge` on `cat1_fast` and
`cat3_short_cipherpow`, with passing KAT controls under `-cpu Haswell`,
`-cpu Haswell,-aes`, `-cpu Haswell,-pclmulqdq`, and `Reference_Implementation`
under `-cpu Westmere`
([ngcc-harness#261](https://github.com/ngcc-dev/ngcc-harness/issues/261)).

## Classification and limits

Informational / Confirmed / Evaluation under
[`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md). This is a build,
portability, and documentation defect: no attacker input triggers it, no
cryptographic key or security property is affected, the binary fails closed on
unsupported CPUs, and `Reference_Implementation` builds cleanly without AVX2.

**Remediation:** Either compile both `opt64` and `avx2` Keccak under distinct
symbol names and dispatch at runtime via `CPU_SUPPORTS("avx2")` alongside
`vole_parameters.c`, or update `README.txt:10-12` and
`Optimized_Implementation/<set>/CMakeLists.txt:21-22` to state that
`Optimized_Implementation` requires AVX2 on x86-64 Linux (and gate
`SDITH_SRCS_AVX2` on `NOT USE_REFERENCE_CODE_ONLY` if that flag is intended for
full portable builds).

## Reproduction

```sh
python3 SDitH/reproduce_sdith_13.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-13
```
