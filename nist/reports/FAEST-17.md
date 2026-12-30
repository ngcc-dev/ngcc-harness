# FAEST-17 — Low: Optimized QuickSilver constraint builder allocates 125–495 KiB stack frames and crashes signing and verification on constrained thread stacks

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: AVX2 implementation (and shared AArch64 source) on constrained thread stacks, all 12 parameter sets
Discovery: Moderate
Exploitation: Deterministic SIGSEGV stack-overflow crash in AVX2 signing and unauthenticated verification on constrained thread stacks (128–384 KiB on tested sets); no forgery or key recovery
Remediation: Local
Credit: Freeman Slaughter, with AI assistance; independent verification and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

## Defect

In `Additional_Implementations/avx2` (and byte-identically in source across
`Additional_Implementations/aarch64`), QuickSilver OWF circuit evaluation in
`owf_constraints`
(`owf_proof.inc:119-124`)
allocates three full expanded-round-key QuickSilver MAC arrays simultaneously as
automatic stack locals during both signing (`verifier = false`) and verification
(`verifier = true`):

```cpp
auto round_key_bits =
    state->template const_gf2_array<8 * OC::OWF_BLOCK_SIZE*(OC::OWF_ROUNDS + 1)>();
auto round_key_bytes =
    state->template const_gfsecpar_array<OC::OWF_BLOCK_SIZE*(OC::OWF_ROUNDS + 1)>();
auto round_key_bytes_sq =
    state->template const_gfsecpar_array<OC::OWF_BLOCK_SIZE*(OC::OWF_ROUNDS + 1)>();
```

Two implementation choices inflate this stack frame well beyond the live circuit
state:

1. **Unused Round 1 (`v1`) `round_key_bytes_sq` local (`5.5`–`30` KiB):**
    `round_key_bytes_sq` is declared alongside the other round-key arrays and
    forwarded to `enc_constraints`. On the v2/v3 branches used here,
    `enc_constraints` calls `enc_constraints_v2` / `enc_constraints_v3` without
    this argument; only the `if constexpr` v1 `else` branch forwards it to
    `enc_constraints_v1`. It is simply unused on the v2/v3 paths—there is no
    `(void)` cast (`owf_proof.inc:67-82`).
2. **Temporary C stack array `out[len]` before `std::to_array(out)`
    (`+44`–`180` KiB when inlined):**
    `const_gf2_array<len>()` and `const_gfsecpar_array<len>()`
    (`quicksilver.hpp:445-471`)
    materialize a raw C stack array `out[len]`, populate it with `std::fill`,
    and copy it out into `std::array` via `std::to_array(out)` rather than
    initializing a single array in place:

        template <size_t len, size_t deg = 1>
        inline std::array<quicksilver_gf2<quicksilver_state, deg>, len>
        const_gf2_array(poly1 val = 0) const
        {
            quicksilver_gf2<quicksilver_state, deg> out[len];
            std::fill(std::begin(out), std::end(out), quicksilver_gf2<quicksilver_state, deg>(val, this));
            return std::to_array(out);
        }

    When inlined into `owf_constraints` under `-O3`, the temporary `out[n_bits]`
    for `round_key_bits` (`45,056`–`184,320` B) adds a second copy of the largest
    array to `owf_constraints`'s own frame (`101,552` B on `faest_128f`,
    `430,912` B on `faest_em_256f`), on top of which `owf_constraints` calls
    `key_sched_constraints` (`24,560` B on 128-bit sets) and `enc_constraints_v3`
    (`20,192`–`58,784` B).

Across the twelve Round 3 parameter sets, peak call-chain stack demand spans
**~126–137 KiB** on the four 128-bit sets to **~486–495 KiB** on
`faest_em_256{s,f}`:

| Parameter sets | `n_bytes` / `n_bits` | `round_key_bits` | `round_key_bytes` (P / V) | Unused `round_key_bytes_sq` (P / V) | 3 locals + `const_gf2_array` temp (P) | Peak `owf_constraints` + callee (`g++ -O3 -fstack-usage`) |
|---|---:|---:|---:|---:|---:|---:|
| `faest_128{s,f}`, `faest_em_128{s,f}` | `176` / `1,408` | `45,056` B | `5,632` / `5,632` B | `5,632` / `5,632` B | `101,376` B (`99.0` KiB) | `126,112` B (`123.2` KiB, + `faest_verify` `2.6` KiB / `faest_sign` `6.0` KiB -> **~126–129 KiB**; monolithic `api.cpp` **~129–137 KiB**) |
| `faest_192{s,f}` | `208` / `1,664` | `79,872` B | `13,312` / `9,984` B | `13,312` / `9,984` B | `186,368` B (`182.0` KiB) | ~`218` KiB |
| `faest_256{s,f}` | `240` / `1,920` | `92,160` B | `15,360` / `11,520` B | `15,360` / `11,520` B | `215,040` B (`210.0` KiB) | ~`265` KiB |
| `faest_em_192{s,f}` | `312` / `2,496` | `119,808` B | `19,968` / `14,976` B | `19,968` / `14,976` B | `279,552` B (`273.0` KiB) | ~`316` KiB |
| `faest_em_256{s,f}` | `480` / `3,840` | `184,320` B | `30,720` / `23,040` B | `30,720` / `23,040` B | `430,080` B (`420.0` KiB) | `489,696` B (`478.2` KiB, + `faest_sign` `8,160` B = **`497,856` B / `486.2` KiB**; monolithic `api.cpp` **`507,072` B / `495.2` KiB**) |

By contrast, `Reference_Implementation` heap-allocates its QuickSilver round-key
tags/keys (`BFSSS_ALLOC` in `faest_aes_{128,192,256}.c`) and executes both
`crypto_sign` and `crypto_sign_open` comfortably within a 64 KiB thread stack.
On deployments with constrained worker-thread stacks — such as musl libc's
128 KiB default `pthread` stack (Alpine Linux containers) or 256–384 KiB
language-runtime/coroutine/embedded thread pools — in the tested configurations,
invoking unmodified `avx2` `crypto_sign` or `crypto_sign_open` (verification is
reachable unauthenticated by a caller checking a candidate signature) overflows
the thread stack into the guard page and terminates the process with `SIGSEGV`;
other parameter sets are source/compile-time-size derived, not runtime-tested.

## Evidence

`FAEST/reproduce_faest_17.py` verifies the defect statically across all 36
submitted directories and dynamically on clean-checkout `avx2` and
`Reference_Implementation` builds in a temporary directory:

1. **Source pins and 12-set compile-time size audit:** pins SHA-256 digests of
    `owf_proof.inc`, `owf_proof.hpp`, `quicksilver.hpp`, `owf_proof_enc_v3.inc`,
    `owf_proof_key_sched.inc`, and `api.hpp` across all 12 `avx2` and all 12
    `aarch64` directories (plus `faest_impl.c` and `faest_aes_{128,192,256}.c`
    across all 12 `Reference_Implementation` directories), compiles a C++23
    `sizeof` probe across all 12 `v3::faest_*` parameter sets matching the table
    above, and records `g++ -O3 -fstack-usage` frame sizes on `avx2`
    `faest_128f` (`owf_constraints` `101,552` B + `key_sched_constraints`
    `24,560` B = `126,112` B) and `avx2` `faest_em_256f` (`owf_constraints`
    `430,912` B + `enc_constraints_v3` `58,784` B = `489,696` B).
2. **Constrained-`pthread`-stack runtime witnesses and controls:** executes
    `crypto_sign` and `crypto_sign_open` inside isolated child processes on
    worker threads configured via `pthread_attr_setstacksize`:

| Build | Parameter set | `64` KiB stack | `128` KiB stack (`sign` / `open`) | `256` KiB stack | `384` KiB stack (`sign` / `open`) | `512` KiB stack |
|---|---|---|---|---|---|---|
| Unmodified `Reference_Implementation` | `faest_128f` | `PASS` (`rc = 0`) | — | — | — | — |
| Unmodified `Additional_Implementations/avx2` | `faest_128f` | — | **`SIGSEGV` / `SIGSEGV`** | `PASS` (`rc = 0`) | — | — |
| Unmodified `Additional_Implementations/avx2` | `faest_em_256f` | — | — | — | **`SIGSEGV` / `SIGSEGV`** | `PASS` (`rc = 0`) |
| Repaired `avx2` (`std::unique_ptr` `owf_constraints` buffers) | `faest_128f` | — | **`PASS` / `PASS`** (byte-identical sig) | — | — | — |
| Repaired `avx2` (`std::unique_ptr` `owf_constraints` buffers) | `faest_em_256f` | — | **`PASS` / `PASS`** (byte-identical sig) | — | **`PASS` / `PASS`** (byte-identical sig) | — |

## Classification and limits

Low / Confirmed / Implementation under the project classification policy:

- **Severity rationale:** deterministic memory-exhaustion crash (`SIGSEGV` on
    the thread stack guard page) in both `crypto_sign` and `crypto_sign_open` on
    constrained worker-thread stacks. Executed witnesses cover `faest_128f` at
    `128` KiB and `faest_em_256f` at `384` KiB; other sets are compile-time-size
    derived. A `128` KiB stack matches musl's default `pthread` size as a deployment
    example, but musl itself was not tested. No signature forgery or secret-key
    recovery was shown.
- **Scope limits:** the unmodified AVX2 `256` KiB (`faest_128f`) and `512` KiB
    (`faest_em_256f`) thread-stack controls and `Reference_Implementation`
    `faest_128f` `64` KiB control pass. A default 8 MiB process stack was not
    separately executed, so no default-stack unaffected claim is made.
    `Additional_Implementations/aarch64` compiles the byte-identical
    `owf_proof.inc` and `quicksilver.hpp` templates (pinned across all 12
    `aarch64` directories) and was not executed locally on AArch64 hardware.

## Proposed fixes

Eliminate the unused `v1` `round_key_bytes_sq` local from `owf_constraints`,
construct `std::array` directly in `const_gf2_array` / `const_gfsecpar_array`
without an intermediate C stack array `out[len]`, and place `owf_constraints`'s
expanded round-key MAC workspace (`45`–`246` KiB) in RAII heap storage (with
explicit zeroization on prover destruction per [FAEST-8](/nist/reports/FAEST-8.html)). In our
clean-checkout control, moving `owf_constraints`'s round-key arrays into a
`std::unique_ptr`-managed struct reduces `owf_constraints`'s own `-O3` stack
frame from `101.5`–`430.9` KiB to `48`–`1,096` bytes (`<= 1.1` KiB) and allows
both `avx2` `faest_128f` and `avx2` `faest_em_256f` to sign and verify within a
`128` KiB `pthread` stack while producing byte-identical signatures.

## Reproduction

Requires 64-bit Linux x86-64 with AVX, AVX2, BMI1, BMI2, FMA, MOVBE, ABM,
POPCNT, F16C, RDRAND, FSGSBASE, AES-NI, and PCLMULQDQ; `gcc`, `g++` (`-std=c++23`),
POSIX `pthread`, and OpenSSL `libcrypto` development headers; exits `77` (`SKIP`)
cleanly if any prerequisite is absent. Builds strictly in a temporary directory
and leaves `submission/` untouched.

```sh
python3 FAEST/reproduce_faest_17.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-17
```
