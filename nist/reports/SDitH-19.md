# SDitH-19 — High: 32-bit SHAKE BitLength wraps at 512 MiB on non-default ILP32+int128 builds; target support unconfirmed

Severity: High
Status: Probable
Layer: Implementation
Affected: Reference and Optimized ILP32 bundled-Keccak builds with int128 enabled, all 12 sets (target support unconfirmed)
Discovery: Moderate
Exploitation: Independent wasm32 (cat1_fast, cat3_fast) and Spike RV32 -fforce-enable-int128 + Zicclsm (cat1_fast) runs accept 512 MiB-aliased messages; standard i386/Cortex-M4/default-RV32 fail on __uint128_t
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (root cause, independent wasm32 and RV32 Spike verification, and remediation analysis); Freeman Slaughter, with AI assistance (independent discovery and x32 code-generation analysis)
Date: 2026-12-31

## Defect

Across all 24 `Reference_Implementation` and `Optimized_Implementation`
directories, SDitH wraps its bundled eXtended Keccak Code Package (XKCP)
sequential hash interface in
`src/sdith_prng.c:165-213`.
Every byte-to-bit length conversion shifts a 64-bit byte count left by 3 and
passes the result directly as `BitLength` to `Keccak_HashUpdate` or
`Keccak_HashSqueeze`, where `BitLength` is defined as target `size_t` in
`lib/sha3/KeccakHash.h:31`:

```c
// lib/sha3/KeccakHash.h:31
typedef size_t BitLength;

// src/sdith_prng.c:165-172
EXPORT void xof_seed_shake128(xof_ctx* xof, const void* in, uint64_t in_bytes) {
  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;
  Keccak_HashUpdate(inst, in, in_bytes << 3);
}
EXPORT void xof_seed_shake256(xof_ctx* xof, const void* in, uint64_t in_bytes) {
  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;
  Keccak_HashUpdate(inst, in, in_bytes << 3);
}
```

The same unchunked `<< 3` conversion into `BitLength` appears in the six sibling
wrappers `xof_output_shake128`, `xof_output_shake256`,
`xof_init_and_seed_shake128`, `xof_init_and_seed_shake256`,
`xof_finalize_and_output_shake128`, and `xof_finalize_and_output_shake256` at
`src/sdith_prng.c:185,189,196,201,207,212`.
Both `Reference_Implementation`
(`src/vole_parameters.c:46,88,130`)
and `Optimized_Implementation`
(`src/vole_parameters_avx2.c:46,88,130`)
bind `vole_params->xof` to `xof_shake128` (Category I) and `xof_shake256`
(Categories III and V).

During both signing
(`src/sdith_signature.c:470-477`)
and verification
(`src/sdith_signature.c:784-792`),
`Hash_piop` absorbs the caller's entire message in a single `xof_seed` call
without hashing `message_bytes` separately:

```c
par.vole_params.xof.xof_seed(&verif_hash_piop_ctx, message, message_bytes);
par.vole_params.xof.xof_finalize_and_output(&verif_hash_piop_ctx, verif_hash_piop, 2 * par.lambda_bytes);
VERIFY_OR_FAIL(memcmp(verif_hash_piop, sign.hash_piop, 2 * par.lambda_bytes) == 0, "invalid hash_piop");
```

On any target ABI with 32-bit `size_t` (`sizeof(size_t) == 4`), `in_bytes << 3`
is evaluated in `uint64_t` and then truncated modulo `2^32` bits when converted
to `BitLength`, wrapping every `2^29 = 536,870,912` bytes (512 MiB). Inside
`lib/sha3/KeccakHash.c:38-41`,
`Keccak_HashUpdate` divides that truncated `databitlen` by `8` and passes
`databitlen / 8 = message_bytes mod 2^29` to `KeccakWidth1600_SpongeAbsorb`:

- Given a single valid signature `sig` on any message `M` of length
  `0 <= L < 2^29`, appending any `2^29`-byte suffix `X` forms `M' = M || X` of
  length `L + 2^29` without access to the secret key.
- Because `((L + 2^29) << 3) mod 2^32 == L << 3`, `Keccak_HashUpdate` absorbs
  only the initial `L` bytes (`M`) and ignores all `2^29` bytes of `X`, so
  `verif_hash_piop` equals `sign.hash_piop` and `sdith_verify` returns `1`.
- In the NIST attached-signature wrapper
  (`generator/sign.c:54-63`),
  `*mlen = smlen - CRYPTO_BYTES = L + 2^29` is strictly below `2^32`, so
  `memcpy(m, sm, *mlen)` at line `60` experiences no 32-bit `size_t` truncation:
  `crypto_sign_open` copies all `L + 2^29` bytes of `M || X` into the caller's
  output buffer `m`, sets `*mlen = L + 2^29`, receives `res == 1` from
  `sdith_verify` at line `61`, and returns `0`.

### 32-bit target boundary and supported-target limitation

Standard 32-bit targets under default compiler flags — including `i386`
(`-m32`), 32-bit ARMv7-M Cortex-M4 (`--target=armv7m-none-eabi -mcpu=cortex-m4`),
and default 32-bit RISC-V `RV32` (`--target=riscv32-unknown-elf -march=rv32imafd -mabi=ilp32d`)
— **fail at compile time** before reaching `xof_seed_shake*` because SDitH uses
GCC/Clang `__uint128_t` unconditionally in
`lib/aes/aes128_ctrle.h:68`,
`src/sdith_prng_private.h:13`,
and
`src/vole_private.h:50,61,65`.

Reaching the 32-bit `BitLength` truncation therefore requires an ILP32 target
configuration that provides 16-byte `__uint128_t` storage alongside 4-byte
`size_t`:

- **WebAssembly `wasm32`:** provides 4-byte `size_t` and 16-byte `__uint128_t`
  storage by default (`i32.wrap_i64` followed by `i32.shl` by `3`), lowering
  128-bit shifts via compiler-rt helpers (`__ashlti3`, `__lshrti3`).
- **32-bit RISC-V `RV32` with Clang `-fforce-enable-int128`:** rejects default
  compilation on `__uint128_t`, and even when compiled with non-default
  `-fforce-enable-int128` (`slli a2, a2, 3; tail Keccak_HashUpdate`, discarding
  the upper 32-bit argument register `a3`), traps on strict-alignment
  `rv32imafd` hardware/simulators (`mcause = 4`, `Load address misaligned` at
  byte residue `7 mod 8` inside `KeccakP-1600-opt64.c`, cross-confirming
  [SDitH-17](/nist/reports/SDitH-17.html) Site 2). Execution completes only when both non-default
  `-fforce-enable-int128` and RISC-V `Zicclsm` hardware misaligned-access
  support (`rv32imafd_zicclsm`) are enabled.
- **Linux x86-64 `x32` (`--target=x86_64-linux-gnux32`):** combines 32-bit
  `size_t` (`shll $3, %edx` / `leal (,%rdx,8), %edx`) with native 64-bit x86-64
  registers (`__uint128_t` enabled by default); verified here at assembly
  generation only, without a linked `x32` sysroot or execution. AArch64 ILP32
  and MIPS `n32` were not built or run.

Neither the NIST call (which names x64 and ARM Cortex-M4 reference platforms)
nor SDitH's `README.txt`, `CMakeLists.txt`, or specification names `wasm32`,
`RV32 -fforce-enable-int128`, `x32`, AArch64 ILP32, or MIPS `n32` as supported
submission targets. That unsupported-target boundary — unlike
[FAEST-9](/nist/reports/FAEST-9.html), whose portable C builds cleanly on standard
ILP32 targets without `__uint128_t` — is the material gap behind the
**High / Probable** rating.

For scale, NIST's minimum acceptability rules require support for messages up to
`2^63` bits (`2^60` bytes; Call for Proposals §3, pp. 12–13). The `2^29`-byte
(512 MiB = `2^32`-bit) wrap sits `2^31` times below that bound. Standard 64-bit
LP64 builds (`sizeof(size_t) == 8`) wrap `BitLength` only at `2^61` bytes
(`2^64` bits), above NIST's `2^60`-byte limit (though LP64 builds remain subject
to the ~4 GiB bundled-XKCP `CVE-2022-37454` sponge bug in
[SDitH-18](/nist/reports/SDitH-18.html)).

## Evidence

`reproduce_sdith_19.py` verifies **504** pinned SHA-256 file digests across all
24 `Reference_Implementation` and `Optimized_Implementation` directories
(including all 26 compiled `Reference_Implementation` core C files across all 12
parameter sets, `generator/sign.c`, `generator/api.h`, and Optimized
`src/vole_parameters_avx2.c`), all eight `<< 3` shift sites, the
signing/verification message path, multi-target 32-bit compiler behavior, and
independent end-to-end runtime witnesses.

In both `wasm32` (Node.js) and bare-metal `RV32` (`spike`), the submitted core C
files and `generator/sign.c` are compiled **unmodified**, while the test harness
supplies custom freestanding C headers, deterministic `randombytes`,
overflow- and bounds-checked bump allocators (`heap_overflow == 0` and
`heap_high_water <= heap_limit` gated on every run), memory/string/math shims,
and compiler-rt shift/conversion helpers (`sizeof(__uint128_t) == 16` reflects
16-byte storage, not native 128-bit instructions):

| Target and configuration | Executed / verified result |
|---|---|
| Standard 32-bit `i386`, ARMv7-M Cortex-M4 (`armv7m-none-eabi`), and default `RV32` (`riscv32-unknown-elf`) | Compile-time failure on unguarded `__uint128_t` verified across all three targets |
| Optimized `x32` (`x86_64-linux-gnux32`) | Assembly generation verified (`32`-bit shift into `%edx` before `Keccak_HashUpdate`); not linked or executed |
| `wasm32` Reference `cat1_fast` (SHAKE128, Table 4 main hash-grinding set, independent core build) | Honest `M = "SDitH"` (`5` B) signs and verifies (`0` / `1`); appending `2^29` B (`536,870,917` B total) is accepted by `sdith_verify` (`1`) and `crypto_sign_open` (`0`, recovering all `536,870,917` B); `+1` B and `+(2^29 - 1)` B suffixes are rejected; same-length `536,870,917` B `0xA5^(2^29) -> 0x5A^(2^29)` substitution is accepted (`1` / `0`), proving hashing `message_bytes` alone is insufficient |
| `wasm32` Reference `cat3_fast` (SHAKE256, Table 4 main hash-grinding set, independent core build) | Honest verification (`0` / `1`) and the `5 + 2^29`-byte appended-suffix verification (`sdith_verify == 1`, `crypto_sign_open == 0`, `opened_mlen == 536,870,917`) pass; `+1` B and `+(2^29 - 1)` B negative controls are rejected |
| Bare-metal `RV32` (`-fforce-enable-int128`) in `spike`: strict `rv32imafd` vs. `rv32imafd_zicclsm`, Reference `cat1_fast` | Assembly confirms `slli a2, a2, 3; tail Keccak_HashUpdate`; strict-alignment `rv32imafd` traps with `mcause = 4` at residue `7 mod 8` ([SDitH-17](/nist/reports/SDitH-17.html) Site 2); `rv32imafd_zicclsm` signs and verifies honest `M` (`0`) and accepts the `5 + 2^29`-byte suffix in both `sdith_verify` (`1`) and `crypto_sign_open` (`0`, `opened_mlen == 536,870,917`) while rejecting `+1` B (`0` / `1`) |
| Native 64-bit LP64 Reference `cat1_fast` control | Honest `5` B and `5 + 2^29` B messages verify; both the appended `2^29` B suffix and same-length `2^29` B substitution are rejected (`sdith_verify == 0`, `crypto_sign_open == 1`) |
| Repaired chunked-update `wasm32` (`cat1_fast`, `cat3_fast`) and `RV32` `rv32imafd_zicclsm` (`cat1_fast`) controls | `wasm32` honest messages verify (`0` / `1`) while all `5 + 2^29` B appended-suffix and same-length substitution cases are rejected (`0` / `1`); `RV32` repaired build verifies honest sign/open, `+1` B rejection, and `> SIZE_MAX` wrapper-length rejection (`-1`) |

## Classification and limits

**High / Probable / Implementation** under the classification policy:

- **Executed mechanism versus target support:** the modulo-`2^29`-byte length
  aliasing and its one-signature `512 MiB` message-extension and same-length
  substitution consequences are independently executed and confirmed in custom
  freestanding `wasm32` (`cat1_fast` and independent `cat3_fast`) and `RV32`
  (`-fforce-enable-int128` + `Zicclsm`, `cat1_fast`) environments. However,
  standard 32-bit `i386`, ARMv7-M Cortex-M4, and default `RV32` builds reject
  SDitH at compile time on `__uint128_t`, and neither NIST nor the submission
  establishes `wasm32`, `RV32 -fforce-enable-int128`, or `x32` as supported
  targets. That unsupported-target gap keeps the finding **High / Probable**
  rather than `Critical / Confirmed`.
- **Main versus alternative parameter sets:** specification §4.3 designates the
  six hash-grinding parameter sets in Table 4 (including `cat1_fast` and
  `cat3_fast`) as **main instances** and the six cipher-grinding sets in Table 5
  (`*_cipherpow`) as **alternative instances**. Runtime witnesses cover the two
  recommended main sets `cat1_fast` and `cat3_fast`; the remaining four main
  sets and six alternative sets share byte-identical `src/sdith_prng.c`,
  `lib/sha3/KeccakHash.h`, `src/sdith_signature.c`, and `generator/sign.c`
  sources (pinned across all 24 directories) without separate runtime execution.
- **Other ABIs:** Optimized `x32` is assembly-verified only; AArch64 ILP32 and
  MIPS `n32` were not tested. Standard 64-bit LP64 builds do not wrap at 512 MiB
  (see [SDitH-18](/nist/reports/SDitH-18.html) for the separate ~4 GiB bundled-XKCP bug).

## Remediation

**Why hashing a fixed-width `message_bytes` length field alone is insufficient:**
merely absorbing `uint64_t message_bytes` into `Hash_piop` does **not** prevent
message substitution on `>= 512 MiB` inputs. Whenever an honest signer on a
32-bit `size_t` target signs a message `M || X_1` of length `L + 2^29`
(`0 <= L < 2^29`), `BitLength` truncation causes `Keccak_HashUpdate` to ignore
`X_1` completely; replacing `X_1` with any `2^29`-byte `X_2 != X_1` keeps
`message_bytes = L + 2^29` identical and still collides under any length-prefixed
or length-suffixed transcript hash, as confirmed by the `cat1_fast` same-length
substitution test.

A complete fix requires all three local changes:

1. **Chunk `Keccak_HashUpdate` and `Keccak_HashSqueeze` calls in `src/sdith_prng.c`:**
   absorb and squeeze in blocks of at most `(~(BitLength)0) >> 3` (`0x1fffffff`
   bytes on 32-bit `BitLength`), or call the byte-oriented
   `KeccakWidth1600_SpongeAbsorb` / `KeccakWidth1600_SpongeSqueeze` interface
   directly:

```c
static void keccak_update_bytes_chunked(Keccak_HashInstance* inst, const void* in, uint64_t in_bytes) {
  const uint8_t* ptr = (const uint8_t*)in;
  const uint64_t max_chunk = (uint64_t)((~(BitLength)0) >> 3);
  while (in_bytes > max_chunk) {
    Keccak_HashUpdate(inst, ptr, (BitLength)max_chunk << 3);
    ptr += (size_t)max_chunk;
    in_bytes -= max_chunk;
  }
  Keccak_HashUpdate(inst, ptr, (BitLength)in_bytes << 3);
}
```

2. **Guard 64-bit lengths against `SIZE_MAX` on 32-bit targets:** in
   `generator/sign.c`, reject `mlen > SIZE_MAX - CRYPTO_BYTES` in `crypto_sign`
   and `(smlen - CRYPTO_BYTES) > SIZE_MAX` in `crypto_sign_open` before `memcpy`,
   and reject `message_bytes > SIZE_MAX` at the `sdith_sign` / `sdith_verify`
   entry points when `sizeof(size_t) < sizeof(uint64_t)`.
3. **Patch `CVE-2022-37454` in `lib/sha3/KeccakSponge.inc` and
   `lib/sha3/KeccakSpongetimes4.inc` ([SDitH-18](/nist/reports/SDitH-18.html)):** compare
   `dataByteLen - i > rateInBytes - instance->byteIOIndex` via subtraction before
   casting `partialBlock` to `unsigned int`.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_19.py
```

Requires Python 3 on a 64-bit host, `clang` with `--target=wasm32` support,
`wasm-ld`, Node.js (`node`) able to allocate a 1.25 GiB `WebAssembly.Memory`,
and a host 64-bit C compiler (`gcc` or `cc`) for the LP64 control (exits `77` /
`SKIP` if unavailable); additionally runs the `i386`, ARMv7-M Cortex-M4, and
`RV32` compiler checks plus bare-metal `RV32` `spike` execution (`ld.lld` +
`spike`) whenever those tools are present on `PATH`. All builds and temporary
repairs run in a temporary directory and leave `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-19
```
