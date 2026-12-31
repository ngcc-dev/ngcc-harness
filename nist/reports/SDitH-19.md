# SDitH-19 — High: 32-bit SHAKE BitLength wraps at 512 MiB; recommended-set Critical impact awaits target validation

Severity: High
Status: Probable
Layer: Implementation
Affected: Reference/Optimized ILP32 bundled-Keccak builds, all 12 main/alternative sets (target support unconfirmed)
Discovery: Moderate
Exploitation: Initial custom wasm32 runs reported one-signature 512 MiB suffix forgery on main cat1_fast/cat3_fast; supported-target status and independent cat3 runtime remain unconfirmed
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (root cause, initial custom-runtime wasm32 execution, and remediation analysis); Freeman Slaughter, with AI assistance (independent discovery and x32 code-generation analysis)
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
  `0 <= L < 2^29`, an attacker without the secret key appends any chosen
  `2^29`-byte suffix `X` to form `M' = M || X` of length `L + 2^29`.
- Because `((L + 2^29) << 3) mod 2^32 == L << 3`, `Keccak_HashUpdate` absorbs
  only the initial `L` bytes (`M`) and ignores all `2^29` bytes of `X`, so
  `verif_hash_piop` equals `sign.hash_piop` and `sdith_verify` returns `1`.
- In the NIST attached-signature wrapper
  (`generator/sign.c:54-63`),
  `*mlen = smlen - CRYPTO_BYTES = L + 2^29` is strictly below `2^32`, so
  `memcpy(m, sm, *mlen)` at line `60` experiences no 32-bit `size_t` truncation:
  `crypto_sign_open` copies all `L + 2^29` forged bytes of `M || X` into the
  caller's output buffer `m`, sets `*mlen = L + 2^29`, receives `res == 1` from
  `sdith_verify` at line `61`, and returns `0`.

### Target boundary and supported-target limitation

Legacy 32-bit register targets such as `i386` and 32-bit ARM (`-m32`) fail at
compile time before reaching `xof_seed_shake*` because SDitH uses GCC/Clang
`__uint128_t` unconditionally in
`lib/aes/aes128_ctrle.h:68`,
`src/sdith_prng_private.h:13`,
and
`src/vole_private.h:50,61,65`.
WebAssembly `wasm32` and Linux x86-64 `x32` can instead combine 32-bit `size_t`
with 16-byte `__uint128_t` storage. That storage size does **not** imply native
128-bit instructions: the initial `wasm32` harness supplied custom compiler
helpers and a freestanding runtime. The `x32` check is assembly generation only,
not a linked or executed Optimized build. AArch64 ILP32 and MIPS `n32` were not
built or run.

The NIST call and the submission README do not name `wasm32`, `x32`, AArch64
ILP32, or MIPS `n32` as supported SDitH targets. NIST's message-size requirement
therefore establishes the relevance of the wrap **if** such an ILP32 target is
supported; it does not itself establish that target-support premise. This is the
material gap behind the interim **High / Probable** classification.

For scale, NIST's minimum acceptability rules require support for messages up to
`2^63` bits (`2^60` bytes; Call for Proposals §3, pp. 12–13). The `2^29`-byte
(512 MiB = `2^32`-bit) wrap sits `2^31` times below that bound. Standard 64-bit
LP64 builds (`sizeof(size_t) == 8`) wrap `BitLength` only at `2^61` bytes
(`2^64` bits), above NIST's `2^60`-byte limit (though LP64 builds remain subject
to the ~4 GiB bundled-XKCP `CVE-2022-37454` sponge bug in
[SDitH-18](/nist/reports/SDitH-18.html)). Compare the sibling bundled-XKCP 32-bit `BitLength`
finding in [FAEST-9](/nist/reports/FAEST-9.html), whose target scope is separately
assessed there.

## Evidence

`reproduce_sdith_19.py` directly checks **228** pinned SHA-256 file digests across
all 24 `Reference_Implementation` and `Optimized_Implementation` directories,
all eight `<< 3` shift sites, the signing/verification call path, `wasm32`
assembly, and optional `i386` rejection and Optimized `x32` assembly. These
source and code-generation checks establish the narrowing mechanism.

The initial custom-runtime harness reported the following end-to-end results.
They are labeled **Probable**, not independently confirmed: the memory-heavy
witness was not rerun during counter-review and no standalone JSON result
artifact was retained for independent inspection. “Unmodified” applies to the
submitted core C files and `generator/sign.c`, not to the complete execution
environment. The harness supplied custom freestanding headers, deterministic
`randombytes`, bump-allocator `malloc`/`calloc`/`free`, memory/string/math shims,
compiler helpers, and the Node.js host. In particular, `sizeof(__uint128_t) ==
16` checks storage size only.

| Initial custom-runtime target | Reported result |
|---|---|
| `wasm32` Reference `cat1_fast` (SHAKE128, recommended main hash-grinding set) | Honest `M = "SDitH"` verified; appending `2^29` bytes to `(M \|\| sig)` was reported accepted by both `sdith_verify` and `crypto_sign_open`; +1-byte and `2^29 - 1`-byte suffix controls were rejected; same-length suffix substitution was reported accepted |
| `wasm32` Reference `cat3_fast` (SHAKE256, recommended main hash-grinding set) | Honest verification and the appended-suffix forgery were reported accepted; negative controls were reported rejected |
| Native LP64 Reference `cat1_fast` control | The same appended-suffix and same-length substitutions were reported rejected |
| Temporary chunked-update repaired `wasm32` controls | Honest messages were reported accepted and the forgery/substitution cases rejected |

The initial `cat3_fast` run reused `cat1_fast` core objects after comparing 27
core files byte-for-byte and used the `cat3_fast` generator/API files. The script
now builds the `cat3_fast` core independently and adds allocator overflow,
bounds, and high-water checks; **that packaging correction has not been rerun**.
No alternative cipher-grinding set, linked Optimized `x32` binary, AArch64 ILP32
target, or MIPS `n32` target was executed.

## Classification and limits

**High / Probable / Implementation** under the classification policy:

- **Mechanism versus deployment:** the modulo-`2^29`-byte aliasing mechanism is
  source-confirmed. The initial custom-runtime witness supplies strong support
  for a one-signature forgery path, but supported-target inclusion and an
  independently packaged `cat3_fast` runtime witness remain unchecked. That is a
  well-supported path with a material gap (High / Probable), not an unqualified
  confirmed break of every submitted build.
- **Recommended versus alternative sets:** specification Table 4 identifies the
  hash-grinding sets, including `cat1_fast` and `cat3_fast`, as **main
  instances**; Table 5 identifies the cipher-grinding sets as **alternative
  instances**. Only the two main sets were reported in the initial runtime
  witness. If a supported recommended-main-set target and independent runtime
  witness are validated, the rating can be upgraded to Critical for that scope.
  A demonstrated break confined to alternative sets would remain High.
- **Remaining coverage:** the other sets are source-pinned, not runtime-confirmed.
  Optimized `x32` evidence is code generation only. Standard LP64 builds do not
  wrap at 512 MiB. The separate bundled-XKCP issue remains SDitH-18.

## Remediation

**Why hashing a fixed-width `message_bytes` length field alone is insufficient:**
merely absorbing `uint64_t message_bytes` into `Hash_piop` does **not** prevent
EUF-CMA forgery on `>= 512 MiB` messages. Whenever an honest signer on a 32-bit
`size_t` target signs a message `M || X_1` of length `L + 2^29`
(`0 <= L < 2^29`), `BitLength` truncation causes `Keccak_HashUpdate` to ignore
`X_1` completely; an attacker can replace `X_1` with any `2^29`-byte `X_2 != X_1`
of **identical** `message_bytes = L + 2^29` and pass any length-prefixed or
length-suffixed transcript check whenever the truncated hash input collides;
the initial custom-runtime harness reported this same-length substitution case.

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
and a host 64-bit C compiler (`gcc` or `cc`) for the LP64 control; exits `77`
(`SKIP`) if any prerequisite is unavailable. All compilation and temporary
repairs run in a temporary directory and leave `submission/` untouched. The
custom runtime is test scaffolding, not evidence that NIST or the submitters
support `wasm32` or `x32`; a PASS from this script does not by itself change
the report's Probable status.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-19
```
