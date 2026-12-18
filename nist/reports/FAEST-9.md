# FAEST-9 — Critical: 32-bit SHAKE bit-length shift wraps at 512 MiB and enables one-signature EUF-CMA forgery

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All twelve Reference_Implementation parameter sets (identical hash_shake.h, sha3/KeccakHash.h, and Makefile across all 12 directories; FAEST-128s executed) when built for 32-bit size_t (ILP32) targets using the default bundled sha3/ backend; 64-bit LP64 builds wrap only at 2^61 bytes (above NIST's 2^63-bit requirement); Additional_Implementations/{avx2,aarch64} carry a latent `bytes * 8` shift in hash.hpp:40,55,76,109 without a supported ILP32 build
Discovery: Moderate
Exploitation: Deterministic one-signature new-message EUF-CMA forgery on 32-bit size_t targets: appending 2^29 bytes (512 MiB) to a validly signed message M yields a distinct message M || X accepted by both `faest_*_verify` and crypto_sign_open
Remediation: Local
Credit: math14f (root cause reported in faest-sign/faest-ref#38); Freeman Slaughter (pinned end-to-end attack on the Round 3 submission); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-16

## Defect

In `Reference_Implementation`, the default per-set
`Makefile` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/Makefile#L4`)
sets `-DHAVE_OPENSSL` (for AES) without `-DWITH_SHAKE_OPENSSL`, selecting the
bundled XKCP `sha3/` backend in
`hash_shake.h:134-183` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/hash_shake.h#L134`).
Both `hash_update` and `hash_squeeze` multiply byte lengths by 8 in `size_t`
before passing them as `BitLength` to XKCP:

- `hash_shake.h:167-169` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/hash_shake.h#L167`):
  `Keccak_HashUpdate(ctx, data, size << 3);`
- `hash_shake.h:175-177` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/hash_shake.h#L175`):
  `Keccak_HashSqueeze(ctx, buffer, buflen << 3);`
- `sha3/KeccakHash.h:31` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/sha3/KeccakHash.h#L31`):
  `typedef size_t BitLength;`

During both signing and verification, `hash_mu`
(`faest_impl.c:155-164` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/faest_impl.c#L155`))
hashes the entire message in a single `H2_update(&h1_ctx, msg, msglen)` call
that routes directly to `hash_update`. On any target with 32-bit `size_t`
(ILP32), `size << 3` wraps modulo `2^32` bits = `2^29` bytes (512 MiB).
Consequently, for any validly signed message `M` of length `L` and any
attacker-chosen `2^29`-byte suffix `X`, `hash_mu` computes the bit length
`(L + 2^29) << 3 == (L << 3) (mod 2^32)`, causing `Keccak_HashUpdate`
(`sha3/KeccakHash.c:38-41` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/sha3/KeccakHash.c#L38`))
to absorb only the first `L` bytes (`M`) and silently ignore all `2^29` bytes
of `X`. The original signature on `M` therefore verifies identically on the
distinct message `M || X`, yielding a deterministic one-signature EUF-CMA
forgery in both `faest_*_verify` and `crypto_sign_open` (which copies the full
`L + 2^29` bytes of `M || X` into the caller's output buffer).

Compounding this on 32-bit `size_t` targets, all 12
`Reference_Implementation/*/crypto_sign.c` files
(`crypto_sign.c:23-45` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/crypto_sign.c#L23`))
pass the NIST API's `unsigned long long` lengths (`mlen`, `m_length`) unchecked
to `size_t` parameters of `faest_*_sign` and `faest_*_verify`, silently
narrowing modulo `2^32` in addition to the `2^29`-byte shift wrap.

As a **latent** pattern in the 64-bit optimized trees, all 24
`Additional_Implementations/{avx2,aarch64}` directories share an identical
`hash.hpp` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128s/hash.hpp#L38`)
computing `bytes * 8` (`hash.hpp:40,55`), `size << 3` (`hash.hpp:76`), and
`buflen << 3` (`hash.hpp:109`) into `typedef size_t BitLength`
(`sha3/KeccakHash.h:31` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128s/sha3/KeccakHash.h#L31`)),
and narrow `unsigned long long` to `size_t` in
`api.hpp:52-74` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128s/api.hpp#L52`).
Because those optimized implementations do not ship a supported ILP32 build
configuration, they are not counted as affected here and are recorded only as a
latent length-conversion hazard.

NIST's minimum acceptability criteria require digital signature schemes to
support messages up to `2^63` bits (`2^60` bytes). On 32-bit `size_t` targets,
the `2^29`-byte (512 MiB) wrap occurs well below that bound. On 64-bit LP64
targets, `size << 3` wraps only at `2^61` bytes (`2^64` bits), above NIST's
`2^60`-byte requirement. Upstream prior art in `faest-sign/faest-ref#38` (by
`math14f`) previously reported the 32-bit `hash_shake.h` / `crypto_sign.c.in`
length overflow.

## Evidence

`reproduce_faest_9.py` verifies the defect at source, ILP32 code-generation,
and runtime levels:

1. **Source pins:** verifies pinned SHA-256 hashes of `hash_shake.h`,
   `sha3/KeccakHash.h`, and `Makefile` across all 12 `Reference_Implementation`
   directories (plus the latent `hash.hpp` and `sha3/KeccakHash.h` pattern
   across all 24 `Additional_Implementations/{avx2,aarch64}` directories);
   confirms every reference `Makefile` sets `-DHAVE_OPENSSL` without
   `-DWITH_SHAKE_OPENSSL`, confirms the `size << 3` shifts, and confirms
   unchecked `unsigned long long` to `size_t` narrowing in all 12
   `crypto_sign.c` files (and latently in `api.hpp`).
2. **Mandatory ILP32 codegen verification (`ilp32_codegen_verified`):**
   compiles a 32-bit `size << 3` probe using compiler-defined
   `typedef __SIZE_TYPE__ size_t` (with `_Static_assert(sizeof(size_t) == 4)`)
   via `gcc -m32 -O2 -std=c11 -nostdinc` (or
   `clang --target=i386-linux-gnu -O2 -std=c11 -nostdinc`) and verifies via
   `objdump -d` that the resulting `elf32-i386` object emits a 32-bit
   `shl $0x3,%eax` instruction wrapping modulo `2^32` bits (`2^29` bytes).
   This check is PASS-gated (`ilp32_codegen_verified == True`); if `objdump` or
   a compiler capable of emitting `elf32-i386` object code is unavailable, the
   reproducer exits `77` (`SKIP`).
3. **Runtime one-signature forgery witness (`FAEST-128s`):** when the host can
   link native `-m32` C binaries, `reproduce_faest_9.py` runs unmodified
   `Reference_Implementation/faest_128s` compiled with `-m32`
   (`witness_mode="native_ilp32"`). On LP64-only hosts without 32-bit libc
   multilib, it transparently runs an `ilp32_bitlength_model` build in a
   temporary copy of `Reference_Implementation/faest_128s` changing only
   `sha3/KeccakHash.h:31` to `typedef uint32_t BitLength;` (preserving exact
   32-bit `BitLength` truncation at the `Keccak_HashUpdate` boundary while
   keeping `hash_shake.h`, `faest_impl.c`, `faest_128s.c`, `crypto_sign.c`, and
   `sha3/*.c` untouched):
   - Signs 5-byte `M = "HELLO"` (`sign_rc == 0`, `orig_verify == 0`,
     `orig_crypto_sign_open == 0`).
   - Constructs `M || X` in an `mmap` buffer by appending `2^29 = 536,870,912`
     bytes of distinct suffix `X` with non-zero markers at the start (`0xA5`),
     midpoint (`0x5A`), and tail (`"FAEST9_512MIB_X!"`), total length
     `536,870,917` bytes.
   - Confirms `faest_128s_verify(pk, M || X, 536870917, sig, CRYPTO_BYTES) == 0`
     and `crypto_sign_open(out, &out_mlen, M || X || sig, ..., pk) == 0` with
     `out_mlen == 536,870,917` and all prefix and non-zero suffix markers intact
     (`tail_match == 1`).
4. **Repaired chunked-update control:** patching `hash_update` and
   `hash_squeeze` in a temporary copy of `hash_shake.h` to loop in chunks of at
   most `(~(BitLength)0) >> 3` (`0x1fffffff`) bytes keeps `M` valid
   (`orig_verify == 0`, `orig_crypto_sign_open == 0`) while rejecting `M || X`
   in both `faest_128s_verify` (`-1`) and `crypto_sign_open` (`-1`).

## Classification and limits

Critical / Confirmed / Implementation:

- **Severity rationale:** this is a demonstrated, deterministic, one-signature
  new-message EUF-CMA forgery on a recommended parameter set (`FAEST-128s`,
  extending by byte-identical source to all twelve `Reference_Implementation`
  sets) well within NIST's `2^63`-bit message-size requirement. The 32-bit
  `size_t` (ILP32) target, the default bundled `sha3/` backend, and the
  512 MiB (`2^29`-byte) message length are scope conditions rather than reasons
  to lower severity.
- **Scope limits:** only `Reference_Implementation/faest_128s` was executed;
  the remaining eleven `Reference_Implementation` sets are covered by identical
  `hash_shake.h`, `sha3/KeccakHash.h`, and `Makefile` hashes and identical
  `crypto_sign.c` structure. Standard 64-bit LP64 builds wrap only at `2^61`
  bytes (above NIST's `2^60`-byte requirement), and builds compiling with
  `-DWITH_SHAKE_OPENSSL` use byte-length `EVP_DigestUpdate` and are unaffected.
  `Additional_Implementations/{avx2,aarch64}` have the same `bytes * 8` shift
  latently in `hash.hpp`, without a supported ILP32 build.
- **Host caveat:** on LP64-only hosts without 32-bit libc multilib, the
  reproducer combines native `elf32-i386` codegen verification with a 32-bit
  `BitLength` model build (`witness_mode="ilp32_bitlength_model"`); on systems
  with 32-bit multilib installed, the same script automatically runs the
  unmodified `-m32` binary (`witness_mode="native_ilp32"`).

Remediation is local: chunk `Keccak_HashUpdate` and `Keccak_HashSqueeze` in
`hash_shake.h` (and defensively in `hash.hpp`) to `<= (~(BitLength)0) >> 3`
bytes per call — or invoke the byte-oriented `KeccakWidth1600_SpongeAbsorb` /
`KeccakWidth1600_SpongeSqueeze` API directly, or build with
`-DWITH_SHAKE_OPENSSL` — and reject `mlen` / `m_length` values exceeding
`SIZE_MAX` in `crypto_sign.c` and `api.hpp`.

## Proposed fixes

The upstream [`faest-sign/faest-ref#38`](https://github.com/faest-sign/faest-ref/issues/38)
report by math14f was addressed upstream by chunking message absorption at
`SIZE_MAX >> 3` in
[`e81c11f9a28ea16357c0bc2b125f200d841d23e0`](https://github.com/faest-sign/faest-ref/commit/e81c11f9a28ea16357c0bc2b125f200d841d23e0)
and adding wrapper checks in
[`df593753b1e7a56e68e705d74822f630cc1dee31`](https://github.com/faest-sign/faest-ref/commit/df593753b1e7a56e68e705d74822f630cc1dee31).
The chunking matches the reproducer's repaired control and appears to block the
demonstrated 512 MiB extension. The revised tree has not been evaluated as a
candidate; the pinned submission and its Critical classification are unchanged.

## Reproduction

Requires `gcc`, `objdump`, and a compiler capable of emitting 32-bit x86 object
code (`gcc -m32` or `clang --target=i386-linux-gnu`); the script exits `77`
(`SKIP`) if `objdump` or an `elf32-i386`-capable object compiler is absent.

```sh
python3 FAEST/reproduce_faest_9.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-9
```
