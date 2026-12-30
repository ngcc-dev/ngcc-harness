# FAEST-16 — Low: Bundled reference Keccak sponge carries CVE-2022-37454 and crashes or hangs on ~4 GiB messages

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference 64-bit LP64 default bundled-SHAKE builds, all 12 parameter sets
Discovery: Moderate
Exploitation: Unauthenticated ~4 GiB message verification crash (SIGSEGV) and infinite-loop hang (and authenticated signing crash/hang on tested Reference sets); no forgery or key disclosure
Remediation: Local
Credit: Freeman Slaughter, with AI assistance; independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

## Defect

All twelve `Reference_Implementation` directories bundle a pre-October-2022
copy of XKCP's
`sha3/KeccakSponge.inc:153-208`
that is vulnerable to
[CVE-2022-37454 (`GHSA-6w4m-2xhg-2658`)](https://github.com/XKCP/XKCP/security/advisories/GHSA-6w4m-2xhg-2658)
(see sibling reports [MQOM-18](/nist/reports/MQOM-18.html) and
[SDitH-18](/nist/reports/SDitH-18.html)): in `SpongeAbsorb`, the remaining byte length
`dataByteLen - i` is truncated to 32-bit `unsigned int partialBlock` and added
to `instance->byteIOIndex` in 32-bit arithmetic before checking the sponge
rate. The default per-set
`Makefile`
compiles with `-DHAVE_OPENSSL` (used for AES in `aes.c` and `owf.c`) without
defining `-DWITH_SHAKE_OPENSSL`, `-DWITH_SHAKE_S390_CPACF`, or `-DOQS`, so
`hash_shake.h:134-183`
selects this bundled `sha3/` backend across all twelve parameter sets. Unlike
32-bit ILP32 targets where `size << 3` in `hash_update`
(`hash_shake.h:167-169`)
wraps at `2^29` bytes (512 MiB, tracked separately in [FAEST-9](/nist/reports/FAEST-9.html)),
64-bit LP64 targets (`sizeof(size_t) == 8`, `sizeof(unsigned int) == 4`) widen
`BitLength` to 64 bits and forward the full byte count `dataByteLen = msglen`
to `SpongeAbsorb`.

Whenever `instance->byteIOIndex != 0`, `SpongeAbsorb` enters its partial-block
message-queue branch
(`sha3/KeccakSponge.inc:189-206`):

```c
partialBlock = (unsigned int)(dataByteLen - i);
if (partialBlock+instance->byteIOIndex > rateInBytes)
    partialBlock = rateInBytes-instance->byteIOIndex;
i += partialBlock;

SnP_AddBytes(instance->state, curData, instance->byteIOIndex, partialBlock);
```

(The identical 32-bit `partialBlock + instance->byteIOIndex` pattern also
appears in `SpongeSqueeze` at
`sha3/KeccakSponge.inc:287-289`,
though FAEST never squeezes ~4 GiB digests.)

In both signing (`faest_sign`,
`faest_impl.c:370-372`)
and verification (`faest_verify`,
`faest_impl.c:511-513`),
FAEST hashes the message inside `hash_mu`
(`faest_impl.c:155-164`):

```c
H2_context_t h1_ctx;
H2_init(&h1_ctx, lambda);
H2_update(&h1_ctx, owf_input, owf_input_size);
H2_update(&h1_ctx, owf_output, owf_output_size);
H2_update(&h1_ctx, msg, msglen);
H2_0_final(&h1_ctx, mu, lambda / 4);
```

Because `H2_init` absorbs zero prefix bytes
(`random_oracle.c:49-51`;
the domain-separation byte `8 + 0` is appended at the end in `H2_0_final`), the
two preceding `H2_update` calls leave `instance->byteIOIndex` equal to the
public-key byte length `B = owf_input_size + owf_output_size`:

- **`B = 32` B** with SHAKE128 (`R = rateInBytes = 168` B, first-block room
    `R - B = 136` B) on `faest_128s`, `faest_128f`, `faest_em_128s`, and
    `faest_em_128f`;
- **`B = 48` B** with SHAKE256 (`R = 136` B, `R - B = 88` B) on `faest_192s`,
    `faest_192f`, `faest_em_192s`, `faest_em_192f`, `faest_256s`, and
    `faest_256f`; and
- **`B = 64` B** with SHAKE256 (`R = 136` B, `R - B = 72` B) on
    `faest_em_256s` and `faest_em_256f`.

Across all twelve parameter sets, `0 < B < R`, so `H2_update(&h1_ctx, msg,
msglen)` always enters `SpongeAbsorb`'s partial-queue branch on iteration 1
with `byteIOIndex = B`. Two distinct failure modes occur around `2^32` bytes
(~4 GiB, well below NIST's `2^63`-bit message-size ceiling):

1. **32-bit unsigned addition wrap and ~4 GiB stack buffer overflow (`SIGSEGV`
    when `2^32 - B <= msglen mod 2^32 <= 2^32 - 1`):**
    Truncating `dataByteLen` to 32-bit `partialBlock` yields
    `partialBlock >= 2^32 - B`, so the 32-bit unsigned sum
    `partialBlock + B` wraps modulo `2^32` into `[0 .. B - 1] < R`. The guard
    `partialBlock + instance->byteIOIndex > rateInBytes` evaluates to **false**,
    leaving `partialBlock >= 4,294,967,232` unclamped. `SnP_AddBytes`
    (`sha3/KeccakP-1600-opt64.c:187-190`)
    then XORs ~4 GiB of `msg` directly across `h1_ctx.sponge.state + B` on
    `hash_mu`'s stack frame until it hits unmapped memory above the stack and
    terminates the process with `SIGSEGV`.
    - **No valid signature or key required on verification:** in `faest_verify`
      (`faest_impl.c:507-513`),
      only `check_challenge_3` runs before `hash_mu`, checking that the top
      `w_grind` bits of `chall_3` are zero, and in `crypto_sign_open`
      (`crypto_sign.c:38-43`)
      `faest_<set>_verify` executes before `memmove(m, sm, m_length)`. Any
      all-zero dummy signature (or zero-padded trailing `CRYPTO_BYTES`) and
      arbitrary `pk` therefore pass `check_challenge_3` and reach the same defect
      in `faest_<set>_verify` and `crypto_sign_open`. Signing reaches `hash_mu` at
      `faest_impl.c:371` but requires a secret key or signing oracle; executed
      signing witnesses are limited to the representative cases in the table below.

2. **32-bit truncation to zero and infinite loop (`0 <= msglen mod 2^32 < R - B`
    for `msglen >= 2^32`):**
    - At `msglen = 2^32` (`4,294,967,296` B), iteration 1 (`i = 0`) truncates
      `partialBlock = (unsigned int)dataByteLen = 0`. Since `0 + B <= R`,
      `partialBlock` stays `0`, `i += 0`, `byteIOIndex` remains `B != R`, and
      `while (i < dataByteLen)` loops indefinitely.
    - More generally, for `msglen = k * 2^32 + r` with `k >= 1` and
      `0 < r < R - B` (such as `msglen = 2^32 + 16`, where `16 < R - B` across
      all twelve sets), iteration 1 absorbs `r` bytes and advances
      `byteIOIndex` to `B + r < R` (still nonzero) with `dataByteLen - i =
      k * 2^32`; iteration 2 then re-enters the partial-queue branch, truncates
      `partialBlock = 0`, and hangs indefinitely in the same infinite loop.

By contrast, all 24 `Additional_Implementations/{avx2,aarch64}` directories
already bundle updated XKCP
`sha3/KeccakSponge.inc`
and
`sha3/KeccakSponge-times4.inc`,
both of which use the post-CVE-2022-37454 subtraction test
`if (dataByteLen - i > rateInBytes - instance->byteIOIndex)`. This source pin
does not contain the old defective sequence; additional-implementation runtime
behavior was not assessed.

## Evidence

`FAEST/reproduce_faest_16.py` verifies the defect statically across all 36
submitted directories and dynamically in clean-checkout 64-bit C builds inside
a temporary directory:

1. **36-directory source pins and 12-set `(B, R)` audit:** verifies pinned
    SHA-256 digests of `sha3/KeccakSponge.inc`, `hash_shake.h`, `Makefile`, and
    `faest_impl.c` across all 12 `Reference_Implementation` directories (plus
    `crypto_sign.c` call order across all 12 directories), verifies pinned
    SHA-256 digests of post-CVE-2022-37454 `sha3/KeccakSponge.inc` and
    `sha3/KeccakSponge-times4.inc` across all 24
    `Additional_Implementations/{avx2,aarch64}` directories, and cross-checks
    `B = owf_input_size + owf_output_size = CRYPTO_PUBLICKEYBYTES` and `R`
    (`0 < B < R`) across all 12 `parameters.h` / `api.h` headers (`32` B /
    `168` B, `48` B / `136` B, and `64` B / `136` B).
2. **Clean-checkout runtime witnesses across all three `B` classes
    (`faest_128f`, `faest_192f`, `faest_em_256f`):** compiles unmodified
    `Reference_Implementation` sources with the submitted `Makefile` flags
    (`-O3 -std=gnu11 -march=native -DNDEBUG -DHAVE_OPENSSL`) and passes a
    zero-RAM `PROT_READ` `MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE` mapping:

| Representative set | `B` (`pk` bytes) | SHAKE rate `R` | `msglen = 2^32 - B` (`verify` / `open` / `sign`) | `msglen = 2^32 - 1` (`verify` / `open` / `sign`) | `msglen = 2^32` (`verify` / `sign`) | `msglen = 2^32 + 16` (`verify` / `sign`) |
|---|---:|---:|---|---|---|---|
| `faest_128f` | `32` B | `168` B | `SIGSEGV` / `SIGSEGV` / `SIGSEGV` | `SIGSEGV` / `SIGSEGV` / `SIGSEGV` | `SIGALRM` (hang) / `SIGALRM` (hang) | `SIGALRM` (hang) / `SIGALRM` (hang) |
| `faest_192f` | `48` B | `136` B | `SIGSEGV` / `SIGSEGV` / `SIGSEGV` | `SIGSEGV` / `SIGSEGV` / `SIGSEGV` | `SIGALRM` (hang) / — | `SIGALRM` (hang) / — |
| `faest_em_256f` | `64` B | `136` B | `SIGSEGV` / `SIGSEGV` / `SIGSEGV` | `SIGSEGV` / `SIGSEGV` / `SIGSEGV` | `SIGALRM` (hang) / — | `SIGALRM` (hang) / — |

3. **Boundary and patched controls:**
    - **Honest short-message control:** `crypto_sign_keypair`, `crypto_sign`,
      `faest_<set>_verify`, and `crypto_sign_open` all return `0` across
      unmodified `faest_128f`, `faest_192f`, `faest_em_256f`, and patched
      `faest_128f` (with identical signature bytes on `faest_128f`).
    - **Just-below-overflow boundary (`msglen = 2^32 - 33 = 2^32 - B - 1` on
      unmodified `faest_128f`):** `partialBlock + 32 == 2^32 - 1 > 168` does not
      wrap; unmodified `faest_128f_verify` scans the full ~4 GiB zero mapping
      without crashing and returns `-1` cleanly.
    - **CVE-2022-37454-patched `KeccakSponge.inc` control (`faest_128f`):**
      replacing `partialBlock + instance->byteIOIndex > rateInBytes` with
      `dataByteLen - i > rateInBytes - instance->byteIOIndex` in a temporary
      copy of `sha3/KeccakSponge.inc` causes `faest_128f_verify` to return `-1`
      cleanly at `msglen = 2^32 - 32` (instead of crashing with `SIGSEGV`) and
      at `msglen = 2^32` (instead of hanging).

## Classification and limits

Low / Confirmed / Implementation under the project classification policy:

- **Severity rationale:** executed representative witnesses demonstrate
    deterministic keyless verification crashes (`SIGSEGV`) and hangs (`SIGALRM`),
    plus signing failures when a key is present, at message lengths around `2^32`
    bytes (~4 GiB), well below NIST's `2^63`-bit message-size requirement. Source
    review derives the same condition for the other nine Reference sets. On the
    tested host the ~4 GiB unclamped write ran into unmapped memory before return;
    other stack layouts were not executed, and no arbitrary code execution,
    signature forgery, or secret-key recovery is shown.
- **Scope limits:** the defective sequence is source-pinned in all twelve
    `Reference_Implementation` sets on 64-bit LP64 targets with 32-bit
    `unsigned int` when using the default bundled `sha3/` backend; runtime
    witnesses cover only the three named representatives. Builds using external
    providers through `-DWITH_SHAKE_OPENSSL`, `-DWITH_SHAKE_S390_CPACF`, or
    `-DOQS` are outside this bundled-sponge finding and were not assessed. The 24
    additional directories were source-pinned as containing the post-CVE
    subtraction comparison, not runtime-tested.

## Proposed fixes

Upstream commit [`2da82cd`](https://github.com/faest-sign/faest-ref/commit/2da82cd)
(12 September 2026), titled `Update sha3 with from XKCP (fixes #22)`, refreshed
the bundled XKCP code and updated `sha3/KeccakSponge.inc` to use the
post-CVE-2022-37454 subtraction comparison
`if (dataByteLen - i > rateInBytes - instance->byteIOIndex)` in both
`SpongeAbsorb` and `SpongeSqueeze`. The referenced
[`faest-sign/faest-ref#22`](https://github.com/faest-sign/faest-ref/issues/22)
concerns misaligned 64-bit loads tracked in [FAEST-18](/nist/reports/FAEST-18.html), not a CVE
report. The sponge change matches our local patched `faest_128f` verification
control, which returned cleanly at the tested crash/hang lengths. The pinned
Round 3 Reference sources retain the defective sequence; the revised upstream
tree and any release-version inclusion were not evaluated.

## Reproduction

Requires a 64-bit LP64 host (`sizeof(size_t) == 8`, `sizeof(unsigned int) == 4`), `gcc`, OpenSSL `libcrypto`
development headers, and ~4.1 GiB of `PROT_READ` anonymous `MAP_NORESERVE`
virtual address space (zero physical RAM dirtied); exits `77` (`SKIP`) cleanly
otherwise. Builds strictly in a temporary directory and leaves `submission/`
untouched.

```sh
python3 FAEST/reproduce_faest_16.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-16
```
