# MQOM-18 — Low: Bundled Keccak sponge carries CVE-2022-37454 and crashes or hangs scoped C signing and verification paths on ~4 GiB messages

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference and Optimized C 64-bit builds with default bundled Keccak, all 18 parameter sets
Discovery: Moderate
Exploitation: Unauthenticated ~4 GiB message verification stack-overflow crash (SIGSEGV) and infinite loop via CVE-2022-37454 (plus authenticated signing); no forgery or secret disclosure
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (cross-candidate audit prompted by Freeman Slaughter's FAEST Reference report)
Date: 2026-12-30

## Defect

All 36 submitted C directories (18 `Reference_Implementation` and 18
`Optimized_Implementation`, identical per parameter set) bundle a pre-fix
eXtended Keccak Code Package (XKCP) sponge template in
`sha3/KeccakSponge.inc`
(and parallel siblings
`sha3/KeccakSpongetimes4.inc`
and
`sha3/KeccakSpongetimes8.inc`)
carrying **CVE-2022-37454**
([XKCP advisory `GHSA-6w4m-2xhg-2658`](https://github.com/XKCP/XKCP/security/advisories/GHSA-6w4m-2xhg-2658)):
whenever `instance->byteIOIndex != 0`, `SpongeAbsorb` truncates the remaining
64-bit `size_t` byte count `dataByteLen - i` to a 32-bit
`unsigned int partialBlock` before checking whether
`partialBlock + instance->byteIOIndex > rateInBytes`
(`sha3/KeccakSponge.inc:188-206`,
`sha3/KeccakSpongetimes4.inc:99-113`,
`sha3/KeccakSpongetimes8.inc:104-118`):

```c
        else {
            /* normal lane: using the message queue */
            partialBlock = (unsigned int)(dataByteLen - i);
            if (partialBlock+instance->byteIOIndex > rateInBytes)
                partialBlock = rateInBytes-instance->byteIOIndex;
            i += partialBlock;

            SnP_AddBytes(instance->state, curData, instance->byteIOIndex, partialBlock);
            curData += partialBlock;
            instance->byteIOIndex += partialBlock;
            if (instance->byteIOIndex == rateInBytes) {
                SnP_Permute(instance->state);
                instance->byteIOIndex = 0;
            }
        }
```

(`SpongeSqueeze` at `sha3/KeccakSponge.inc:277-279`,
`KeccakSpongetimes4.inc:182-184`, and `KeccakSpongetimes8.inc:187-189` contains
the symmetric 32-bit truncation on `>= 4` GiB squeezes, though MQOM squeezes
only fixed-size digests and tapes well below `4` GiB.)

The `times4`/`times8` templates therefore have the defective primitive, but this
report does not claim ~4 GiB reachability through them in MQOM signing or
verification: the reviewed calls in `sample_challenge_sign.h`,
`blc/blc_convert.h`, `expand_mq.c`, and `piop/piop_common.h` use compile-time
fixed sizes. The separate public low-level `xof_update_x4` / `xof_update_x8`
APIs accept caller-provided `size_t` lengths and were not assessed as NIST
sign/verify paths.

On 64-bit targets (`sizeof(size_t) == 8`, `sizeof(unsigned int) == 4`), MQOM's
XOF adapter `_XOF_Update`
(`xof.h:76-81`)
explicitly permits single-call inputs up to `SIZE_MAX / 8 = 2^61 - 1` bytes
(matching the NIST Call for Proposals §3 minimum acceptability requirement of
messages up to `2^63` bits) and forwards `byte_len * 8` to `Keccak_HashUpdate`
(`sha3/KeccakHash.c:40-41`),
which divides back by `8` and invokes `SpongeAbsorb(&instance->sponge, msg,
(size_t)mlen)`.

Crucially, across all 18 parameter sets (`rateInBytes = 168` for SHAKE128 at
Category 1; `rateInBytes = 136` for SHAKE256 at Categories 3 and 5) and **all
seven message-hashing (`Hash_3`) entry points** in MQOM v3:

1. `Sign_default`
   (`sign.c:106-109`),
2. `Verify_default`
   (`sign.c:267-270`),
3. `Sign_memopt`
   (`sign_memopt.c:212-215`),
4. `Verify_memopt`
   (`sign_memopt.c:468-471`),
5. `Sign_Finalize`
   (`sign_pre.c:305-308`),
6. `CT_StreamedVerify_Finalize`
   (`verify_stream_ct.c:222-225`), and
7. `OT_StreamedVerify_Finalize`
   (`verify_stream_ot.c:268-271`),

`Hash_3` first absorbs the 1-byte domain-separation tag `DOMAIN_SEP_MSGDIGEST`
(`"\x03"`), setting `instance->byteIOIndex = 1`, and immediately calls
`xof_update(xof_ctx, msg, (size_t)mlen)` on a **stack-allocated** `xof_context`:

- **Pre-authentication reachability and stack vs. heap layout across verifiers:**
  In `Verify_default` and `Verify_memopt` — reached via both
  `crypto_sign_verify` and `crypto_sign_open`
  (`crypto_sign.c:137-189`) —
  `Hash_3(msg)` executes **before `DeriveChallenge` or any signature or
  public-key validation**, so an all-zero signature and all-zero `pk` reach
  `SpongeAbsorb` immediately. Unlike message-streaming APIs that embed a
  message sponge on the heap, MQOM's `CT_StreamedVerify` and `OT_StreamedVerify`
  stream **signature** chunks in `StreamedVerify_Update` (holding only `com2_ctx`
  and `presigid_ctx` in the heap-allocated context) and accept `(msg, mlen)`
  one-shot in `StreamedVerify_Finalize`, where `xof_context xof_ctx = { 0 };`
  is **stack-allocated** (`verify_stream_ct.c:205`, `verify_stream_ot.c:256`)
  and `Hash_3(msg)` runs after `process_header`'s public `DeriveChallenge` check
  and before the final `memcmp(ctx->sig_id, sig_id_, ...)` comparison. Any
  publicly ground 100-byte header (`sig_id`, zero `salt`, valid public `nonce`)
  with zero body chunks and zero `pk` (no secret key) therefore reaches
  `StreamedVerify_Finalize` and corrupts the **stack** as well. (If a caller
  invokes `xof_update` directly on a heap-allocated `xof_context` after a 1-byte
  prefix, the same `SnP_AddBytes` overrun corrupts the heap instead.)
- **`~4` GiB stack buffer overflow (`mlen = 2^32 - 1 = 0xFFFFFFFF`, or
  `k * 2^32 - 1` for `k >= 1`):** on iteration 0 (`i = 0`,
  `instance->byteIOIndex = 1`), `partialBlock = (unsigned int)0xFFFFFFFF =
  0xFFFFFFFF`. Because both operands are 32-bit `unsigned int`,
  `partialBlock + instance->byteIOIndex` wraps modulo `2^32` to `0 <=
  rateInBytes`. The clamp is skipped and
  `SnP_AddBytes(instance->state, curData, 1, 0xFFFFFFFF)` XORs `4,294,967,295`
  attacker-controlled message bytes starting at `instance->state + 1` past the
  200-byte Keccak state across the caller's stack, terminating the process with
  `SIGSEGV` as soon as the write hits the guard/unmapped page above the stack.
- **Infinite loop (`mlen = 2^32 = 0x100000000`, and any `k * 2^32 + r` with
  `k >= 1` and `0 <= r < rateInBytes - 1`):** for `mlen = 2^32`, iteration 0
  truncates `partialBlock = (unsigned int)0x100000000 = 0`, checks `0 + 1 >
  rateInBytes` (false), executes a 0-byte `SnP_AddBytes`, leaves `i = 0` and
  `byteIOIndex = 1`, and spins forever. For `mlen = 2^32 + 16` (`16 <
  rateInBytes - 1`), iteration 0 absorbs `16` bytes (`i = 16`,
  `byteIOIndex = 17 < rateInBytes`), leaving `dataByteLen - i = 2^32` for
  iteration 1, which then truncates `partialBlock = 0` and hangs identically.

`Reference_Implementation_Python` (`mqom/shake.py:4,17`, delegating to Python's
`hashlib.shake_128` / `hashlib.shake_256`) and external XOF backends
(`MQOM3_FOR_LIBOQS`, `MQOM3_FOR_MUPQ`, `MQOM3_XOF_EXTERNAL_API`) do not compile
the bundled `sha3/KeccakSponge*.inc`; they are outside this finding and their
own implementations were not assessed. Compare sibling bundled-XKCP
findings [FAEST-16](/nist/reports/FAEST-16.html) and
[SDitH-18](/nist/reports/SDitH-18.html).

## Evidence

The standalone reproducer [`reproduce_mqom_18.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MQOM/reproduce_mqom_18.py) pins
`sha3/KeccakSponge.inc`, `sha3/KeccakSpongetimes4.inc`,
`sha3/KeccakSpongetimes8.inc`, `sign.c`, `sign_memopt.c`, `sign_pre.c`,
`verify_stream_ct.c`, `verify_stream_ot.c`, `crypto_sign.c`, `xof.h`,
`sample_challenge_sign.h`, `blc/blc_convert.h`, `expand_mq.c`, and
`piop/piop_common.h` by SHA-256 across all 36 `Reference_Implementation` and `Optimized_Implementation`
directories (verifying full file-by-file byte-identity between
`Optimized_Implementation` and `Reference_Implementation` across all 18 sets and
checking `Reference_Implementation_Python/mqom/shake.py`), verifies all seven
`Hash_3` source anchors and all `38` reviewed parallel-XOF calls against an
allowlist of compile-time fixed-size length expressions, probes a `~4.1` GiB read-only `MAP_PRIVATE |
MAP_ANONYMOUS | MAP_NORESERVE` mapping, compiles unmodified
`mqom3_cat1_gf16_fast_ct` and `mqom3_cat1_gf16_fast_ot` via `make CC=gcc` in a
temporary directory. It PASS-gates the pinned source assertions and tested-host
runtime witnesses below; runtime execution is limited to the two named
Category-1 CT/OT sets on the host, not all 36 directories or other 64-bit
targets:

- **Stack-overflow crash witnesses (`mlen = 2^32 - 1 = 0xFFFFFFFF`):**
  - Unmodified `mqom3_cat1_gf16_fast_ct` and `mqom3_cat1_gf16_fast_ot`
    `crypto_sign_verify` and `crypto_sign_open` (both default `Verify_default`
    and `VERIFY_MEMOPT=1` `Verify_memopt`) crash immediately with `SIGSEGV`
    (`-11`) on an all-zero signature and all-zero `pk`.
  - Unmodified `crypto_sign_signature` (both default `Sign_default` and
    `SIGN_MEMOPT=1` `Sign_memopt`) and `crypto_sign_finalize` (`Sign_Finalize`)
    crash immediately with `SIGSEGV` (`-11`) on both CT and OT.
  - Unmodified `CT_StreamedVerify_Finalize` and `OT_StreamedVerify_Finalize`
    (with the signature streamed in two chunks into `StreamedVerify_Update`
    using a publicly ground header, zero body bytes, and zero `pk`) crash
    immediately with `SIGSEGV` (`-11`) on stack-allocated `xof_ctx`.
- **Infinite-loop witnesses (`mlen = 2^32` and `mlen = 2^32 + 16`):** on both
  `mqom3_cat1_gf16_fast_ct` and `mqom3_cat1_gf16_fast_ot` (`crypto_sign_verify`,
  `VERIFY_MEMOPT=1` `crypto_sign_verify`, and `StreamedVerify_Finalize`), every
  call enters the `partialBlock == 0` infinite loop and is terminated
  deterministically by `alarm(1)` with `SIGALRM` (`-14`).
- **Controls:**
  - Honest keygen/sign/verify/open/finalize/streamed-verify on both unmodified
    CT and OT return `0`.
  - Boundary non-overflow control `mlen = 2^32 - 2` (`0xFFFFFFFE`, where
    `partialBlock + 1 == 0xFFFFFFFF > rateInBytes` clamps `partialBlock = 167`,
    resets `byteIOIndex = 0`, and processes the rest via the 64-bit fast lane)
    returns `-1` cleanly without crashing or hanging on unmodified native `-O3`
    `mqom3_cat1_gf16_fast_ct`.
  - Patching `sha3/KeccakSponge{,times4,times8}.inc` in a temporary copy to
    compare `dataByteLen - i > (size_t)(rateInBytes - instance->byteIOIndex)`
    before truncating to `unsigned int` makes `mlen = 2^32 - 1`, `mlen = 2^32`,
    and `mlen = 2^32 + 16` all return `-1` cleanly without crashing or hanging.

## Classification and limits

Low / Confirmed / Implementation under the classification policy. Source review
identifies an unauthenticated `~4` GiB stack out-of-bounds XOR write and
zero-progress loop in the listed C verifiers (including one-shot
`crypto_sign_verify` / `crypto_sign_open` prior to signature or key checks) and
signer-side paths on 64-bit builds within NIST's `2^63`-bit message-size
envelope; signing requires a secret key, signing oracle, or prepared state.
Runtime `SIGSEGV`/`SIGALRM` witnesses are limited to the tested Category-1 CT/OT
host builds, not every source-pinned directory or target. Triggering either
condition requires delivering a `>= 4` GiB (`4,294,967,295`-byte) single-call
message buffer across the caller boundary, which many protocol transports bound
below `4` GiB. On the tested host the contiguous `0xFFFFFFFF`-byte write hit
unmapped memory before return; other stack layouts were not executed, and no
code-execution, forgery, or key-disclosure path was shown. Compare
[MQOM-12](/nist/reports/MQOM-12.html), [FAEST-16](/nist/reports/FAEST-16.html), and
[SDitH-18](/nist/reports/SDitH-18.html).

## Remediation

Update the bundled XKCP sponge templates (`sha3/KeccakSponge.inc`,
`sha3/KeccakSpongetimes4.inc`, and `sha3/KeccakSpongetimes8.inc`) to the upstream
XKCP CVE-2022-37454 fix by performing the queue-space comparison in `size_t`
before truncating to `unsigned int` in both `SpongeAbsorb` and `SpongeSqueeze`:

```c
if (dataByteLen - i > (size_t)(rateInBytes - instance->byteIOIndex)) {
    partialBlock = rateInBytes - instance->byteIOIndex;
} else {
    partialBlock = (unsigned int)(dataByteLen - i);
}
```

## Reproduction

```sh
python3 MQOM/reproduce_mqom_18.py
```

Requires Python 3, 64-bit Linux/POSIX (`sizeof(size_t) == 8` and
`sizeof(unsigned int) == 4`), GCC, `make`, and
virtual address space for a `~4.1` GiB `PROT_READ` `MAP_PRIVATE | MAP_ANONYMOUS
| MAP_NORESERVE` mapping (exits `77` / `SKIP` if any prerequisite is absent).
Builds strictly in a temporary directory and leaves `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-18
```
