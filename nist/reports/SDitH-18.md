# SDitH-18 — Low: Bundled Keccak sponge carries CVE-2022-37454 and crashes or hangs direct signing/verification APIs on ~4 GiB messages

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference and Optimized 64-bit bundled-Keccak builds (signing and verification), all 12 parameter sets
Discovery: Moderate
Exploitation: Keyless direct sdith_verify (and keyed sdith_sign) out-of-bounds XOR crash or infinite-loop hang on ~4 GiB messages; NIST wrappers source-derived only; no forgery or key disclosure
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (cross-candidate audit prompted by Freeman Slaughter's FAEST Reference report)
Date: 2026-12-30

## Defect

The bundled eXtended Keccak Code Package (XKCP) sponge template
`lib/sha3/KeccakSponge.inc`
(together with its 4-way counterpart
`lib/sha3/KeccakSpongetimes4.inc`,
byte-identical across all 24 `Reference_Implementation` and
`Optimized_Implementation` directories) is an unpatched pre-fix snapshot
affected by
[`CVE-2022-37454`](https://github.com/XKCP/XKCP/security/advisories/GHSA-6w4m-2xhg-2658)
([GHSA-6w4m-2xhg-2658](https://github.com/XKCP/XKCP/security/advisories/GHSA-6w4m-2xhg-2658)).
Whenever `SpongeAbsorb` (`KeccakSponge.inc:150-208`) is entered with a non-empty
sponge queue (`B = instance->byteIOIndex`, `1 <= B < R = rateInBytes`), it
truncates the remaining 64-bit length `dataByteLen - i` to a 32-bit
`unsigned int partialBlock` and checks the rate boundary using 32-bit unsigned
addition (`KeccakSponge.inc:190-205`):

```c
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
```

(The identical 32-bit `partialBlock + instance->byteIOIndex > rateInBytes`
pattern also appears in `SpongeSqueeze` at `KeccakSponge.inc:282-284` and in
both `SpongeAbsorb` and `SpongeSqueeze` at `KeccakSpongetimes4.inc:99-101,182-184`.
The reviewed in-tree batched proof-of-work macro calls the vector XOF with
`H_PIOP_BYTES`, `4`, and `delta0_and_vgrind_bytes`, all fixed or
parameter-derived sizes. The exported low-level vector XOF functions also
accept caller-provided `data_bytes` / `hash_bytes`; those separate APIs were not
assessed, and no attacker-controlled ~4 GiB route through `times4` in the
reviewed signing/verification call graph is claimed.)

### Source-derived reachability in `sdith_sign` and `sdith_verify` across all 12 parameter sets

In both `sdith_sign`
(`src/sdith_signature.c:470-476`)
and `sdith_verify`
(`src/sdith_signature.c:784-790`),
`Hash_piop` initializes a stack-allocated `xof_ctx` (`Keccak_HashInstance`) and
absorbs five fixed-width fields immediately before absorbing `message`:

```c
xof_ctx hash_piop_ctx;  // round3 + check_zero + message :=> delta
par.vole_params.xof.xof_init_and_seed(&hash_piop_ctx, &HASH_PIOP_PREFIX, 1);
par.vole_params.xof.xof_seed(&hash_piop_ctx, sk.pkey_seed, par.lambda_bytes);
par.vole_params.xof.xof_seed(&hash_piop_ctx, sk.pkey_y, par.rsd_codim_bytes);
par.vole_params.xof.xof_seed(&hash_piop_ctx, hash_lines, 2 * par.lambda_bytes);
par.vole_params.xof.xof_seed(&hash_piop_ctx, cz_pub_full, par.degree * par.lambda_bytes);
par.vole_params.xof.xof_seed(&hash_piop_ctx, message, message_bytes);
```

At `src/sdith_prng.c:165-172`,
`xof_seed_shake128` (Category I) and `xof_seed_shake256` (Categories III and V)
call `Keccak_HashUpdate(inst, in, in_bytes << 3)`. On 64-bit platforms
(`sizeof(size_t) == 8`, where `BitLength` is 64-bit `size_t` per
`lib/sha3/KeccakHash.h:29`),
`message_bytes << 3` does not overflow near `2^32` bytes (`2^35` bits, `2^28`
times below NIST's `2^63`-bit minimum acceptability bound in Call for Proposals
§3, pp. 12–13), so `Keccak_HashUpdate`
(`lib/sha3/KeccakHash.c:35-38`)
passes `dataByteLen = message_bytes` directly to
`KeccakWidth1600_SpongeAbsorb(&instance->sponge, message, message_bytes)`.

Across all 12 parameter sets in
`src/sdith_signature_parameters.c`
(`mux_depth = 4`, so `degree = 4`), the five-field `Hash_piop` prefix leaves
`instance->byteIOIndex = B > 0` strictly non-zero on every parameter set:

| Category & parameter sets | `lambda_bytes` | `rsd_codim` (`rsd_codim_bytes`) | `degree * lambda_bytes` | Prefix `1 + lambda_bytes + rsd_codim_bytes + 2*lambda_bytes + degree*lambda_bytes` | XOF (`rateInBytes = R`) | `byteIOIndex = B` (`prefix mod R`) | `SIGSEGV` window (`[2^32 - B, 2^32 - 1]`) | Infinite-loop window (`[2^32, 2^32 + R - B - 1]`) |
|---|---:|---:|---:|---|---:|---:|---|---|
| **Category I:** `cat1_fast`, `cat1_short`, `cat1_fast_cipherpow`, `cat1_short_cipherpow` | `16` | `432` b (`54` B) | `64` B | `1 + 16 + 54 + 32 + 64 = 167` B | SHAKE128 (`168` B) | **`167`** | `[2^32 - 167, 2^32 - 1]` (`167` lengths) | `message_bytes == 2^32` (`1` length) |
| **Category III:** `cat3_fast`, `cat3_short`, `cat3_fast_cipherpow`, `cat3_short_cipherpow` | `24` | `592` b (`74` B) | `96` B | `1 + 24 + 74 + 48 + 96 = 243` B | SHAKE256 (`136` B) | **`107`** | `[2^32 - 107, 2^32 - 1]` (`107` lengths) | `[2^32, 2^32 + 28]` (`29` lengths) |
| **Category V:** `cat5_fast`, `cat5_short`, `cat5_fast_cipherpow`, `cat5_short_cipherpow` | `32` | `800` b (`100` B) | `128` B | `1 + 32 + 100 + 64 + 128 = 325` B | SHAKE256 (`136` B) | **`53`** | `[2^32 - 53, 2^32 - 1]` (`53` lengths) | `[2^32, 2^32 + 82]` (`83` lengths) |

Two distinct failure modes occur at `~4 GiB` (and recur at higher `k * 2^32`
multiples):

1. **`~4 GiB` out-of-bounds XOR write (`SIGSEGV`) for `message_bytes in [2^32 - B, 2^32 - 1]`:**
    On iteration 1 (`i = 0`), `partialBlock = (unsigned int)message_bytes` lies
    in `[2^32 - B, 2^32 - 1]`. In 32-bit unsigned arithmetic,
    `(partialBlock + B) mod 2^32 = partialBlock + B - 2^32` lies in
    `[0, B - 1] < R = rateInBytes`, so the clamp check
    `if (partialBlock + instance->byteIOIndex > rateInBytes)` evaluates to
    **false** and leaves `partialBlock` (`~4 GiB`) unclamped.
    - In `Reference_Implementation`
      (`lib/sha3/opt64/KeccakP-1600-opt64.c:192`),
      `KeccakP1600_AddBytes` delegates to `KeccakP1600_AddLanes`, XORing
      `((uint64_t*)state)[laneOffset + k] ^= ((uint64_t*)data)[k]` sequentially
      past the 200-byte `hash_piop_ctx` / `verif_hash_piop_ctx` stack frame up
      the process stack until hitting an unmapped page (`SIGSEGV`).
    - In `Optimized_Implementation`
      (`lib/sha3/avx2/KeccakP-1600-AVX2.s:124-131`),
      `KeccakP1600_AddBytes_LaneAlignedLoop` increments `%rdx` past the 25-entry
      `mapState(%rip)` table in `.text`, reading adjacent code/rodata words as
      64-bit offsets `%rax` from `state` (`%rdi`) and faulting immediately with
      `SIGSEGV` on `xor %r8, (%rax)`.

2. **Deterministic infinite loop for `message_bytes in [2^32, 2^32 + R - B - 1]`:**
    - At `message_bytes == 2^32`, `partialBlock = (unsigned int)2^32 = 0` on
      iteration 1; `0 + B <= R` is true, so the `> R` clamp is false and
      `partialBlock` remains zero. `i += 0` leaves `i = 0`, and `byteIOIndex`
      stays `B < R`, locking `while (i < dataByteLen)` into an
      infinite loop.
    - For `message_bytes = 2^32 + d` with `1 <= d <= R - B - 1` (Categories III
      and V, where `R - B = 29` and `83`), iteration 1 computes
      `partialBlock = d` (`d + B <= R - 1 < R`), absorbs `d` bytes into the
      sponge queue (`byteIOIndex = B + d < R`, so no permutation fires), and
      advances `i` to `d`. Iteration 2 then enters the `else` branch with
      `byteIOIndex = B + d != 0` and `dataByteLen - i = 2^32`, setting
      `partialBlock = 0` and looping indefinitely.

### Keyless verifier reachability and direct API vs. NIST wrapper behavior

`sdith_verify` (`src/sdith_signature.c:619-793`) reaches line `790` **without
any secret key**:

- Before `Hash_piop`, `sdith_verify` checks only (1) trailing zero padding bits
    of `sign.circuit_in_pub` (`lines 619-624`), (2) the public grinding predicate
    `proofow_verify_w`, `verif_delta0 != 0`, and `topen <= par.target_topen`
    derived solely from `(sign.hash_piop, sign.proofow_ctr_reveal)`
    (`lines 630-638`), and (3) trailing zero padding of `sign.ggm_sibling_path`
    past `topen * lambda_bytes` (`lines 642-649`). `verifier_open_midsize_grey_vole_from_seeds_bfs_ref`
    (`lines 659-670`) and the PIOP circuit evaluation (`lines 714-781`) perform no
    early rejection; `pk` and `message` are authenticated **only** at the final
    `memcmp(verif_hash_piop, sign.hash_piop, 2 * par.lambda_bytes) == 0` on line
    `792`, *after* absorbing `message` on line `790`.
- An unauthenticated caller can therefore trigger the crash or hang in
    `sdith_verify` either by pairing any previously observed valid signature with
    a `~4 GiB` message, **or** with zero prior signatures and zero knowledge of
    `pk` or `sk` by constructing an all-zero signature buffer (a self-consistent
    zero-seed GGM opening with `sign.hash_piop = 0`) and writing into its final
    4 bytes (`proofow_ctr_reveal`) any counter satisfying `proofow_verify_w`,
    `delta0 != 0`, and `topen <= target_topen` for `hash_piop = 0` (found offline
    in `~2^w` = `2^4` to `2^12` public SHAKE or cipher calls).

The direct library entry points and the NIST attached-signature wrapper differ
only in caller buffer handling before `Hash_piop`:

- **Direct detached API (`sdith_sign` / `sdith_verify`, `src/sdith_signature.h:76-119`):**
    reads `message` in place with **zero message copy** and a small fixed
    `tmp_space` (`~173`–`635` KiB in `sdith_verify`).
- **NIST KAT wrapper (`generator/sign.c:35-63`):**
    `crypto_sign` executes `memcpy(sm, m, mlen)` (`line 43`) into a caller-supplied
    `CRYPTO_BYTES + mlen` buffer before calling `sdith_sign`, and
    `crypto_sign_open` executes `memcpy(m, sm, *mlen)` (`line 59`) copying
    `*mlen` (`~4 GiB`) unauthenticated bytes into `m` before calling
    `sdith_verify` and hitting the `SpongeAbsorb` crash or hang.

These wrapper steps are source-derived, not executed witnesses: the reproducer
calls the direct APIs only and does not allocate and copy the valid ~4 GiB
caller buffers required to exercise `crypto_sign` / `crypto_sign_open`.

## Evidence

`reproduce_sdith_18.py` verifies exact SHA-256 digests of
`lib/sha3/KeccakSponge.inc`, `lib/sha3/KeccakSpongetimes4.inc`,
`src/sdith_signature.c`, `src/sdith_prng.c`, `src/sdith_signature_parameters.c`,
and `generator/sign.c` across all 24 `Reference_Implementation` and
`Optimized_Implementation` directories (plus `lib/sha3/avx2/KeccakP-1600-AVX2.s`
and full `src/` and `lib/` byte-identity across all 12 `Reference` and all 12
`Optimized` directories), checks the three fixed/parameter-derived in-tree
batched-XOF call anchors, parses all 12 parameter sets and verifies the live C
`Keccak_HashInstance.sponge.byteIOIndex` values (`167`, `107`, and `53`),
requires a 64-bit host (`sizeof(size_t) == 8`) with `cmake`, `gcc`, and a
`~4.1 GiB` `PROT_READ` `MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE` `mmap`
probe (exiting `77` `SKIP` when unavailable), and builds clean-checkout CMake
`Release` (`CC=gcc`, `-O3 -DNDEBUG`) targets in a temporary directory. The
**37/37** ~4 GiB runtime witnesses and clean-rejection controls below call direct
`sdith_sign` / `sdith_verify` on the listed representative sets, not the NIST
wrappers or all 24 directories; separate short-message honest controls are also
shown:

| Build & parameter set | Operation & signature input | `message_bytes` | Observed result |
|---|---|---|---|
| `Reference` `cat1_fast` (`B = 167, R = 168`) | `sdith_verify` (valid sig on `"abc"` & keyless zero-seed GGM+PoW sig) and `sdith_sign` | `2^32 - 167`, `2^32 - 1` | Immediate **`SIGSEGV`** (`rc = -11`, `6/6`) |
| `Reference` `cat1_fast` (`B = 167, R = 168`) | `sdith_verify` (valid sig & keyless sig) and `sdith_sign` | `2^32` | Infinite loop caught by `alarm(1)` (**`SIGALRM`**, `rc = -14`, `3/3`) |
| `Reference` `cat3_fast` (`B = 107, R = 136`) | `sdith_verify` (valid sig & keyless sig) and `sdith_sign` | `2^32 - 107`, `2^32 - 1` | Immediate **`SIGSEGV`** (`rc = -11`, `5/5`) |
| `Reference` `cat3_fast` (`B = 107, R = 136`) | `sdith_verify` (valid sig & keyless sig) | `2^32`, `2^32 + 10`, `2^32 + 28` | Infinite loop caught by `alarm(1)` (**`SIGALRM`**, `rc = -14`, `4/4`) |
| `Reference` `cat5_fast` (`B = 53, R = 136`) | `sdith_verify` (valid sig & keyless sig) and `sdith_sign` | `2^32 - 53`, `2^32 - 1` | Immediate **`SIGSEGV`** (`rc = -11`, `5/5`) |
| `Reference` `cat5_fast` (`B = 53, R = 136`) | `sdith_verify` (valid sig & keyless sig) | `2^32`, `2^32 + 10`, `2^32 + 82` | Infinite loop caught by `alarm(1)` (**`SIGALRM`**, `rc = -14`, `4/4`) |
| `Optimized` `cat1_fast` (`AVX2`, `B = 167, R = 168`) | `sdith_verify` (valid sig & keyless sig) and `sdith_sign` | `2^32 - 167`, `2^32 - 1` | Immediate **`SIGSEGV`** (`rc = -11`, `5/5`) |
| `Optimized` `cat1_fast` (`AVX2`, `B = 167, R = 168`) | `sdith_verify` (valid sig) and `sdith_sign` | `2^32` | Infinite loop caught by `alarm(1)` (**`SIGALRM`**, `rc = -14`, `2/2`) |
| **Control (below threshold):** `Reference` `cat1_fast` | `sdith_verify` (valid sig on `"abc"`) | `2^32 - 168` (`2^32 - B - 1`) | Returns **`0`** cleanly (no crash or hang; `(2^32 - 168) + 167 = 2^32 - 1 > 168` clamps `partialBlock = 1`) |
| **Control (short message):** `Reference` (`cat1`/`cat3`/`cat5_fast`), `Optimized` `cat1_fast`, `Patched` `cat1_fast` | `sdith_sign` + `sdith_verify` on `"abc"` / `"abd"` / keyless sig | `3` B | Valid `"abc"` returns **`1`** (byte-identical across `Reference`, `Optimized`, and `Patched`); wrong `"abd"` and keyless sig return **`0`** |
| **Control (repaired sponge):** `Patched` `Reference` `cat1_fast` | `sdith_verify` (valid sig on `"abc"`) | `2^32 - 167`, `2^32` | Both return **`0`** cleanly without crashing or hanging (`2/2`) |

## Classification and limits

Low / Confirmed / Implementation under the classification policy:

- Executed witnesses demonstrate the out-of-bounds stack/state XOR crash
    (`SIGSEGV`) and deterministic infinite loop through direct `sdith_verify`
    without a key and direct `sdith_sign` with a key on the listed 64-bit host
    builds. Source review derives the same condition for the other sets and the
    NIST wrappers; the wrappers were not executed and require valid ~4 GiB caller
    buffers/copies. The message sizes around `2^32` bytes (`2^35` bits) are well
    within NIST's `2^63`-bit acceptability requirement.
- In `sdith_verify`, the out-of-bounds XOR write combines public message bytes
    into stack memory (or faults immediately on the first over-indexed `mapState`
    entry in `Optimized_Implementation`), terminating the process before the final
    `memcmp` without producing a forgery or disclosing secret keys.
- Compare sibling bundled XKCP findings [FAEST-16](/nist/reports/FAEST-16.html) and
    [MQOM-18](/nist/reports/MQOM-18.html).

**Remediation:** Apply the upstream XKCP `CVE-2022-37454` fix in both
`SpongeAbsorb` and `SpongeSqueeze` across `lib/sha3/KeccakSponge.inc` and
`lib/sha3/KeccakSpongetimes4.inc`, comparing in `size_t` via subtraction before
casting `partialBlock` to `unsigned int`:

```c
if (dataByteLen - i > rateInBytes - instance->byteIOIndex)
    partialBlock = rateInBytes - instance->byteIOIndex;
else
    partialBlock = (unsigned int)(dataByteLen - i);
```

## Reproduction

```sh
python3 SDitH/reproduce_sdith_18.py
```

Requires Python 3, a 64-bit LP64 host with 32-bit `unsigned int`, GCC, CMake,
`make` (the script selects `Unix Makefiles`), and a ~4.1 GiB `PROT_READ`
`MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE` mapping; it exits `77` (`SKIP`)
if these are unavailable. The optional Optimized AVX2 `cat1_fast` runtime witnesses
additionally require x86-64 AVX2, AES-NI, PCLMULQDQ, and SSE2; Reference witnesses
and the all-directory source pins do not. Builds occur only in a temporary
directory and leave `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-18
```
