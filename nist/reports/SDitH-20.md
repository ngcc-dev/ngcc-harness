# SDitH-20 — Informational: Host-endian 64-bit PoW counter accesses and three latent internal-helper defects

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Reference and Optimized internal helpers and host-endian PoW counter paths, all 12 parameter sets
Discovery: Moderate
Exploitation: Items 2–4 are direct-helper/synthetic/model witnesses with no honest-API failure; Item 1 is a confirmed host-endian assumption in an explicitly little-endian C package (simulated)
Remediation: Local
Credit: Freeman Slaughter, with AI assistance; independent verification, primary little-endian target verification, AVX2 4-way dispatch correction, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-31

## Findings

This report consolidates four internal-helper, portability, and defensive-coding
observations across the On-Ramp Round 3 SDitH C implementations. Items 2–4 are
confirmed latent direct-helper or arena-accounting behaviors; Item 1 is a
confirmed unswapped host-endian `uint64_t` counter assumption inside an
explicitly little-endian C codebase (demonstrated via byte-layout simulation).
None yields a signature forgery, key-recovery path, or NIST `crypto_sign` /
`crypto_sign_open` failure on the submission's supported 64-bit little-endian
builds. Public `sdith_sign` / `crypto_sign` secret-key validation, buffer
aliasing, and PoW-exhaustion `abort()` behaviors are tracked separately in
[SDitH-21](/nist/reports/SDitH-21.html).

### 1. Host-endian 4-byte `&ctr` absorption/serialization of `uint64_t` in an explicitly little-endian C codebase (simulated)

SDitH represents its 32-bit proof-of-work counter in memory as a `uint64_t`
(`ctr`, `pow_ctr`, `proof_of_work_counter`), but absorbs and serializes it by
passing the raw pointer `&ctr` with byte length `4`
(`PROOFOW_CTR_REVEALED_BYTES`):

- **12 scalar grinder/verifier sites in
  `src/sdith_prng.c`:**
  all six reference cipher-PoW functions (`proofow_grind_w_cipher_cat{1,5,3}_ref`
  and `proofow_verify_w_cipher_cat{1,5,3}_ref` at lines
  `364, 390, 441, 467, 520, 546`) pass `(&ctr, PROOFOW_CTR_REVEALED_BYTES)` to
  `xof_seed_shake{128,256}`, and all six scalar SHAKE-PoW functions
  (`proofow_grind_w_shake_cat{1,3,5}` and `proofow_verify_w_shake_cat{1,3,5}` at
  lines `582, 605, 640, 663, 698, 721`) pass `(&ctr, 4)`.
- **4-way batched SHAKE grinder dispatch vs. `< 4` tail:** contrary to a
  static-only assumption that `PROOFOW_GRIND_SHAKE_4WAY`
  (`src/sdith_prng.c:730-770`)
  is dead code, `Optimized_Implementation` actively dispatches
  `proofow_grind_w_shake_cat{1,3,5}_4way` on x86-64 AVX2 hosts at
  `src/vole_parameters_avx2.c:27,69,111`,
  whose main loop packs counters into `uint32_t ctr32[4]` (`lines 739, 747`).
  However, its `< 4` tail near `CTR_MAX` (`line 761`) reverts to `&ctr, 4` on
  `uint64_t ctr`, and `vole_parameters_avx2.c:28,70,112` still dispatches the
  scalar `uint64_t` verifiers `proofow_verify_w_shake_cat{1,3,5}` (while x86-64
  itself is little-endian).
- **Signature serialization and deserialization in
  `src/sdith_signature.c:498,631`:**
  `sdith_sign` writes `memcpy(sign.proofow_ctr_reveal, &pow_ctr, PROOFOW_CTR_REVEALED_BYTES);`
  from `uint64_t pow_ctr`, and `sdith_verify` loads
  `memcpy(&proof_of_work_counter, sign.proofow_ctr_reveal, PROOFOW_CTR_REVEALED_BYTES);`
  into `uint64_t proof_of_work_counter = 0;`.

Primary submitted build and source files establish that the C package is
deliberately little-endian by design rather than claiming big-endian support:

- Across all 12 `Reference_Implementation` directories,
  `lib/aes/CMakeLists.txt:2-9`
  explicitly excludes the big-endian reference file `aes_ansi_ref.c`
  (`# aes_ansi_ref.c is the original big-endian public reference implementation; it is kept for documentation and is deliberately not compiled`)
  and compiles `lib/aes/aes_ansi_littleendian_ref.c`
  (unswapped 32-bit `GETU32`/`PUTU32`), while `Optimized_Implementation` targets
  little-endian x86-64.
- `src/gf192.c:27`
  (`little-endian v64[3]`),
  `src/vole_private.h:59-74`,
  `src/sdith_prng_private.h:11`
  (`aes128 little endian counter`), and
  `src/rsd.c:47`
  (`read as little-endian uint32s`) likewise assume little-endian host word
  order throughout.

If the code were ported to a 64-bit big-endian platform (`s390x`, `ppc64`,
`sparc64`, big-endian AArch64/MIPS64) without fixing `&ctr`, every
`uint64_t ctr < 2^32` has big-endian memory layout
`[00, 00, 00, 00, b3, b2, b1, b0]`. Reading 4 bytes at `&ctr` reads the constant
upper 32 bits `00 00 00 00` on every iteration `0 <= ctr < 2^32` (making
SHAKE-PoW grinding independent of `ctr`, while cipher-PoW signing writes
`00 00 00 00` onto the wire in place of any nonzero winning counter), and
`memcpy(&proof_of_work_counter, sign.proofow_ctr_reveal, 4)` in `sdith_verify`
loads the 4 wire bytes into bits `32..63` of `proof_of_work_counter`, corrupting
`s->p[0].v64[0] = (s->p[0].v64[0] & MASK_ELL_HI) | ctr` in cipher-PoW
verification whenever `ctr != 0`. Because big-endian platforms are unsupported
by the submitted C package's own `lib/aes/CMakeLists.txt` and field/PRNG layers,
this is a confirmed source-level host-endian portability hazard verified by
source census and little-endian-host byte-layout simulation (no big-endian
hardware run was performed).

### 2. Latent Reference vs. AVX2 cipher-grinder `s->p[0].v64[0]` carry mutation at `ctr = 2^32 - 1`

In `Reference_Implementation` (and non-AVX2 fallback paths), all three
cipher-PoW grinders `proofow_grind_w_cipher_cat{1,5,3}_ref`
(`src/sdith_prng.c:349-375,426-452,505-531`)
initialize the low 32 bits of `s->p[0].v64[0]` and `s->p[1].v64[0]` while
preserving their `PROOFOW_H0`-derived upper 32 bits via `MASK_ELL_HI`, and then
increment `s->p[*].v64[0]` directly inside `while (ctr < CTR_MAX)`:

```c
s->p[0].v64[0] = (s->p[0].v64[0] & MASK_ELL_HI) | ctr;
s->p[1].v64[0] = (s->p[1].v64[0] & MASK_ELL_HI) | ctr;
while (ctr < CTR_MAX) {
  ...
  ++ctr;
  ++s->p[0].v64[0];
  ++s->p[1].v64[0];
}
```

When iteration `ctr = 0xFFFFFFFF` (`2^32 - 1`) fails the `w - 1`-bit cipher
predicate, `++s->p[0].v64[0]` and `++s->p[1].v64[0]` carry from bit `31` into
bit `32`, permanently adding `1` to the persistent upper 32 bits of `s->p`
inside `proofow_state` before returning `0`. By contrast, the AVX2 cipher
grinders `proofow_grind_w_cipher_cat{1,5,3}_avx`
(`src/sdith_prng_avx2.c:175-193,243-261,311-329`)
pass `s->p` as `const void*` to `aes128_proofow_grind_avx2` /
`rijndael256_proofow_grind_avx2`, leaving the upper 32 bits of `s->p` untouched.
Any direct caller reusing `proofow_ctx_t` after `ctr = 0xFFFFFFFF` therefore
diverges between Reference and AVX2 on subsequent `proofow_grind_w` /
`proofow_verify_w` calls because `(s->p[0].v64[0] & MASK_ELL_HI) | ctr` retains
the carried bit `32`. Through the public signature APIs this desynchronization
is unreachable: `sdith_sign` calls `abort()` immediately if `proofow_grind_w`
returns `0` (`sdith_signature.c:491`), and `sdith_verify` re-runs `proofow_init`
on each call (`sdith_signature.c:632`).

### 3. Direct-call `echelon_pow2` misaligned-buffer `SIGSEGV` in Release builds and `#ifndef NDEBUG` `CREQUIRE_ALIGNMENT`

`src/sdith_arithmetic.h:8-10`
attaches over-aligned attributes to the internal field typedefs:

```c
typedef union gf128_t gf128 __attribute((aligned(16)));
typedef union gf192_t gf192 __attribute((aligned(8)));
typedef union gf256_t gf256 __attribute((aligned(32)));
```

However, the exported dispatch layer erases those types behind
`typedef void flambda_t;`
(`src/commons.h:20`)
and casts `flambda_t*` directly back to `gf256*` / `gf128*` inside
`gf256_flambda_echelon_pow2_ref`
(`src/gf256.c:317-341`),
`gf256_flambda_echelon_pow2_avx`
(`src/gf256_avx2.c:373-400`),
and `gf128_flambda_echelon_pow2_avx`
(`src/gf128_avx2.c:188-212`).
Only `gf256_echelon_pow2_avx` contains `CASSERT_ALIGNMENT(res, 32)` /
`CASSERT_ALIGNMENT(x, 32)` checks, which compile out under Release `-DNDEBUG`
(`src/vole_private.h:30-32`).
Similarly, all five `CREQUIRE_ALIGNMENT` checks in
`src/vole_to_piop.c:154-159,172-176`
are wrapped in `#ifndef NDEBUG`, stripping them in Release builds despite using
`CREQUIRE_ALIGNMENT` rather than `CASSERT_ALIGNMENT`.

At `-O3 -DNDEBUG` on x86-64, dereferencing `(const gf256*)x` and `(gf256*)res`
emits aligned 16-byte SSE `movdqa` instructions in `gf256_echelon_pow2_ref`
(crashing with `SIGSEGV` at 8- and 24-byte misaligned offsets while succeeding at
offset `16`) and aligned 32-byte AVX `vmovdqa` instructions in
`gf256_echelon_pow2_avx` (crashing with `SIGSEGV` at offsets `8`, `16`, and `24`
— a Reference-vs.-AVX2 behavioral divergence at offset `16`), while
`gf128_echelon_pow2_avx` faults at offsets `8` and `24`. Internal PIOP callers
(`src/piop_circuit.c:238,239,254`)
pass 32-byte-aligned `TMP_SPACE_MAP_ALIGNED` buffers with strides `lambda_bytes`
or `2 * lambda_bytes`, so normal `sdith_sign` / `sdith_verify` execution is
unaffected (distinct from the honest-execution UBSan pointer-cast sites tracked
in [SDitH-17](/nist/reports/SDitH-17.html)).

### 4. `tmp_bytes_reserve_local_var_aligned` general alignment under-count and minor defensive observations

`tmp_bytes_reserve_local_var_aligned`
(`src/piop_circuit.c:547-560`)
tracks scratch-arena sizing via `(local_size, last_alignment)`:

```c
if (var_align > tmp_bytes_comp->last_alignment) {
  tmp_bytes_comp->local_size =
      (tmp_bytes_comp->local_size + tmp_bytes_comp->last_alignment - 1) & (uint64_t)(-tmp_bytes_comp->last_alignment);
  tmp_bytes_comp->local_size += var_align - tmp_bytes_comp->last_alignment;
  tmp_bytes_comp->last_alignment = var_align;
} else {
  tmp_bytes_comp->local_size = (tmp_bytes_comp->local_size + var_align - 1) & (uint64_t)(-var_align);
}
tmp_bytes_comp->local_size += var_bytes;
```

Because the `var_align > last_alignment` branch folds the worst-case initial
base shift `var_align - 1` (`31` bytes for `var_align = 32`) directly into
`local_size` *before* adding `var_bytes`, a subsequent `var_align <= last_alignment`
reservation rounds `(31 + var_bytes)` up to a multiple of `32`, absorbing
`var_bytes <= 1` into the initial alignment slack instead of accounting for
inter-variable alignment padding. For two `1`-byte, `32`-byte-aligned variables,
`tmp_bytes_reserve_local_var_aligned` declares **`33` bytes**, whereas
`TMP_SPACE_MAP_ALIGNED`
(`src/vole_private.h:168-171`)
at `tmp_space ≡ 1 (mod 32)` aligns variable 1 to offset `32` (`[32, 33)`) and
variable 2 to offset `64` (`[64, 65)`), consuming **`64` bytes** (`+31`-byte
overrun). Across all 12 shipped parameter sets and all 32 base alignments
`0..31`, the macro/model sweep found every variable reserved at alignment
`32` in `sdith_keygen`, `sdith_sign`, and `sdith_verify` has size divisible by
`8` (or `>= 16`), so no shipped entry point overruns **in that model**: every
one of the `12 * 3 = 36` entry-point budgets clears its worst-case `tmp_space`
base alignment by **`1` byte of slack** (for
instance, Category I `sdith_verify`'s two-variable 32-byte prologue declares
`96` B vs. `95` B consumed at `base ≡ 1 (mod 32)`). The `12 * 3 * 32 = 1,152`
combinations are a macro/model sweep, not 1,152 runtime executions; only 96
live `cat1_fast` canary runs supplement it.

Two minor defensive source observations were verified alongside the arena
audit (public `void sdith_sign` / `crypto_sign` secret-key validation, buffer
aliasing, and PoW-exhaustion `abort()` behaviors are split out and rated Low in
[SDitH-21](/nist/reports/SDitH-21.html)):

- **Post-store `isibling` check
  (`src/vole_expansion.c:371,377,379`):**
  `verifier_open_midsize_grey_vole_from_seeds_bfs_ref` checks
  `CREQUIRE(isibling == topen + 1, ...)` only after writing into
  `sibling_nodes_idx[isibling++]`. Through `sdith_verify`, `topen` is computed by
  `estimate_topen` and checked against `par.target_topen`
  (`sdith_signature.c:637-638`) while `sibling_nodes_idx` is sized for
  `target_topen + 1` entries (`vole_expansion.c:320,342`), so no out-of-bounds
  write is reachable through `sdith_verify`.
- **`CASSERT`-only VOLE `2^16`-block domain-separation check and Category V
  rate-agnostic SHAKE finalize name
  (`src/sdith_prng.c:132,141,150,699,722`):**
  `vole_rng_ext_cat{1,3,5}_*` guards `domain_sep_check` (`out_bytes` within the
  `2^16`-block repetition tweak window) only with debug `CASSERT` (all 12
  shipped parameter sets use `Lslice <= 256` B, i.e., `<= 16` blocks); and
  `proofow_grind_w_shake_cat5` / `proofow_verify_w_shake_cat5` call
  `xof_finalize_and_output_shake128` on a `SHAKE256`-initialized `xof_ctx`, which
  is functionally benign because `xof_finalize_and_output_shake128` and
  `xof_finalize_and_output_shake256` (`sdith_prng.c:204-213`) have identical
  rate-agnostic implementations (`Keccak_HashFinal` + `Keccak_HashSqueeze` read
  `rate` from `inst`).

## Evidence

`reproduce_sdith_20.py` verifies **372** pinned SHA-256 file digests across all
24 `Reference_Implementation` and `Optimized_Implementation` directories, checks
every line anchor for Items 1–4 and the primary little-endian build/source files,
and executes clean-checkout C witnesses in a temporary directory. Item 1 is an
endianness **simulation on a little-endian host**, not big-endian hardware. Item
4 combines a macro/model sweep with 96 live `cat1_fast` canary runs:

| Item | Executed witness | Observed result |
|---|---|---|
| **1. 64-bit big-endian `&ctr`** | Primary `lib/aes/CMakeLists.txt` + source pins + `cat1_fast` SHAKE-PoW 4,096-counter big-endian `uint64_t` grind + `cat1_fast_cipherpow` big-endian verify (`wire_ctrc_le = 875`) + explicit LE repair | `lib/aes/CMakeLists.txt` omits `aes_ansi_ref.c` and compiles `aes_ansi_littleendian_ref.c`; `0 / 4,096` distinct XOF outputs during BE64 grind; BE64 cipher-PoW verify rejects valid LE signature (`0` vs. LE `1`); explicit 4-byte LE encoding matches `100%` |
| **2. Cipher-PoW `ctr = 2^32 - 1` carry** | `cat1_fast_cipherpow` `proofow_grind_w_cipher_cat1_ref` vs. `avx` and repaired Reference at `ctr = 0xFFFFFFFF`, followed by `ctr = 0` reuse and `[0, 4096)` verify sweep | Reference carries `s->p[0].v64[0] >> 32` from `0xeb48804e` to `0xeb48804f`, shifting next winning counter `447 -> 371` and causing **`13 / 4,096`** `proofow_verify_w` mismatches; AVX2 and repaired Reference keep `0xeb48804e` and counter `447` (`0` mismatches) |
| **3. Direct `echelon_pow2` alignment** | Forked-child `-O3 -DNDEBUG` calls across byte offsets `{0, 8, 16, 24}` + honest `cat5_short` internal PIOP control | `gf256_echelon_pow2_ref`: `[0, -11, 0, -11]`; `gf256_echelon_pow2_avx`: `[0, -11, -11, -11]` (`SIGSEGV` at offset `16` too); `gf128_echelon_pow2_avx`: `[0, -11, 0, -11]`; internal `cat5_short` verify returns **`1`** |
| **4. Scratch-arena & defensive checks** | Synthetic `(32, 1) + (32, 1)` check + `12` sets x `3` entry points x `32` base offsets (`1,152` combos) + `96` live canary-guarded `cat1_fast` runs + `cat5_fast` SHAKE finalize check | Synthetic declares **`33` B** vs. **`64` B** consumed at `base ≡ 1 (mod 32)` (**`+31` B overrun**); shipped sets have **`0 / 1,152` model-combination overruns** (`min_slack = 1` B; Cat-I verify 2-var prologue `96` B vs. `95` B); **`0 / 96`** live `cat1_fast` canary corruptions; Cat-V finalize matches `SHAKE256` `100%` |

## Classification and limits

**Informational / Confirmed / Implementation** for this consolidated report:

- Items 2–4 are **Confirmed latent direct-helper, synthetic, or macro/model
  behaviors** with no honest-API failure on the shipped configurations (`1,152`
  arena macro/model combinations plus `96` live `cat1_fast` canary runs).
- Item 1 is **Confirmed at source and byte-layout simulation level**: primary
  submitted files (`lib/aes/CMakeLists.txt`, `gf192.c`, `vole_private.h`,
  `sdith_prng_private.h`, `rsd.c`) establish that the submitted C package is
  deliberately little-endian and does not support big-endian targets, so the
  4-byte `&ctr` accesses on `uint64_t` are an additional host-endian portability
  hazard rather than a defect on a supported target.
- Public `sdith_sign` and `crypto_sign` secret-key validation, buffer aliasing,
  and PoW-exhaustion `abort()` behaviors are separately reproduced and rated
  `Low / Confirmed / Implementation` in [SDitH-21](/nist/reports/SDitH-21.html).

On non-AVX2 hosts, `reproduce_sdith_20.py` executes all 24-directory source
checks, Item 1 simulation, Item 2 (Reference vs. fresh/repaired Reference), Item
3 (`gf256_echelon_pow2_ref` on x86-64 + `cat5_short` control), and Item 4, while
recording `avx_tested = 0` for the AVX2-specific subchecks.

## Remediation

- **Item 1:** serialize and absorb `ctr` through an explicit 4-byte little-endian
  buffer `uint8_t ctr_le[4] = {(uint8_t)ctr, (uint8_t)(ctr >> 8), (uint8_t)(ctr >> 16), (uint8_t)(ctr >> 24)};`
  (and decode `proof_of_work_counter` with explicit little-endian shifts) across
  all 12 scalar PoW functions, the 4-way `< 4` tail (`sdith_prng.c:761`), and
  `sdith_signature.c:498,631`.
- **Item 2:** set `s->p[k].v64[0] = (s->p[k].v64[0] & MASK_ELL_HI) | (ctr & UINT64_C(0xFFFFFFFF));`
  on each cipher-PoW iteration instead of incrementing `s->p[k].v64[0]` across
  the 32-bit boundary.
- **Item 3:** load/store `gf256` and `gf128` elements via `memcpy` / unaligned
  intrinsics (`_mm256_loadu_si256`, `_mm_loadu_si128`) at `flambda_t*` entry
  boundaries, or keep `CREQUIRE_ALIGNMENT` active in Release builds outside
  `#ifndef NDEBUG`.
- **Item 4:** track `max_alignment` separately from `local_size` in
  `tmp_bytes_comp_t` (`local_size = align_up(local_size, var_align) + var_bytes`,
  returning `max_size + (max_alignment - 1)`), validate `isibling < target_topen + 1`
  before storing into `sibling_nodes_idx`, and call
  `xof_finalize_and_output_shake256` at `sdith_prng.c:699,722` (see
  [SDitH-21](/nist/reports/SDitH-21.html) for `sdith_sign` return-status and key-validation
  remediation).

## Reproduction

```sh
python3 SDitH/reproduce_sdith_20.py
```

Requires Python 3 on a 64-bit little-endian POSIX host with `fork()` and a C
compiler (`gcc` or `cc`); exits `77` (`SKIP`) if unavailable. AVX2 comparison
witnesses in Items 2 and 3 run automatically when the host x86-64 CPU supports
AVX2, AES-NI, PCLMULQDQ, and SSE2. All builds run in a temporary directory and
leave `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-20
```
