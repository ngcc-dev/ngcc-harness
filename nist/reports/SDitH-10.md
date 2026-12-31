# SDitH-10 — Low: Key generation and Category III seed-expansion helpers leave sk_seed, cipher round keys, and seed-padding buffers unwiped on the stack

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference and Optimized keygen (all 12 sets), Category III keygen/signing seed-padding buffers, and direct sign scratch
Discovery: Moderate
Exploitation: Local dead-stack reads recover unwiped sk_seed and cipher round keys after crypto_sign_keypair (rebuilding sk from pk) and Category III padded stack seeds in keygen/leaf-seed helpers
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); @ravikanthreddy89 (upstream sdith/sdith#7, Category III seed-padding stack buffers); independent multi-category stack-residue recovery, fresh-message verification, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

Both the NIST API wrapper and the core library explicitly attempt to scrub
ephemeral secret key-generation state before returning
([ngcc-harness#257](https://github.com/ngcc-dev/ngcc-harness/issues/257)):
`generator/sign.c:10-13,28-30` defines a `volatile`-pointer `secure_zeroize`
helper and wipes both `tmp_space` and `entropy` before `free()`, and comments
at `rsd.c:20-23`,
`sdith_signature.c:293-295`,
and `sdith_signature.h:64-65`
instruct callers to scrub `tmp_space` after `sdith_keygen` because it retains
the raw RSD solution.

However, `rsd_generate_random_instance_ref`
(`rsd.c:48-91`)
— which is byte-identical across all 24 `Reference_Implementation` and
`Optimized_Implementation` directories covering all 12 parameter sets —
allocates a 1,024-byte
`keygen_rng_ctx sk_rng` structure on the stack
(`sdith_prng.h:535-537`)
and never clears it before returning:

```c
  keygen_rng_ctx sk_rng;
  vole_params->keygen_rng.init(&sk_rng, sk_seed);
  ...
  for (uint64_t i = 0; i < rsd_w; i++) {
    uint32_t pos;
    do {
      pos = vole_params->keygen_rng.next_u32(&sk_rng);
    } while (pos >= npw_max);
    ...
  }
  /* ... pk_rng and y computation ... */
} /* sk_rng is never wiped before returning */
```

Per `sdith_prng_private.h:248-264`,
`sk_rng` holds the complete secret key-generation PRG state in plain stack
memory for both the portable and AVX2 backends:

- **Category I** (`struct keygen_rng_aes128_cat1_t`): 4 AES-128 CTR keystream
  blocks (`64` bytes in `buf[4]`) and all 11 AES-128 round keys (`176` bytes in
  `rk[11]`, where `rk[0]` is the verbatim 16-byte `sk_seed`).
- **Categories III and V** (`struct keygen_rng_rijndael256_t`): 4 Rijndael-256
  CTR keystream blocks (`128` bytes in `buf[4]`) and all 15 256-bit Rijndael-256
  round keys (`480` bytes / 30 16-byte sub-blocks in `rk[15]`, where `rk[0]`
  holds the verbatim 24-byte zero-padded or 32-byte `sk_seed`).

Because `sdith_keygen` derives the entire RSD witness deterministically from
`sk_seed` and the public key carries `pk_seed` in its first `lambda/8` bytes,
any local reader that inspects dead stack memory (for example via an
uninitialized stack variable, a crash dump, or stack-frame reuse) after
`crypto_sign_keypair` returns and the caller zeroes `sk` can recover `sk_seed`
directly from the intact round-key schedule, re-run key generation on
`(pk_seed || sk_seed)` to reconstruct the exact full secret key, and sign
arbitrary fresh messages.

### Category III 24-to-32-byte seed-padding stack buffers (`sdith/sdith#7`)

Independently reported upstream on 4 October 2026 by `@ravikanthreddy89` in
[sdith/sdith#7](https://github.com/sdith/sdith/issues/7), all four Category III
parameter sets (`cat3_fast`, `cat3_short`, `cat3_fast_cipherpow`,
`cat3_short_cipherpow`) pad 24-byte (`192`-bit) seeds with 8 zero bytes into
unwiped local stack arrays before scheduling Rijndael-256 keys across five
functions in `src/sdith_prng.c` (all 24 directories) and `src/sdith_prng_avx2.c`
(all 12 `Optimized_Implementation` directories):

1. **Category III key generation (`key256`):**
   `keygen_rng_init_rijndael256_cat3_ref`
   (`sdith_prng.c:1012-1019`)
   and `keygen_rng_init_rijndael256_cat3_avx`
   (`sdith_prng_avx2.c:880-887`)
   copy 24-byte `sk_seed` into `uint64_t key256[4] = {};` (lines `1015-1017`
   and `883-885`: declaration, `memcpy`, and key schedule)
   and return without wiping `key256`. Consequently, wiping `sk_rng` in `rsd.c`
   alone is incomplete as a general remediation on Category III whenever a
   callee frame or inlined `key256` slot is not overwritten by later calls.
2. **Category III signing GGM node and hidden-leaf expansion (`key256` and `k[4][32]`):**
   `extend_leaf_seed_cat3_rijndael256_ref`
   (`sdith_prng.c:64-68`),
   `extend_leaf_seed_cat3_rijndael256_avx2`
   (`sdith_prng_avx2.c:65-69`),
   and `extend_leaf_seed_cat3_rijndael256_4x_avx2`
   (`sdith_prng_avx2.c:83-89`,
   `uint8_t k[4][32] = {};`) copy ephemeral 24-byte GGM tree seeds — including
   `root_seed`, internal node seeds, and the hidden leaf seeds expanded at the
   end of `sdith_sign` in `full_ggm_tree_open_sibling_path_from_root`
   (`vole_expansion.c:694,726`)
   — onto the stack without wiping them (note that exposing even a single
   hidden leaf seed of repetition `e` alongside the signature's `N - 1` opened
   sibling-path leaves reconstructs repetition `e`'s full VOLE mask and unmasks
   `wit = circuit_in_pub XOR u`). On x86-64 GCC `-O3 -DNDEBUG`, the immediately
   following sibling call `ggm_commit_rng_ext_cat3_rijndael256_{ref,avx2}` at
   `vole_expansion.c:727` (`uint8_t output512[64] = {};`) happens to reuse the
   same 32-byte callee frame depth after `sdith_sign`, whereas returning from
   `keygen_rng_init_rijndael256_cat3_{ref,avx}`,
   `extend_leaf_seed_cat3_rijndael256_{ref,avx2}`, or
   `extend_leaf_seed_cat3_rijndael256_4x_avx2` leaves `key256` (`32` B) and all
   four padded seeds in `k[4][32]` (`128` B) intact on the dead stack.

The same zero-padding pattern (`uint64_t key256[4] = {};`) also appears in
`matrix_rng_init_rijndael256_cat3_ref`
(`sdith_prng.c:792-802`)
and `matrix_rng_init_rijndael256_cat3_avx`
(`sdith_prng_avx2.c:375-385`),
but these are excluded from the five-site census: every `matrix_rng_init`
caller (`rsd.c:67,116,211`)
passes the public `pk_seed` (or the public-key seed parameter `h_seed`), so
their residual `key256` holds only public key material. The reproducer checks
this exclusion in source.

As a secondary library-API observation, `sdith_sign`
(`sdith_signature.c:319,350`)
retains `root_seed` and signing VOLE/GGM intermediates in the caller-supplied
`tmp_space` on return; while `generator/sign.c:47-48` scrubs `tmp_space` after
signing, `sdith_signature.h:100`
documents caller scrubbing only on `sdith_keygen` (`lines 64-65`), not on
`sdith_sign`. The original reporter also noted that the same `rsd.c`
key-generation code is integrated in `liboqs 0.17.0`
(`SDitH3-L{1,3,5}-gf2-*`).

## Evidence

`reproduce_sdith_10.py` pins the SHA-256 digests of `src/rsd.c`,
`src/sdith_prng.c`, `src/sdith_prng.h`, `src/sdith_prng_private.h`,
`src/vole_expansion.c`, `src/sdith_signature.h`, and `generator/sign.c` across
all 24 `Reference_Implementation` and `Optimized_Implementation` directories
(plus `src/sdith_prng_avx2.c` across all 12 `Optimized_Implementation`
directories), builds unmodified Release (`-O3 -DNDEBUG`) binaries in a
temporary directory, runs `crypto_sign_keypair` on a driver-owned
`0xA5`-prefilled `pthread` stack, immediately wipes the caller's `sk` buffer,
snapshots the dead stack region, blindly locates `sk_seed` by recognizing the
intact AES-128 or Rijndael-256 key schedule on the dead stack, reconstructs the
full `sk` from `(pk_seed || recovered_sk_seed)`, and verifies a fresh-message
signature through unmodified `crypto_sign_open`:

| Target (`-O3 -DNDEBUG`) | `sk_seed` hits on dead stack | Round-key blocks on dead stack | Keystream blocks on dead stack | Blind `sk` rebuild (`pk`/`sk` exact) | Fresh-message `crypto_sign_open` | Direct `sdith_sign` `root_seed` in `tmp_space` |
|---|---|---|---|---|---|---|
| `Reference/cat1_fast` | `1` (16 B) | `11/11` (176 B AES-128) | `4` | Exact (`1/1`) | `rc == 0` (exact msg) | `2` hits |
| `Optimized/cat1_fast` (AVX2) | `1` (16 B) | `11/11` (176 B AES-128) | `4` | Exact (`1/1`) | `rc == 0` (exact msg) | `2` hits |
| `Reference/cat3_fast` | `1` (24 B) | `30/30` (480 B Rijndael-256) | `4` | Exact (`1/1`) | `rc == 0` (exact msg) | `2` hits |
| `Optimized/cat3_fast` (AVX2) | `1` (24 B) | `30/30` (480 B Rijndael-256) | `4` | Exact (`1/1`) | `rc == 0` (exact msg) | `2` hits |
| `Reference/cat5_short` | `1` (32 B) | `30/30` (480 B Rijndael-256) | `4` | Exact (`1/1`) | `rc == 0` (exact msg) | `2` hits |
| `Optimized/cat5_short_cipherpow` (AVX2) | `1` (32 B) | `30/30` (480 B Rijndael-256) | `4` | Exact (`1/1`) | `rc == 0` (exact msg) | `2` hits |

- **Category III `key256` and `extend_leaf_seed` dead-stack checks (`Reference/cat3_fast` and `Optimized/cat3_fast`, `-O3 -DNDEBUG`):**
  all Category III runtime evidence in this report (this bullet, the table
  row, and the repaired controls) was executed on `Reference/cat3_fast` and
  `Optimized/cat3_fast` only; `cat3_short`, `cat3_fast_cipherpow`, and
  `cat3_short_cipherpow` are covered by the source census and SHA-256 pins
  (`sdith_prng.c` byte-identical across all 24 directories and
  `sdith_prng_avx2.c` across all 12 Optimized directories), not by execution.
  - Invoking `vole_params.keygen_rng.init(&sk_rng, sk_seed)` on a
    `0xA5`-prefilled `pthread` stack and immediately volatile-wiping `sk_rng`
    still leaves the 32-byte zero-padded `key256` (`sk_seed || 0^64`) intact on
    the dead stack (`1` hit in both `Reference/cat3_fast` and
    `Optimized/cat3_fast`).
  - Invoking `vole_params.extend_leaf_seed(ext_seed, hidden_leaf_seed)` and
    `vole_params.extend_leaf_seed_4x(ext_seeds4, leaf_seeds4)` on the actual
    signing hidden leaf seeds (from `vole_expansion.c:726` / `:186`) and
    immediately volatile-wiping `ext_seed` and `ext_seeds4` leaves the 32-byte
    padded hidden leaf seed in `key256` (`1` hit in both Reference and
    Optimized) and all **`4/4`** padded 24-byte leaf seeds in `k[4][32]` on
    `Optimized/cat3_fast` (`1` last-iteration `key256` hit on
    `Reference/cat3_fast`; whole-call `sdith_sign` frame reuse by
    `ggm_commit_rng_ext_cat3_rijndael256_*` is also recorded).
- **Prefill and negative controls:** scanning the `0xA5`-prefilled stack before
  `crypto_sign_keypair` yields `0` hits; searching the post-keygen dead stack
  for an unused 16-byte control pattern yields `0` hits.
- **Volatile-wipe repaired controls (`Reference/cat1_fast`,
  `Optimized/cat1_fast`, `Reference/cat3_fast`, and `Optimized/cat3_fast` at
  `-O3 -DNDEBUG`):** adding `volatile` wipes of `sk_rng` in `rsd.c` and of
  `key256` and `k[4][32]` in `sdith_prng.c` and `sdith_prng_avx2.c` leaves
  **`0`** `sk_seed` hits, **`0`** round-key blocks, **`0`** keystream blocks,
  **`0`** blind recoveries, and **`0`** Category III `key256` / `k[4][32]`
  dead-stack hits while producing byte-identical public keys, secret keys, and
  valid signatures.

## Classification and limits

Low / Confirmed / Implementation under the [security methodology](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md).
The general residue table executes Reference/Optimized `cat1_fast`,
Reference `cat5_short`, and (on AVX2 hosts) Optimized `cat5_short_cipherpow`.
The new Category III issue-7 residue and its repaired controls are executed only
on Reference/Optimized `cat3_fast`; the other Category III sets are
source-pinned, not runtime-confirmed. Public-seed
`matrix_rng_init_rijndael256_cat3_{ref,avx}` callers are excluded from the
secret-site census. The residue requires local read access to freed stack memory of the
key-generation or signing process (outside NIST's black-box EUF-CMA model), so
it is rated **Low** in line with the cross-scheme secret-residue precedents
(`QR-UOV-5`, `FAEST-8`, `SNOVA-16`, `UOV-8`, and `SQIsign-8`). It is a clear
security-hygiene defect because the same code already implements explicit
`volatile` zeroization for heap scratch (`tmp_space`) and `entropy` precisely to
prevent secret material from persisting after `crypto_sign_keypair` and
`crypto_sign`.

**Remediation:** Scrub `sk_rng` (and stack temporaries `pos`, `quo`) in
`rsd_generate_random_instance_ref` (`src/rsd.c`) immediately after the
position-sampling loop completes, and scrub the Category III 32-byte stack
padding buffers `key256` and `k[4][32]` in
`keygen_rng_init_rijndael256_cat3_ref` (`src/sdith_prng.c:1015-1017`),
`keygen_rng_init_rijndael256_cat3_avx` (`src/sdith_prng_avx2.c:883-885`),
`extend_leaf_seed_cat3_rijndael256_ref` (`src/sdith_prng.c:65-67`),
`extend_leaf_seed_cat3_rijndael256_avx2` (`src/sdith_prng_avx2.c:66-68`), and
`extend_leaf_seed_cat3_rijndael256_4x_avx2` (`src/sdith_prng_avx2.c:86`) using a
`volatile`-pointer or `explicit_bzero`/`memset_explicit` helper before
returning. Also document in `src/sdith_signature.h` that callers invoking
`sdith_sign` directly must scrub `tmp_space` on return.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_10.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-10
```
