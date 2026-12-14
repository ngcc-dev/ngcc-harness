# SDitH-10 — Low: Key generation leaves sk_seed, full cipher round-key schedule, and keystream blocks unwiped on the stack

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 12 parameter sets across all 24 Reference_Implementation and Optimized_Implementation directories (byte-identical rsd.c, sdith_prng.h, sdith_prng_private.h, sdith_signature.h, and generator/sign.c); both the portable and AVX2 key-generation PRG backends leave keygen_rng_ctx sk_rng unwiped on the dead stack
Discovery: Moderate
Exploitation: Unwiped stack residue after crypto_sign_keypair exposes the complete sk_seed, the full AES-128 (176 B) or Rijndael-256 (480 B) round-key schedule, and 4 CTR keystream blocks to a local stack-memory reader; blind recovery of sk_seed from the dead stack plus the public key reconstructs the exact full secret key and produces fresh signatures accepted by unmodified crypto_sign_open
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); independent multi-category stack-residue recovery, fresh-message verification, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

Both the NIST API wrapper and the core library explicitly attempt to scrub
ephemeral secret key-generation state before returning
([ngcc-harness#257](https://github.com/ngcc-dev/ngcc-harness/issues/257)):
`generator/sign.c:10-13,28-30` defines a `volatile`-pointer `secure_zeroize`
helper and wipes both `tmp_space` and `entropy` before `free()`, and comments
at `rsd.c:20-23` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/rsd.c#L20`),
`sdith_signature.c:293-295` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L293`),
and `sdith_signature.h:64-65` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.h#L64`)
instruct callers to scrub `tmp_space` after `sdith_keygen` because it retains
the raw RSD solution.

However, `rsd_generate_random_instance_ref`
(`rsd.c:48-91` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/rsd.c#L48`))
— which is byte-identical across all 24 `Reference_Implementation` and
`Optimized_Implementation` directories — allocates a 1,024-byte
`keygen_rng_ctx sk_rng` structure on the stack
(`sdith_prng.h:535-537` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_prng.h#L535`))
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

Per `sdith_prng_private.h:248-264` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_prng_private.h#L248`),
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

As a secondary library-API observation, `sdith_sign`
(`sdith_signature.c:319,350` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L319`))
retains `root_seed` and signing VOLE/GGM intermediates in the caller-supplied
`tmp_space` on return; while `generator/sign.c:47-48` scrubs `tmp_space` after
signing, `sdith_signature.h:100` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.h#L100`)
documents caller scrubbing only on `sdith_keygen` (`lines 64-65`), not on
`sdith_sign`. The reporter also noted that the same `rsd.c` key-generation code
is integrated in `liboqs 0.17.0` (`SDitH3-L{1,3,5}-gf2-*`).

## Evidence

`reproduce_sdith_10.py` pins the SHA-256 digests of `src/rsd.c`,
`src/sdith_prng.h`, `src/sdith_prng_private.h`, `src/sdith_signature.h`, and
`generator/sign.c` across all 24 `Reference_Implementation` and
`Optimized_Implementation` directories, builds unmodified Release
(`-O3 -DNDEBUG`) binaries in a temporary directory, runs `crypto_sign_keypair`
on a driver-owned `0xA5`-prefilled `pthread` stack, immediately wipes the
caller's `sk` buffer, snapshots the dead stack region, blindly locates `sk_seed`
by recognizing the intact AES-128 or Rijndael-256 key schedule on the dead
stack, reconstructs the full `sk` from `(pk_seed || recovered_sk_seed)`, and
verifies a fresh-message signature through unmodified `crypto_sign_open`:

| Target (`-O3 -DNDEBUG`) | `sk_seed` hits on dead stack | Round-key blocks on dead stack | Keystream blocks on dead stack | Blind `sk` rebuild (`pk`/`sk` exact) | Fresh-message `crypto_sign_open` | Direct `sdith_sign` `root_seed` in `tmp_space` |
|---|---|---|---|---|---|---|
| `Reference/cat1_fast` | `1` (16 B) | `11/11` (176 B AES-128) | `4` | Exact (`1/1`) | `rc == 0` (exact msg) | `2` hits |
| `Optimized/cat1_fast` (AVX2) | `1` (16 B) | `11/11` (176 B AES-128) | `4` | Exact (`1/1`) | `rc == 0` (exact msg) | `2` hits |
| `Reference/cat3_fast` | `1` (24 B) | `30/30` (480 B Rijndael-256) | `4` | Exact (`1/1`) | `rc == 0` (exact msg) | `2` hits |
| `Reference/cat5_short` | `1` (32 B) | `30/30` (480 B Rijndael-256) | `4` | Exact (`1/1`) | `rc == 0` (exact msg) | `2` hits |
| `Optimized/cat5_short_cipherpow` (AVX2) | `1` (32 B) | `30/30` (480 B Rijndael-256) | `4` | Exact (`1/1`) | `rc == 0` (exact msg) | `2` hits |

- **Prefill and negative controls:** scanning the `0xA5`-prefilled stack before
  `crypto_sign_keypair` yields `0` hits; searching the post-keygen dead stack
  for an unused 16-byte control pattern yields `0` hits.
- **Volatile-wipe repaired controls (`Reference/cat1_fast` and
  `Optimized/cat1_fast` at `-O3 -DNDEBUG`):** adding a `volatile` wipe of
  `sk_rng` (and `pos`, `quo`) immediately after the sampling loop in a
  temporary copy of `rsd.c` leaves **`0`** `sk_seed` hits, **`0/11`**
  round-key blocks, **`0`** keystream blocks, and **`0`** blind recoveries on
  the dead stack while producing byte-identical public keys, secret keys, and
  valid signatures.

## Classification and limits

Low / Confirmed / Implementation under [`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md).
The residue requires local read access to freed stack memory of the
key-generation process (outside NIST's black-box EUF-CMA model), so it is rated
**Low** in line with the cross-scheme secret-residue precedents (`QR-UOV-5`,
`FAEST-8`, `SNOVA-16`, `UOV-8`, and `SQIsign-8`). It is a clear security-hygiene
defect because the same code already implements explicit `volatile` zeroization
for heap scratch (`tmp_space`) and `entropy` precisely to prevent secret key
material from persisting after `crypto_sign_keypair`.

**Remediation:** Scrub `sk_rng` (and stack temporaries `pos`, `quo`) in
`rsd_generate_random_instance_ref` (`src/rsd.c`) with a `volatile`-pointer or
`explicit_bzero`/`memset_explicit` wipe immediately after the position-sampling
loop completes. Also document in `src/sdith_signature.h` that callers invoking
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
