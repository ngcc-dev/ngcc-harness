# SNOVA-18 — Informational: author-written core DRBG in AVX2 and GFNI trees omits an initialization guard

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Author-written `src/snova_core/drbg.c` across all 36 directories in `Additional_Implementations/AVX2` (18) and `Additional_Implementations/GFNI` (18), where `makefile` compiles `src/snova_core/drbg.c` into `SNOVA_CORE_SRC` for ordinary targets and `src/snova_core/snova_rect_api.h` calls `randombytes` directly; stock NIST KAT `rng.c` in `Reference_Implementation`, `Optimized_Implementation`, and `Additional_Implementations/generic` is out of scope
Discovery: Trivial
Exploitation: Integration hazard in the AVX2/GFNI core library: because `makefile` compiles author-written `src/snova_core/drbg.c` into `SNOVA_CORE_SRC` for ordinary builds and `snova_rect_api.h` calls `randombytes` directly, calling `crypto_sign_keypair` without `randombytes_init` succeeds (`0`) from zero-initialized static AES-256-CTR state (`S.reseed_counter == 0`) and emits the identical deterministic keypair across processes
Remediation: Local
Credit: Freeman Slaughter; AVX2/GFNI `src/snova_core/drbg.c` core-library audit and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-15

## Defect

Unlike stock NIST KAT `rng.c` fixtures (which are deterministic test harnesses
outside production scope), all 36 `Additional_Implementations/AVX2` (18) and
`Additional_Implementations/GFNI` (18) directories ship an author-written
deterministic DRBG directly inside the core library:

1. **Compiled into ordinary core library targets:** all 36 byte-identical
   makefiles
   (`makefile:218-221,249,443` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/makefile#L218`))
   compile `src/snova_core/drbg.c` directly into `SNOVA_CORE_SRC` and
   `ALL_SRC` for ordinary build targets rather than confining it to KAT
   generation binaries.
2. **Called directly by the signing API:**
   `src/snova_core/snova_rect_api.h:6-20` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_api.h#L6`)
   invokes `randombytes` directly inside `snova_crypto_sign_keypair` (line 8)
   and `snova_crypto_sign` (line 19).
3. **No initialization guard in `src/snova_core/drbg.c`:**
   `src/snova_core/drbg.c:9-13` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/drbg.c#L9`)
   declares zero-initialized file-scope
   `static struct { uint8_t Key[32]; uint8_t V[16]; int reseed_counter; } S;`.
   Even though `drbg.c` is custom-written with `SNOVA_CLEAR_OBJ` zeroization
   (`drbg.c:39-40,54,72-73` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/drbg.c#L39`)),
   `randombytes` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/drbg.c#L57`)
   omits any `S.reseed_counter == 0` guard (and has no synchronization on `S`).

Calling `crypto_sign_keypair` before `randombytes_init` therefore runs
`AES-256-CTR` over `Key = 0^32` and `V = 1, 2, 3`, drawing the fixed 48-byte
seed (`AES256_0(1) || AES256_0(2) || AES256_0(3)`) in every fresh process.

## Evidence

The reproducer pins the SHA-256 digests of `makefile`, `src/snova_core/drbg.c`,
`src/snova_core/drbg.h`, and `src/snova_core/snova_rect_api.h` across all 36
`Additional_Implementations/AVX2` and `GFNI` directories, confirms that
`makefile` places `src/snova_core/drbg.c` inside `SNOVA_CORE_SRC` and `ALL_SRC`,
`snova_rect_api.h` calls `randombytes` directly, and `drbg.c` omits a
`reseed_counter == 0` check, then compiles unmodified
`Additional_Implementations/AVX2/SNOVA_I_K` and a guarded temporary copy:

- **Unseeded `crypto_sign_keypair` across processes:** two independent unseeded
  child processes return `0` and emit the byte-identical 376-byte `pk`
  (`SHA-256 = ccdbc44573fe430f3a3ca25ada4f7deb6e32c3f1ac03c3f9233f18795c2ad97e`)
  and 96-byte `sk` (public-seed prefix `530f8afbc74536b9a963b4f1c4cb738b`).
- **Seeded controls:** calling `randombytes_init` with two distinct 48-byte
  entropy inputs returns `0` and produces distinct keypairs differing from the
  uninitialized zero-state keypair.
- **Initialization-guard control:** a temporary `AVX2` copy adding
  `if (S.reseed_counter == 0) return -1;` in `src/snova_core/drbg.c` (paired
  with status propagation in `src/snova_core/snova_rect_api.h`, see
  [SNOVA-19](/nist/reports/SNOVA-19.html)) rejects unseeded `crypto_sign_keypair` with `-1` and
  accepts seeded calls (`0`, matching the unmodified seeded control).

## Classification and limits

Informational / Confirmed / Implementation:

- Under the [NIST evaluation baseline](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/doc/NIST-rules.md) and the stock NIST
  KAT RNG policy, stock NIST `rng.c` fixtures in `Reference_Implementation`,
  `Optimized_Implementation`, and `Additional_Implementations/generic` — and
  the absence of a bundled OS CSPRNG backend in a NIST submission package — are
  deterministic KAT fixtures out of scope rather than implementation
  vulnerabilities. (This report was narrowed on 15 December 2026 from its
  initial 12 December 2026 five-tree scope to the 36 author-written
  `src/snova_core/drbg.c` instances accordingly.)
- The SNOVA-specific defect in `Additional_Implementations/AVX2` and `GFNI` is
  packaging an unguarded, zero-initialized, author-written deterministic DRBG
  (`src/snova_core/drbg.c`) directly inside `SNOVA_CORE_SRC` for ordinary
  targets where `snova_rect_api.h` calls it automatically. Because this is an
  integration hazard outside the seeded KAT contract rather than a break under
  a working CSPRNG, it is rated Informational (reporter originally proposed
  Medium).

Move `src/snova_core/drbg.c` out of `SNOVA_CORE_SRC` into dedicated KAT-only
targets, fail closed (`return -1;`) whenever `S.reseed_counter == 0`, and check
the return value of `randombytes` in `src/snova_core/snova_rect_api.h` (see
[SNOVA-19](/nist/reports/SNOVA-19.html)).

## Reproduction

```sh
python3 SNOVA/reproduce_snova_18.py
```

The script requires Python 3 and a C11 compiler (using `AVX2` on capable x86-64
hosts and `snova_core`'s `SNOVA_ARCH_REF=1` fallback elsewhere), runs in about
8 s, and modifies no submitted file.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-18
```
