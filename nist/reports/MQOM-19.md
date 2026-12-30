# MQOM-19 — Low: Bitsliced and reference Rijndael leave GGM leaf-seed states unwiped on the stack, with Category-1 dead-stack key-recovery witnesses

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference and Optimized C portable bitsliced and reference software Rijndael backends, all 18 parameter sets
Discovery: Moderate
Exploitation: Dead-stack residue witness: unwiped software Rijndael states after low-memory or finalized signing enable full sk recovery and fresh forgery given in-process stack disclosure
Remediation: Local
Credit: Upstream mqom/mqom-v3 commits a698752 and 951a729; Freeman Slaughter, with AI assistance (downstream liboqs gap audit); Round 3 submission scope discovery, rijndael_ref.c dead-store elimination analysis, and blind dead-stack key-recovery reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

## Defect

Across all 36 submitted C directories (18 `Reference_Implementation` and 18
`Optimized_Implementation`, identical per parameter set), top-level signing
routines wipe their own stack frames with `mqom_cleanse` and
`rijndael/rijndael_ct64.c` wipes temporary key-schedule structs with
`rijndael_cleanse`, yet the software Rijndael encryption primitives leave secret
GGM leaf-seed cipher states unwiped on the dead callee stack.

In MQOM v3, block-cipher encryption inverts the secret/public roles of standard
symmetric encryption: **every Rijndael key is public** (`TweakSalt(salt, ...)`
during GGM tree expansion, `SeedCommit`, and `SeedExpand`; `mseed_eq` during
`ExpandEquations`; and `sig_id`-derived keys during grinding), whereas **the
secrets are the GGM seed plaintexts (`lseed`) and their raw unmasked
ciphertexts `Enc(ts, lseed)`** before the Davies–Meyer-style `XOR LinOrtho(lseed)`
feedforward in `SeedCommit` and `SeedExpand`. Because `ts = TweakSalt(sig.salt,
...)` is published via `sig.salt`, any surviving raw ciphertext block
`Enc(ts, lseed)` on the dead stack immediately decrypts offline under public
`ts` back to the secret `lseed`:

1. **Portable constant-time bitsliced Rijndael (`RIJNDAEL_BITSLICE`) omits stack
    cleansing completely — even under `USE_ENC_CTX_CLEANSING=1`
    (`rijndael/rijndael_ct64_enc.h:853-1085`):**
    `RIJNDAEL_BITSLICE` is the default portable constant-time backend selected
    by `rijndael/rijndael_platform.h:26-41`
    whenever hardware AES is unavailable, and explicitly selected by `Makefile`
    under `FORCE_PLATFORM_REF=1` (`Makefile:549-567`),
    `FORCE_PLATFORM_AARCH64=1` (`Makefile:613-629`),
    `FORCE_PLATFORM_AARCH64_SHA3=1` (`Makefile:646-662`), and
    `FORCE_PLATFORM_ARM32_NEON=1` (`Makefile:681-698`). Both encryption macros
    `CORE_CT64_BITSLICE_ENCRYPT` (`lines 855-981`) and
    `CORE_CT64_BITSLICE_ENCRYPT_ALREADY_BITSLICED` (`lines 983-1085`) allocate
    stack-local `uint64_t q[8]` (`64` B bitsliced state), `uint32_t w[16]`
    (`64` B de-interleaved blocks), and — on Categories 3 and 5
    (`RIJNDAEL_256_256`) — block-scoped `uint32_t w_tmp[8]` (`32` B at lines
    `907, 949, 1010, 1052`), write the raw unmasked ciphertexts `Enc(ts_0,
    lseed)` and `Enc(ts_1, lseed)` into `w` (and `w_tmp`) right before returning,
    and **never call `rijndael_cleanse` on `q`, `w`, or `w_tmp`** (nor on
    `comp_skey[120]`, which holds public `TweakSalt` round keys). Moreover,
    `USE_ENC_CTX_CLEANSING` is disabled by default (`Makefile:488-490`), and
    even when enabled (`USE_ENC_CTX_CLEANSING=1`, forced under
    `MQOM3_FOR_LIBOQS`), `enc_clean_ctx*` wipes only the caller's public
    key-schedule struct while leaving `q`, `w`, and `w_tmp` untouched in the
    dead encryption frame.

2. **Reference constant-time Rijndael (`RIJNDAEL_CONSTANT_TIME_REF=1`) uses
    plain `memset`, which the tested host GCC `-O3` dead-store-eliminates
    (`rijndael/rijndael_ref.c:88-89,172-173,316`):**
    `RIJNDAEL_ENC` ends at line `316` with `memset(state, 0, sizeof(state));`
    instead of `rijndael_cleanse(state, sizeof(state))` (while `SUB_BYTES_SR`
    and `MIX_COLUMNS` at lines `89` and `173` declare `uint8_t s[32]` with no
    wipe at all). In the tested host GCC `-O3` objects, the compiler completely
    eliminates the dead `memset` on `state` (other compilers and targets were not
    assessed), leaving the final `16`- or `32`-byte raw ciphertext
    `Enc(ts_1, lseed)` (from the second block of `*_ref_enc_x2_x2`) intact on the
    dead stack. Similarly, `rijndael/rijndael_table.c:682-690` uses plain
    `memset` on `X0..X7` and `Y0..Y7`.

3. **Latent unwiped helpers and `keygen.c` error cleanup:**
    In `blc/seed_commit_impl.h:139-294`
    (`SeedCommit_x2`, `SeedCommit_x4_x4`, `SeedCommit_x4_ecb`) and
    `blc/seed_commit_memopt_impl.h:161-206`
    (`SeedCommit_x4_ecb`), stack-local `linortho_seed*`, `seeds_flat`, and
    `ct*_out` omit `#ifndef SEED_COMMIT_PUBLIC` `mqom_cleanse` calls (unlike
    active `SeedCommit` and `SeedCommit_x8_ecb`); all three helpers are
    currently uncalled in `v3.0.0`. In addition,
    `keygen.c:185`
    uses plain `memset(sk, 0, MQOM3_SK_SIZE)` instead of `mqom_cleanse` on
    key-generation error paths; these uncalled helpers and the keygen error path are source-only observations rather than exercised recovery paths.

### Why a single surviving `BLC_Open` frame exposes 100% of `sk` (`x`)

In `Sign_memopt` (`SIGN_MEMOPT=1`), `Sign_default` with
`BLC_DEFAULT_NO_KEEP_TREES=1`, and `Sign_Finalize` (`crypto_sign_finalize`), the
final protocol subroutine before `Sign_*` cleans its own frame and returns is
`BLC_Open*` (`CT_BLC_Open_memopt` at `blc/blc_ct_memopt.c:167-212`,
`CT_BLC_Open_default` `!BLC_KEEP_ALL_TREES_IN_MEMORY` at
`blc/blc_ct_default.c:156-166`, `OT_BLC_Open_memopt` at
`blc/blc_ot_memopt.c:250-259`, and `OT_BLC_Open_default`
`!BLC_KEEP_ALL_TREES_IN_MEMORY` at `blc/blc_ot_default.c:168-177`). On its last
iteration `e = tau - 1`, `BLC_Open*` calls `SeedCommit(&seedcommit_ctx,
lseed_hidden, ls_com[tau - 1])` specifically on the **hidden leaf seed
`lseed[tau - 1][i_star[tau - 1]]`** that the signature is designed to conceal.
Nothing called afterward in `Sign_*`'s `err:` epilogue descends as deep as that
`SeedCommit -> sc_encrypt_x2_x2` callee frame:

1. From the public signature alone (`sig.salt`, `sig.nonce`, `sig.sig_id`), an
    observer with dead-stack read access derives `i_star[0..tau-1]` and the
    public keys `ts_0 = TweakSalt(sig.salt, SALT_SEL_BLC_LEFT, tau - 1)` and
    `ts_1 = TweakSalt(sig.salt, SALT_SEL_BLC_RIGHT, tau - 1)`, slides a
    `SEED_SIZE`-byte window `W` over the dead stack, decrypts `cand = Dec(ts_b,
    W)` (`b = 0` hits `w[0..3]` in `RIJNDAEL_BITSLICE`; `b = 1` hits both
    `w[4..7]` in `RIJNDAEL_BITSLICE` and `state[0..15]` in
    `RIJNDAEL_CONSTANT_TIME_REF=1`), and checks `SeedCommit_pub(ts_0, ts_1,
    cand) == ls_com[tau - 1]` (`2 * lambda`-bit commitment check).
2. Combining the recovered hidden leaf seed `lseed[tau - 1][i_star[tau - 1]]`
    with the `N - 1` sibling leaf seeds publicly opened in `sig` yields **all `N`
    leaf seeds** of execution `e = tau - 1`:
    - **Correlated-Tree (`-ct`):** in `CT`, the XOR of all `N` leaf seeds equals
      `delta = DeriveDelta(x) = x[0 .. SEED_SIZE - 1]`, while expanding all `N`
      leaves via `SeedExpand_pub` and XORing their tail accumulator with public
      `partial_delta_x[tau - 1]` recovers `x[SEED_SIZE .. |x|_8 - 1]` — yielding
      **100% of `x`** (and `sk = pk || x`).
    - **One-Tree (`-ot`):** expanding all `N` leaves of execution `e = tau - 1`
      via `SeedExpand_pub` gives `acc_x`, and XORing with public
      `delta_x[tau - 1] = x XOR acc_x` immediately yields **100% of `x`** (and
      `sk = pk || x`).

(By contrast, in default `BLC_KEEP_ALL_TREES_IN_MEMORY` `Sign_default`,
`BLC_Open_default` copies precomputed `key->ls_com` from the heap without
calling `SeedCommit`, and intermediate `ComputePAlpha` / `Hash_1`–`Hash_4` /
`SampleChallenge` frames overwrite `BLC_Commit`'s earlier cipher frame.)

## Evidence

The standalone reproducer [`reproduce_mqom_19.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MQOM/reproduce_mqom_19.py) pins
`rijndael/rijndael_ct64_enc.h`, `rijndael/rijndael_ct64.c`,
`rijndael/rijndael_ref.c`, `rijndael/rijndael_table.c`,
`rijndael/rijndael_common.h`, `rijndael/rijndael_platform.h`,
`blc/seed_commit_impl.h`, `blc/seed_commit_memopt_impl.h`, `keygen.c`,
`common.h`, and all 36 `Makefile`s by SHA-256 across all 36 C directories,
verifies dead-store elimination of `memset(state, 0, sizeof(state))` in the
tested host GCC `-O3` `rijndael_ref.o` via `objdump -dr`, and runs process-isolated pthread
dead-stack key-recovery witnesses on unmodified `mqom3_cat1_gf16_fast_ct` and
`mqom3_cat1_gf16_fast_ot` built with `FORCE_PLATFORM_REF=1
USE_ENC_CTX_CLEANSING=1` (prefilling an `8` MiB worker pthread stack with
`0xA5`, zeroing the driver's copy of `sk` with `mqom_cleanse` before scanning,
recovering `sk` solely from the dead stack + public `(pk, sig)`, and forging a
signature on a never-signed message verified by unmodified `crypto_sign_open`):

The all-36 directory pins establish source-defect presence, not end-to-end
exploitability in every configuration. The recovery and forgery witnesses below
are limited to seven configurations of the two named Category-1 CT/OT sets on
the tested host.

| Build / path (`USE_ENC_CTX_CLEANSING=1`) | `ts_0` hits | `ts_1` hits | `100%` `sk` (`96 / 96` B) | Fresh-message forgery (`crypto_sign_open == 0`) |
|---|---:|---:|:---:|:---:|
| `cat1_gf16_fast_ct` `RIJNDAEL_BITSLICE` (`SIGN_MEMOPT=1`) | `1` | `1` | Yes | Yes |
| `cat1_gf16_fast_ct` `RIJNDAEL_BITSLICE` (`BLC_DEFAULT_NO_KEEP_TREES=1`) | `1` | `1` | Yes | Yes |
| `cat1_gf16_fast_ct` `RIJNDAEL_BITSLICE` (`crypto_sign_finalize`) | `1` | `1` | Yes | Yes |
| `cat1_gf16_fast_ot` `RIJNDAEL_BITSLICE` (`SIGN_MEMOPT=1`) | `1` | `1` | Yes | Yes |
| `cat1_gf16_fast_ot` `RIJNDAEL_BITSLICE` (`BLC_DEFAULT_NO_KEEP_TREES=1`) | `1` | `1` | Yes | Yes |
| `cat1_gf16_fast_ot` `RIJNDAEL_BITSLICE` (`crypto_sign_finalize`) | `1` | `1` | Yes | Yes |
| `cat1_gf16_fast_ct` `RIJNDAEL_CONSTANT_TIME_REF=1` (`crypto_sign_finalize`, GCC `-O3` DSE) | `0` | `1` | Yes | Yes |
| Prefill-only negative control (`0xA5`, no signing call on worker stack) | `0` | `0` | No (`0`) | n/a |
| `cat1_gf16_fast_ct` default `BLC_KEEP_ALL_TREES_IN_MEMORY` `Sign_default` (frame-overwrite control) | `0` | `0` | No (`0`) | n/a |
| Repaired `rijndael_cleanse` controls (`ct64` CT, `ct64` OT, and `rijndael_ref` CT) | `0` | `0` | No (`0`) | n/a |

## Classification and limits

Low / Confirmed / Implementation under the classification policy. Unwiped
post-return stack residue of key-equivalent GGM leaf-seed ciphertexts requires
an in-process memory-disclosure primitive or uninitialized stack read in the
signer's address space, matching the `Low` stack/heap-residue precedent of
[FAEST-8](/nist/reports/FAEST-8.html), [FAEST-10](/nist/reports/FAEST-10.html),
[QR-UOV-5](/nist/reports/QR-UOV-5.html), and [SDitH-10](/nist/reports/SDitH-10.html).
The all-36 source pins do not imply end-to-end recovery in every parameter set
or backend; demonstrated recovery is limited to the seven tested Category-1
CT/OT configurations. Hardware AES backends (`RIJNDAEL_AES_NI`, `RIJNDAEL_VAES`,
`RIJNDAEL_ARM_AES`) and `Reference_Implementation_Python` were not evaluated and
are outside the tested C stack-residue path; no unaffected claim is made.

## Proposed fixes

Upstream `mqom/mqom-v3` commits `a698752` and `951a729` add cleansing to
`rijndael/rijndael_ct64_enc.h`, `blc/seed_commit_impl.h`, and `keygen.c`:

1. **`rijndael/rijndael_ct64_enc.h` (upstream `mqom/mqom-v3` commit
    `a698752`):** hoist `uint32_t w_tmp[8]` to macro top scope and
    unconditionally call `rijndael_cleanse(q, sizeof(q))`,
    `rijndael_cleanse(w, sizeof(w))`, and `rijndael_cleanse(w_tmp,
    sizeof(w_tmp))` (plus `comp_skey` in `CORE_CT64_BITSLICE_ENCRYPT`) before
    exiting both `CORE_CT64_BITSLICE_ENCRYPT` and
    `CORE_CT64_BITSLICE_ENCRYPT_ALREADY_BITSLICED`.
2. **`rijndael/rijndael_ref.c` and `rijndael/rijndael_table.c`:** replace plain
    `memset(state, 0, sizeof(state))` at `rijndael/rijndael_ref.c:316` with
    `rijndael_cleanse(state, sizeof(state))`, wipe `uint8_t s[32]` in
    `SUB_BYTES_SR` and `MIX_COLUMNS` (`lines 89, 173`) with `rijndael_cleanse`,
    and replace the plain `memset` calls at `rijndael/rijndael_table.c:682-690`
    with `rijndael_cleanse` (or remove misleading dead `memset`s).
3. **`blc/seed_commit_impl.h`, `blc/seed_commit_memopt_impl.h`, and `keygen.c`
    (upstream `mqom/mqom-v3` commit `951a729` for `seed_commit_impl.h` and
    `keygen.c`):** add `#ifndef SEED_COMMIT_PUBLIC` `mqom_cleanse` on
    `linortho_seed*`, `seeds_flat`, and `ct*_out` in
    `blc/seed_commit_impl.h:139-294` and `SeedCommit_x4_ecb_F` in
    `blc/seed_commit_memopt_impl.h:161-206`, and replace `memset` with
    `mqom_cleanse(sk, MQOM3_SK_SIZE)` at `keygen.c:185`. Enable
    `USE_ENC_CTX_CLEANSING=1` by default when `RIJNDAEL_EXTERNAL=1` is used (cf.
    [MQOM-9](/nist/reports/MQOM-9.html)).

## Reproduction

```sh
python3 MQOM/reproduce_mqom_19.py
```

Requires Python 3, GCC with POSIX `pthread`, `make`, and `objdump` (exits `77`
/ `SKIP` if any prerequisite is absent). Builds strictly in a temporary
directory and leaves `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-19
```
