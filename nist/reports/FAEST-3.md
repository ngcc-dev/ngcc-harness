# FAEST-3 — Low: Reference PRG and generic OWF ignore OpenSSL AES failures in signing and key generation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve parameter sets of the reference tree on the signing PRG path (and the eight AES/EM-128 sets `faest_{128,192,256}{s,f}` and `faest_em_128{s,f}` on the key-generation `owf_*` path; `owf_em_192`/`owf_em_256` use built-in Rijndael) when built with OpenSSL support and run without the AES-NI path; the AVX2 and AArch64 trees are not affected (upstream faest-ref main has already fixed `owf_*` return checking in key generation, while the pinned Round 3 submission remains affected)
Discovery: Moderate
Exploitation: Environment-fault witness: under an OpenSSL configuration without AES, `crypto_sign` returns 0 with a non-verifying signature (key bytes appeared only because unwritten buffers were zero-filled), and `crypto_sign_keypair` likewise returns 0 with a mismatched `(pk, sk)` that fails `validate_keypair` (rc=2) and cannot sign validly (`pk` holds caller prefill bytes on `faest_128f` and `prefill XOR sk_key` on `faest_em_128f`)
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; Bhabani Sankar Das (@007bsd), with AI assistance (addendum: `void owf_*` key-generation path in `owf.c`)
Date: 2026-12-19

## Defect

The reference PRG and generic OWF take their OpenSSL path when the build
defines `HAVE_OPENSSL` and the AES-NI path is unavailable: a build without
AES-NI intrinsics, or an x86 CPU without AES-NI at run time. On that path,
`generic_aes_ecb_new` discards the return value of `EVP_EncryptInit_ex`
(`aes.c:1027` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/aes.c#L1027`)),
and both callers check the cipher calls only with `assert`, which the submitted
`Makefile:4` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/Makefile#L4`)
strips with `-DNDEBUG`:

1. **Signing PRG path (all 12 Reference sets):** `generic_prg`
   (`aes.c:726-749` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/aes.c#L726`))
   returns `void` and checks `generic_aes_ecb_new` and `generic_aes_ecb_encrypt`
   only with `assert(ret == 0)` (lines `730`, `735`, `743`). When OpenSSL
   cannot provide AES, the PRG output buffers are never written, and signing
   carries on and returns `0`.
2. **Key-generation OWF path (8 of 12 Reference sets):** `void owf_128`,
   `void owf_192`, and `void owf_256`
   (`owf.c:155-240` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/owf.c#L155`)),
   along with `void owf_em_128`
   (`owf.c:243-260` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/owf.c#L243`),
   which calls `owf_128` and then XORs the secret key into `output`), likewise
   return `void` and check `generic_aes_ecb_new`/`generic_aes_ecb_encrypt` only
   with `assert(ret == 0)`. Neither `faest_<set>_keygen` nor
   `faest_<set>_unpack_private_key` nor `faest_<set>_validate_keypair` can
   detect the failure. When OpenSSL provides no AES, `crypto_sign_keypair`
   returns `0` with a mismatched `(pk, sk)` pair whose `pk` output half
   contains untouched caller buffer bytes (standard AES sets) or
   `caller_buffer XOR sk_key` (`faest_em_128{s,f}`, which equals the raw secret
   key `sk_key` if the caller zeroed `pk`). The four EM-192/256 sets use
   built-in Rijndael (`owf.c:262-274`) for keygen and are unaffected on the
   OWF path, though all twelve sets remain affected on the signing PRG path.

Upstream `faest-ref` `main` has already fixed `owf_*` return checking in key
generation; the pinned Round 3 submission remains affected on both paths.

## Evidence

`reproduce_faest_3.py` verifies pinned SHA-256 hashes (including byte-identical
`owf.c` and `aes.c` across all 12 `Reference_Implementation` directories),
builds `faest_128f`, `faest_em_256s`, and `faest_em_128f` with the submitted
`Makefile`'s preprocessor flags (`-DNDEBUG -DHAVE_OPENSSL`) and a build-time
`config.h` leaving `HAVE_AESNI` undefined, and runs under working OpenSSL vs.
an `OPENSSL_CONF` activating only the null provider (where `EVP_EncryptInit_ex`
for AES-128-ECB fails):

- **Signing path (`faest_128f` and `faest_em_256s`):** generating a key pair
  with working OpenSSL and signing under the null provider returns `0` with the
  full signed-message length, while `crypto_sign_open` under working OpenSSL
  rejects the output (`-1`). Controls: the same generic binary with working
  OpenSSL and the default AES-NI build under the null provider both sign and
  verify (`0`). Recorded, not required: in every failing run, the first
  `lambda` bits of `d` equalled the secret OWF key and every `c_i` byte was
  zero because the unwritten PRG heap pages happened to be zero-filled.
- **Key-generation OWF path (`faest_128f` and `faest_em_128f`):** calling
  `crypto_sign_keypair` under the null provider with `pk` prefilled with `0xA5`
  or `0x00` returns **`0`**, while checking the resulting `(pk, sk)` under
  working OpenSSL yields `validate_keypair == 2` (mismatch) and a signature
  rejected by `crypto_sign_open` (`-1`):
  - On `faest_128f`, `pk[16..32)` equals the untouched `0xA5` or `0x00`
    caller prefill bytes.
  - On `faest_em_128f`, `owf_em_128` XORs the secret key into the unwritten
    output buffer, yielding `pk[16..32) == sk[16..32)` for a `0x00`-prefilled
    buffer and `pk[16..32) XOR 0xA5 == sk[16..32)` for a `0xA5`-prefilled
    buffer (the mismatched `pk` cannot be signed for under valid FAEST
    verification, so this exposes key bytes in a failed keygen output rather
    than breaking signatures under a valid public key).
  - Controls: the generic build under working OpenSSL and the AES-NI build
    under the null provider both produce valid key pairs (`validate_keypair ==
    0`, `crypto_sign == 0`, `crypto_sign_open == 0`).

## Classification and limits

Low / Confirmed / Implementation. The trigger is an environment fault (an
OpenSSL build or configuration without AES), not attacker input, and both the
emitted faulty signature and the mismatched key pair fail verification. A
caller that trusts the success return may nonetheless publish secret-derived
bytes (or an unusable key pair whose public output carries `sk_key` on a
zeroed EM-128 buffer). The no-AES-NI configuration was emulated on x86 with
`config.h`; no non-x86 build was run. Two sets were run on the signing path
(`faest_128f`, `faest_em_256s`) and two on the key-generation path
(`faest_128f`, `faest_em_128f`); all twelve reference directories share
byte-identical `aes.c` and `owf.c`.

Check every OpenSSL return value in `generic_aes_ecb_new` (`aes.c:1027`) and
`generic_aes_ecb_encrypt`, convert the `assert(ret == 0)` checks in both
`generic_prg` (`aes.c:726-749`) and `owf_{128,192,256,em_128}` (`owf.c:155-260`)
into real error returns, and propagate failures out of `crypto_sign`,
`crypto_sign_keypair`, `unpack_private_key`, and `validate_keypair` (as
already fixed for key generation on upstream `faest-ref` `main`).

## Reproduction

```sh
python3 FAEST/reproduce_faest_3.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-3
```
