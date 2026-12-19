# FAEST-12 — Informational: Reference unpacked-key signing accepts inconsistent private-key structs without validation

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: All twelve Reference_Implementation parameter sets (`faest_<set>_unpacked_sign` and `faest_<set>_unpacked_sign_with_randomness`, sharing the same template across all 12 directories; faest_128f executed); the NIST crypto_sign entry points always populate the struct via `faest_<set>_unpack_private_key` and are not affected, and Additional_Implementations/{avx2,aarch64} expose no unpacked-key API (upstream faest-sign/faest-ref#40 is closed/fixed upstream, while the pinned Round 3 submission remains affected)
Discovery: Moderate
Exploitation: Caller-constructed inconsistent-struct witness on faest_128f: swapping or zeroing `owf_key` returns 0 with a valid signature whose `(r, iv_pre) = H3(owf_key || mu || rho)` is bound to the mismatched `owf_key` (publicly computable from `(pk, msg)` alone when `owf_key = 0` and `rho = NULL`), while corrupting `witness` or signing after clearing returns 0 with a non-verifying signature (`crypto_sign_open != 0`); honest callers using `faest_<set>_unpack_private_key` never construct a mismatched struct
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (upstream faest-sign/faest-ref#40); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

## Defect

In `Reference_Implementation`, every parameter set header exposes the unpacked
private-key structure with four public fields — `owf_input`, `owf_key`,
`owf_output`, and `witness`
(`faest_128f.h:35-40` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.h#L35`))
— and exports `faest_<set>_unpacked_sign` and
`faest_<set>_unpacked_sign_with_randomness`
(`faest_128f.h:111-131` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.h#L111`)).
`faest_<set>_unpacked_sign_with_randomness`
(`faest_128f.c:128-138` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L128`))
checks only pointers and buffer lengths, forwards the four caller-held fields
directly to `void faest_sign(...)`
(`faest_impl.c:358-494` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L358`)),
and unconditionally returns `0`.

Inside `faest_sign`, `owf_key` is consumed in only one place: `hash_r_iv`
(`faest_impl.c:172-188` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L172`)),
which computes `(root_key, iv_pre) = H3(owf_key || mu || rho)` from a single
SHAKE sponge with domain separator `0x03`
(`random_oracle.c:107-115` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/random_oracle.c#L107`)).
The QuickSilver proof itself uses `witness`, `owf_input`, and `owf_output`,
without checking that:

1. `owf_key` equals the signing key embedded in the first `lambda` bits of
   `witness`;
2. `owf_output` equals `OWF(owf_key, owf_input)` and `witness` is its valid
   extended witness; or
3. the struct was produced by `faest_<set>_unpack_private_key` and has not been
   wiped by `faest_<set>_clear_unpacked_private_key`.

Consequently, if a caller supplies an inconsistent
`faest_<set>_unpacked_private_key_t`:

- **Mismatched `owf_key` (with valid `witness`, `owf_input`, `owf_output`):**
  signing returns `0` and produces a **valid** signature that passes both
  `faest_<set>_verify` and `crypto_sign_open`, but its `(r, iv_pre)` seed pair
  is derived from the mismatched `owf_key` rather than the signing key inside
  `witness`. In the documented deterministic mode (`rho = NULL`, `rho_len = 0`)
  with a zeroed or known `owf_key`, both `iv_pre` and the VOLE root seed `r`
  are publicly computable from `(pk, msg)` alone (and because the VOLE mask `u`
  is a deterministic function of `(r, iv)` while the signature contains
  `d = witness XOR u`, a publicly known `r` exposes the witness prefix carrying
  the signing key; this reduction is cited from specification Fig. 8.2 rather
  than executed separately).
- **Corrupted `witness` or cleared struct:** signing still returns `0`,
  emitting a non-verifying signature (`faest_<set>_verify != 0` and
  `crypto_sign_open != 0`).

Upstream issue `faest-sign/faest-ref#40` has already been closed and fixed
upstream; the pinned Round 3 submission remains affected.

## Evidence

`reproduce_faest_12.py` checks pinned SHA-256 hashes of `faest_impl.c`,
`random_oracle.c`, `faest_128f.h`, and `faest_128f.c`, verifies the identical
unchecked unpacked-signing template across all 12 `Reference_Implementation`
directories (and confirms that `Additional_Implementations/{avx2,aarch64}`
expose no unpacked-key API), compiles unmodified
`Reference_Implementation/faest_128f` in a temporary directory with the
submitted `Makefile` flags (`-O3 -std=gnu11 -march=native -DNDEBUG
-DHAVE_OPENSSL`), and runs:

1. **Honest control:** `faest_128f_unpack_private_key` produces a consistent
   struct (`owf_key == witness[0..16)`, `owf_input == pk[0..16)`,
   `owf_output == pk[16..32)`). `faest_128f_unpacked_sign_with_randomness`
   with `rho = NULL, 0` returns `0`, matches `faest_128f_sign_with_randomness`
   byte for byte, verifies under both `faest_128f_verify` (`0`) and
   `crypto_sign_open` (`0`), and emits `iv_pre == H3(sk1_owf_key || mu)[16:32]`
   (recomputed independently in Python with `hashlib.shake_128`).
2. **Zeroed `owf_key` (valid `witness`, `owf_input`, `owf_output`;
   `rho = NULL, 0`):** `faest_128f_unpacked_sign_with_randomness` returns
   **`0`** with a **valid** signature (`faest_128f_verify == 0`,
   `crypto_sign_open == 0`) whose `iv_pre` at byte offset `5150` equals
   `H3(0^128 || mu)[16:32]` (publicly computable from `(pk1, msg)` alone).
3. **Swapped `owf_key` (replaced with an unrelated key `sk2`'s `owf_key`;
   16-byte `rho` supplied):** `faest_128f_unpacked_sign_with_randomness`
   returns **`0`** with a **valid** signature under `pk1`
   (`faest_128f_verify == 0`, `crypto_sign_open == 0`) whose `iv_pre` equals
   `H3(sk2_owf_key || mu || rho)[16:32]` rather than
   `H3(sk1_owf_key || mu || rho)[16:32]`.
4. **Corrupted `witness` (`u.witness[3] ^= 1`, `rho = NULL, 0`):** returns
   **`0`** with a non-verifying signature (`faest_128f_verify == -1`,
   `crypto_sign_open == -1`); all signature fields prior to `d` (`c`, `c_mult`,
   `u_tilde`) and `iv_pre` are byte-identical to the honest signature, and the
   first differing byte is offset `2377` (`d_offset + 3`, XOR delta `0x01`).
5. **Cleared struct (`faest_128f_clear_unpacked_private_key`):** returns
   **`0`** with a non-verifying signature (`faest_128f_verify == -1`,
   `crypto_sign_open == -1`).
6. **Repaired control:** a temporary copy adding key-domain and full unpacked
   consistency validation inside `faest_128f_unpacked_sign_with_randomness`
   produces the byte-identical valid signature on the honest struct and returns
   **`-1`** on the zeroed-`owf_key`, swapped-`owf_key`, corrupted-`witness`, and
   cleared-struct cases.

## Classification and limits

Informational / Confirmed / Implementation. Under the project classification
policy ([`classification.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md)), a property
that requires inputs an honest party never produces stays Informational: the
unpacked private key is a caller-owned secret structure whose documented
constructor `faest_<set>_unpack_private_key` always populates all four fields
consistently, and the NIST `crypto_sign` interface always unpacks freshly on
every call. Producing a mismatched struct requires the key owner to mutate
secret fields (or reuse a cleared struct) or suffer an in-process memory fault
(outside FAEST's claims). Only `faest_128f` was executed; the remaining 11
`Reference_Implementation` sets share the identical source template.

Derive the `H3` key input directly from `witness[0..lambda/8)` (eliminating the
redundant `owf_key` field or validating it against `witness`), make the
unpacked struct opaque or validate its fields on entry, and propagate errors
from `faest_sign` through `faest_<set>_unpacked_sign_with_randomness` (as
addressed upstream in `faest-sign/faest-ref#40`).

## Reproduction

```sh
python3 FAEST/reproduce_faest_12.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-12
```
