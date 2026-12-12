# SNOVA-14 — Low: Homogeneous verification map accepts negated signatures in the odd-characteristic alternatives

Severity: Low
Status: Confirmed
Layer: Design
Affected: All six odd-characteristic Table 6 alternative parameter sets (Alternatives A through F, q in {11, 13, 19}, specification Algorithms 17, 20, and 21 and Additional_Implementations/generic); the nine recommended q = 16 parameter sets are unaffected
Discovery: Trivial
Exploitation: From any valid signature (X, salt) with X != 0 on an odd-q alternative set, anyone can compute (-X mod q, salt), a byte-distinct, canonically packed valid signature on the same message; no fresh-message forgery
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; related TSUOV homogeneous negation report in NGCC by Bhabani Sankar Das (@007bsd), with AI assistance
Date: 2026-12-11

## Result

In [SNOVA-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/SNOVA_specifications.pdf) Algorithm 21 (physical p. 28), signature
verification unpacks `sig = sig_b || salt` into `n = v + o` matrices
`X = (X_0, ..., X_{n-1}) in (F_q^{l x r})^n` via Algorithm 20 (checking
canonical base-`q` block encoding) and evaluates

```text
D*_{i',a,b}(X) = X^T * (S^{tensor n})^a * P_{i'} * (S^{tensor n})^b * X
P*_i(X)        = sum_{alpha, a, b} A_{i,alpha} * q_{i,alpha,1}[a] * D*_{i',a,b}(X) * q_{i,alpha,2}[b] * B_{i,alpha}
```

comparing the flattened entries of `P*_i(X)` against
`hash_d = Hash(pk_d || Hash(msg) || salt)`. Neither signing (Algorithm 17,
physical p. 25) nor verification (Algorithms 20–21, physical p. 28) imposes a
sign-canonicalization rule on `X` (unlike QR-UOV's specification), and `P*_i`
contains no linear term in `X`. Consequently `P*_i` is homogeneous of degree 2:

```text
P*_i(-X) = (-1)^2 * P*_i(X) = P*_i(X).
```

- **Recommended `q = 16` parameter sets (Table 5, physical p. 29):** over
  `GF(2^4)`, additive negation is the identity (`-X = X`), so this symmetry
  produces no second signature.
- **Odd-characteristic alternatives A through F (Table 6, physical p. 30;
  extracted in [alternative-parameters.csv](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/SNOVA/alternative-parameters.csv)):** over
  prime fields `F_q` with `q in {11, 13, 19}`, `-u = (q - u) mod q != u` for
  every nonzero coordinate `u in F_q^*`. Because `salt` is outside `X` and
  `hash_d` depends only on `(pk, msg, salt)`, unpacking any valid signature
  `(X, salt)` with `X != 0`, replacing each coordinate `u` by `(q - u) mod q`,
  and re-encoding canonically via Algorithm 1 (`compress_gf`) yields a
  byte-distinct, canonically encoded signature `(-X mod q, salt)` accepted by
  `crypto_sign_open` for the same public key and message without the secret key.

## Evidence

The reproducer checks pinned SHA-256 digests of `SNOVA-spec.pdf`,
`alternative-parameters.csv`, and `Additional_Implementations/generic`
(`snova.h`, `sign.c`, `snova_ref.c`, `snova_opt.c`, `snova_opt_q_r.c`, and
`snova_opt_q_s.c`), compiles both `REF` (`snova_ref.c`) and `OPT`
(`snova_opt_q_r.c` for rectangular A, C, D, E, F; `snova_opt_q_s.c` for square
B) builds of all six odd-`q` alternatives, and signs a fresh ephemeral message
on each set:

- On all six sets (`A`: `q=19`, `B`: `q=13`, `C`: `q=11`, `D`: `q=19`,
  `E`: `q=19`, `F`: `q=19`), `(-X mod q, salt)` computed from the public
  signature bytes alone is byte-distinct from `(X, salt)` and is accepted (`0`,
  recovering the exact message) by unmodified `crypto_sign_open` in both `REF`
  and `OPT` builds.
- Controls on every set (`REF` and `OPT`): flipping 1 bit of the message is
  rejected (`-1`); negating only the first matrix block `X_0` is rejected
  (`-1`); and scaling by `2 * X mod q` (`2^2 != 1 mod q`) is rejected (`-1`).

## Classification and limits

Low / Confirmed / Design: under [the classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md),
an efficient public transformation producing a distinct valid signature on an
already signed message is Medium when it affects a submission's recommended
parameter sets (as in [SQIsign-1](/nist/reports/SQIsign-1.html)), even when SUF-CMA
is unclaimed. Here all nine recommended `q = 16` parameter sets have
characteristic 2 (`-X = X`) and are immune; the non-uniqueness is confined to
the six Table 6 odd-characteristic alternative sets, placing it on the
alternative-set tier alongside [SNOVA-7](/nist/reports/SNOVA-7.html) (`Low`). No fresh message
can be forged by this symmetry.

If odd-characteristic SNOVA parameter sets are retained and non-malleable
signatures are desired, require the first nonzero coordinate of `X` in
Algorithms 17 and 20 to lie in `{1, ..., (q - 1) / 2}` and negate `X` during
signing when needed.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_14.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-14
```
