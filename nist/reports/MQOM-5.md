# MQOM-5 — Low: Theorem 5.1's concrete EUF-KO bound reaches one 5 to 7.5 bits below 2^lambda oracle queries

Severity: Low
Status: Proof gap
Layer: Design
Affected: Theorem 5.1 for all 18 parameter sets; at Category 1 the boundary lies below the 2^143 gate comparison
Discovery: Moderate
Exploitation: Concrete proof-bound boundary in public random-oracle and ideal-cipher queries; no forgery or key recovery
Remediation: Moderate
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; Theorem 5.1 Eq. 14 com1 counting error and stale v2 proof leftovers reported by Bhabani Sankar Das (@007bsd) and independently verified by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Bound

Theorem 5.1 (physical p.74) bounds the EUF-KO advantage by a sum that
includes `(4N+1) Q_RO Q_IC / 2^(2 lambda)`, derived in Eq. (15)-(16)
(physical p.76) and Eq. (19) (physical p.77). Its hypotheses are
`Q_RO <= 2^lambda` and `Q_IC <= 2^(lambda-1)`. With `Q_RO = Q_IC = Q` the
whole bound reaches one at:

| N | Q where the bound reaches one | Category 1 queries | Category 1 gates (2^15 per query) |
|---:|---:|---:|---:|
| 8192 | 2^(lambda−7.51) | 2^120.49 | 2^135.49 |
| 4096 | 2^(lambda−7.01) | 2^120.99 | 2^135.99 |
| 2048 | 2^(lambda−6.52) | 2^121.48 | 2^136.48 |
| 256 | 2^(lambda−5.06) | 2^122.94 | 2^137.94 |

The `(4N+1)` term contributes 93% to 99% of the bound at those points. All
Category 1 boundaries lie below the 2^143 gate comparison. Categories 3 and 5
reach one at about 2^200–2^202 and 2^265–2^267 gates against 2^207 and 2^272.

## Eq. (14) `com1` counting error and stale v2 proof leftovers

Independently of the `(4N+1)` term, the proof step deriving the `3 Q_RO^2 / 2^(2 lambda)`
term in Eq. (14) (physical p.75, printed p.71; carried into Eqs. 16 and 19 and
Theorem 5.1) undercounts the `Bad` list for MQOM v3
([ngcc-harness#252](https://github.com/ngcc-dev/ngcc-harness/issues/252),
[mqom-v3#7](https://github.com/mqom/mqom-v3/issues/7)). For each adversary
query `q_2 = (pk, com_1, com_2)` to `Hash_2`, the reduction inserts `com_1`,
`com_2`, and the fresh `Hash_2` answer into `Bad` and writes
`max |Bad| <= 3 Q_2 + Q_3 + 3 Q_4 + Q_6 + Q_9 <= 3 Q_RO`. That coefficient `3`
assumes `com_1` is one `2 lambda`-bit digest. In v3, however, §2.1.4 (physical
p.17) specifies `"τ commitment digests, no global commitment"`, Algorithm 3
line 8 (physical p.26) and
`sign.c:168` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L168`)
absorb `MQOM3_PARAM_TAU * MQOM3_PARAM_DIGEST_SIZE` bytes of `com_1`, and the
second-round argument (physical p.77) matches each individual `com_1[e]`
against `Hash_7`. Each `Hash_2` query therefore adds `tau + 2` distinct
`2 lambda`-bit digests (`tau` values `com_1[e]`, `com_2`, and the fresh output),
so `max |Bad| <= Q_RO + (tau + 1) Q_2 + 2 Q_4 <= (tau + 2) Q_RO` and Eq. (14)
becomes `(tau + 2) Q_RO^2 / 2^(2 lambda)`.

Exact-rational evaluation across all 18 submitted parameter headers
(`tau` in `10..36`) shows:

- **Full Theorem 5.1 bound:** replacing `3` by `tau + 2` shifts the crossing
  earlier by `0.0002` bits (`cat1_gf2_shorter_ot`, `N = 8192, tau = 10`) to
  `0.0233` bits (`cat5_gf16_fast_ot`, `N = 256, tau = 36`) — at most `0.025`
  bits (`0.0246` bits under a conservative `tau + 4` sensitivity check),
  because `(4N + 1)` dominates.
- **Without-`(4N+1)` control:** replacing `3` by `tau + 2` shifts the crossing
  from `2^(lambda − 1.708)` queries down to `2^(lambda − 2.273)` (`tau = 10`)
  through `2^(lambda − 2.897)` (`tau = 36`), lowering the Category 1
  (`tau in {10, 12, 17}`) without-`(4N+1)` gate boundary from `2^141.29`
  (`~2^141.3`) to `2^140.49`–`2^140.73` (`~2^140.5`–`2^140.7`), and to
  `2^204.28`–`2^204.52` at Category 3 and `2^269.10`–`2^269.36` at Category 5.

Four stale v2 leftovers appear in the same proof pages (physical pp.75–77,
printed pp.71–73), inconsistent with the v3 oracle table in §2.5.6 (physical
p.43, indices `0..8`) and Algorithm 3 (physical p.26):

1. Eq. (14) (physical p.75) includes an undefined `Q_9`, whereas §2.5.6 defines
   only indices `0` through `8`.
2. Eq. (14)'s per-oracle sum `3 Q_2 + Q_3 + 3 Q_4 + Q_6 + Q_9` omits fresh
   `2 lambda`-bit answers from `Hash_1` and `Hash_7` (while `Q_6` corresponds
   to `XOF_6`).
3. Oracle indices are swapped: physical p.75 sends
   `q_7 = (e, salt, ls_com[e], ...)` to `Hash_6` (and physical p.76 counts
   `one query (6, ·, ·) of Q_Hash`) instead of `Hash_7`, and physical p.77
   attributes `q_4 = (pk, presig_id, msg_hash)` to `Hash_7` instead of `Hash_4`.
4. Physical pp.75 and 77 write `q_4 = (pk, presig_id, msg_hash)`, whereas v3
   omits `pk` from `Hash_4` (Algorithm 3 line 10;
   `sign.c:175-185` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L175-L185`));
   this is harmless because `pk` is already bound in `Hash_2`.

## Classification and limits

Low / Proof gap: a candidate-specific concrete boundary and invalid counting
step in the submitted theorem inside the category target, with no attack. The
queries are public random-oracle and ideal-cipher queries of a key-only
adversary, not signing queries. The comparison assumes `Q_RO = Q_IC`, omits
`epsilon_mq`, and prices a query like one AES call (2^15 gates at Categories 1
and 3, 2^16 at Category 5; the specification gives "2^15 or 2^16" without
assigning levels). Without the `(4N+1)` term, the printed bound still reaches
one at `2^(lambda−1.71)` queries (about `2^141.3` gates at Category 1), or
`2^(lambda−2.27)` to `2^(lambda−2.90)` queries (`~2^140.5`–`2^140.7` gates at
Category 1) once Eq. (14)'s `3` is corrected to `tau + 2`, and the hypothesis
on `Q_IC` alone caps the theorem below `2^143`; the `(4N+1)` term adds 3.3 to
5.8 bits of loss over the printed bound. The theorem is EUF-KO only;
[MQOM-3](/nist/reports/MQOM-3.html) covers the separate PGOW-MQ gap. Correcting Eq. (14) and
the oracle indices is a proof-only edit requiring no change to the scheme,
parameters, or code.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_5.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-5
```
