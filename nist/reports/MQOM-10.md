# MQOM-10 — Low: GF(2) parameter sets clear Category 1 by 1.35 bits in Table 24 and fall 2–4 bits below all targets in the specification's d*2^n tables

Severity: Low
Status: Lead
Layer: Design
Affected: All six GF(2) parameter sets (MQOM3-L1/L3/L5-gf2-shorter-ct and -ot, n = m = 160, 240, 320, across Reference_Implementation and Optimized_Implementation): all six sets are priced in Tables 24 and 25 (standard MQ), and the three -ct sets are additionally priced in Table 28 (PGOW-MQ); the twelve GF(16) sets are unaffected (Table 23 margins +18.7 to +30.1 bits)
Discovery: Moderate
Exploitation: Cost/model margin check of the specification's own memory-uncharged Boolean MQ and PGOW-MQ tables and closed-form Crossbred/Dinur formulas (Table 24 Category 1 Crossbred search phase +1.35 bits; Tables 25 and 28 at -2 to -4 bits across Categories 1, 3, and 5); no attack execution or external estimator run
Remediation: Moderate
Credit: Bhabani Sankar Das (@007bsd); independent verification of specification formulas and Table 24/25/28 margins by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Security-margin calculation

MQOM v3's six Boolean (`gf2-shorter`) parameter sets instantiate `n = m = 160`,
`240`, and `320` over `GF(2)` for both correlated-tree (`-ct`) and one-tree
(`-ot`) variants (Table 7, physical p.48 / printed p.44;
`mqom3_parameters_cat{1,3,5}_gf2_shorter_{ct,ot}.h`, `MQOM3_PARAM_BASE_FIELD 1`).
Sections 5.2.3 and 5.3.3 (physical pp.83–90, 93–94) price Boolean MQ and
PGOW-MQ solvers against the submission's adopted NIST classical gate targets
`2^143`, `2^207`, and `2^272`, explicitly leaving memory accesses uncharged
(`"we make the conservative choice of not 'charging' memory accesses"`,
physical p.87 / printed p.83). Reported in
[ngcc-harness#255](https://github.com/ngcc-dev/ngcc-harness/issues/255) and
[mqom-v3#10](https://github.com/mqom/mqom-v3/issues/10).

The specification's own tables give the following minimum costs and margins:

| Specification table and cost model | Scope | Cat 1 (`2^143`) | Cat 3 (`2^207`) | Cat 5 (`2^272`) |
|---|---|---:|---:|---:|
| **Table 24** (physical p.89; Möbius at `20*n*d*2^n` gates) | All 6 `gf2-shorter` sets | `144` Crossbred (`+1` rounded; exact search phase `2^144.35`, **`+1.35` bits**) | `212` Dinur 1.9th (`+5`) | `278` Dinur 1.9th (`+6`) |
| **Table 25** (physical p.90; Möbius at `d*2^n` gates) | All 6 `gf2-shorter` sets | `141` Dinur 1.9th (**`−2`**) | `205` Dinur 1.9th (**`−2`**) | `270` Dinur 1st / 1.9th (**`−2`**) |
| **Table 28** (physical p.94; [BS26] PGOW-MQ from one signature, `d*2^n` gates) | 3 `gf2-shorter-ct` sets | `140.0` (**`−3.0`**) | `203.0` (**`−4.0`**) | `268.5` (**`−3.5`**) |
| **Table 23** control (physical p.84; GF(16) WXL/PXL) | 12 `gf16` sets | `161.7` PXL (`+18.7`) | `235.1` WXL (`+28.1`) | `302.1` WXL (`+30.1`) |

Evaluating the specification's own Crossbred search-phase formula
`2^(n - k) * (k^2*(D - 1) + k*D + k^3)` (physical p.85 / printed p.81) at
Table 24's `(k, D)` tuples reproduces the printed table rows exactly:

- Category 1 (`n = 160, k = 31, D = 13`): `2^144.3487` (**`+1.35` bits** above
  `2^143`; Table 24 rounds total cost to `144`, Space `2^75`). Note that
  preprocessing adds on top of the search phase, though Table 24 still rounds
  the combined cost to `144`.
- Category 3 (`n = 240, k = 44, D = 20`): `2^212.9065` (`+5.91` bits; Table 24
  `213`, exceeded by Dinur 1.9th at `212`).
- Category 5 (`n = 320, k = 56, D = 27`): `2^281.9807` (`+9.98` bits; Table 24
  `282`, exceeded by Dinur 1.9th at `278`).

## Modeling nuance: `20 * n` versus the constant `20`

Physical p.88 (printed p.84) adopts `20 * n * d * 2^n` classical gates for the
memory-efficient Möbius transform (combining `~20` observed CPU cycles per
operation with `n` gates per `n`-bit word operation) and notes that lowering
the constant `20` *"will not affect the outcome of our estimates"*, while
simultaneously printing Table 25 under the straight-line `d * 2^n` model.

Recomputing the specification's Dinur 2nd two-phase balance (physical p.86 /
printed p.82, reproducing Table 24's exact `n1 = 34/49/64`, Space `112/164/215`
and Table 25's exact `n1 = 30/45/60`, Space `108/159/210`) clarifies what
actually drives the crossing:

- Table 25 drops the **entire `20 * n` factor** (`3,200x = 2^11.64` at `n = 160`,
  `4,800x = 2^12.23` at `n = 240`, `6,400x = 2^12.64` at `n = 320`), lowering
  balanced Dinur 2nd by `8.0`–`8.8` bits and Dinur 1.9th by `6`–`8` bits.
- Dropping **only the constant `20`** (`2^4.32`) while retaining the `n`-bit
  word factor lowers Dinur 2nd by `~2.9`–`3.0` bits (and proportionally lowers
  Category 1 Dinur 1.9th from `147` to `~144`–`145`, still above `143`, and
  Categories 3 and 5 to `~209` and `~275`).

Thus, the unresolved modeling choice that erases the GF(2) security margins
across all three categories is the straight-line `d * 2^n` versus
word-costed `20 * n * d * 2^n` Möbius model (together with whether `2^106` to
`2^213` bits of memory are charged), not the constant `20` alone. Even under
the specification's own favored `20 * n * d * 2^n` Table 24 model, however,
Category 1 Crossbred (which is not Möbius-dominated and needs `2^75` space)
clears `2^143` by only `+1.35` bits.

## Relation to `MQOM-3` and classification

Low / Lead / Design. This finding is distinct from [MQOM-3](/nist/reports/MQOM-3.html)
(Low / Proof gap), which covers only the lossy Table 26 PGOW-to-standard-MQ
reduction for the nine `-ct` sets (`-ot` sets are excluded from `MQOM-3`).
Here, all six `gf2-shorter` sets — including the three `-ot` sets whose
security rests directly on standard MQ — sit at `+1.35` bits in Table 24 at
Category 1 and `-2` bits across all three categories in Table 25, while the
three `-ct` sets sit `-3.0` to `-4.0` bits below target in Table 28's direct
PGOW-MQ estimate.

Under the project's [methodology](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), a reproducible,
candidate-specific security-margin calculation from a primary model leaving
less than two bits of margin (`+1.35` bits in Table 24) while a documented
unresolved modeling choice erases the margin (`d * 2^n` and free-memory models
in Tables 25 and 28) is rated **Low / Lead** (comparable to the memory-penalty
margin issue in [UOV-3](/nist/reports/UOV-3.html)). Status is kept at `Lead` because
Dinur's algorithms and [BS26] require `2^106` to `2^213` bits of memory and
have never been executed, and this report reproduces strictly the
specification's own tables and closed-form formulas without asserting any
unverified external estimator run.

## Remediation

Increase `n = m` for the six `gf2-shorter` sets so that Table 24 clears
Category 1 by at least two bits and the direct Boolean MQ / PGOW-MQ estimates
remain above target without relying on a disputed Möbius-transform overhead or
uncharged-memory dismissal; or state normatively in the parameter rationale
the exact memory-access and word-operation cost model required to sustain the
claimed categories.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_10.py
```

Python standard library only (uses `pdftotext` when installed to verify printed
table entries and quotes in `MQOM/MQOM-spec.pdf`).

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-10
```
