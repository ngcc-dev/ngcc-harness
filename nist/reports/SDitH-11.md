# SDitH-11 — Low: SD-to-RSD reduction leaves theta unstated and falls below category targets under constant memory access

Severity: Low
Status: Proof gap
Layer: Design
Affected: Section 4.1 equation (10), Table 3, and Section 5.1 Theorem 5.1 parameter-justification argument for all 12 parameter sets (Categories I, III, and V); direct RSD cryptanalysis remains far above the 143 / 207 / 272 targets
Discovery: Moderate
Exploitation: Proof/model gap in the submitted SD-to-RSD reduction argument (omitted theta = 100 and sensitivity to the logarithmic vs constant memory-access cost model); no attack on the RSD instances or signature scheme follows
Remediation: Moderate
Credit: Bhabani Sankar Das (@007bsd); independent eq. (10), self-contained ISD memory-model, and direct-RSD verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Proof scope

The SDitH v3.0 specification justifies its Table 3 RSD parameters solely through
a reduction from standard binary Syndrome Decoding (SD) to Regular Syndrome
Decoding (RSD), rather than through direct RSD cryptanalysis
([ngcc-harness#259](https://github.com/ngcc-dev/ngcc-harness/issues/259)).
Specifically, §4.1 (printed p.38 / PDF p.40) defines for `theta in 1, inf)`:

- `k_rsd^max := floor(n - w * log2(n / w) - log2(theta))`,
- `k_sd := floor(n - log2(C(n, w)))`,

and states that by Theorem 5.1 (§5.1, printed pp.42–43 / PDF pp.44–45, whose
uniqueness step is itself heuristic: `"we heuristically have"`), solving
`(n, k_rsd, w)`-RSD in complexity `lambda'` bits implies solving
`(n, k_sd, w)`-SD in complexity:

```text
eq. (10):  lambda' + log2( C(n, w) / (n / w)^w ) + 1 / (theta * ln 2)
```

for `lambda' in {143, 207, 272}` (NIST Categories I, III, and V), selecting
`"the smallest n that is a multiple of w"` meeting eq. (10). Section 5.2
(printed pp.43–44 / PDF pp.45–46) evaluates binary SD hardness with the
Crypto-TII Syndrome Decoding Estimator (Esser–Bellini, PKC 2022) assuming a
logarithmic memory-access cost (`+ log2(log2(M_bits))`) and memory capped at
`2^143` (Category I) and `2^160` (Categories III and V), while explicitly
noting that `"there is no wide consensus on which cost is the most practically
relevant"` among constant, logarithmic, cube-root, and square-root memory
access.

Two proof/model gaps arise in this argument:

1. **Omitted `theta` parameter in the specification.** Neither §4.1 nor §5.1
   states the numerical value of `theta`. Inspecting
   `compute_rsd_codim`
   ([`sdith_signature.c:15-23` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L15`),
   byte-identical across all 24 `Reference_Implementation` and
   `Optimized_Implementation` directories) shows that the code hardcodes
   `LOG2_INV_TARGET_DENSITY = 6.64385618977` (`log2(100)`, `"target density is
   1/100"`), fixing `theta = 100` (`1 / (100 * ln 2) = 0.0144` bits) and
   reproducing Table 3 codimensions `432 / 592 / 800`
   (`k_rsd = 9,928 / 17,804 / 19,064`). A reader of the specification alone who
   uses the boundary value `theta = 1` explicitly discussed in Remark 2
   (printed p.42) adds `1/(ln 2) - 1/(100 * ln 2) = 1.4283` bits to eq. (10),
   raising the targets from `219.36 / 307.70 / 416.99` to
   `220.79 / 309.13 / 418.42`.
2. **Reliance on the logarithmic memory-access penalty.** Because the
   parameter-selection rule chooses the smallest multiple of `w` clearing
   eq. (10) under logarithmic memory access, the reduction retains less than
   half a bit of headroom in the estimator family cited by §5.2. Removing the
   logarithmic memory-access penalty (constant-cost memory, `memory_access = 0`,
   while keeping the specification's `2^143` / `2^160` memory caps) reduces
   memory-heavy BJMM / May–Ozerov ISD costs by `~7.15–7.32` bits — matching
   `log2(143) = 7.16` and `log2(160) = 7.32` — compared with only `~4.48–4.59`
   bits for memory-light Prange. That `~7.2`-bit shift erases the log-memory
   margin and pushes the reduction-certified RSD security below `143 / 207 / 272`
   across all three categories.

## Evidence

`reproduce_sdith_11.py` pins `SDitH-spec.pdf`, `src/sdith_signature.c` (all 24
directories), `src/sdith_signature_parameters.c` (all 24 directories), and
[`analysis/rsd_literature.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/SDitH/analysis/rsd_literature.py); verifies all eleven
normative text anchors in §4.1, Table 3, §5.1, and §5.2 via `pdftotext` (and
confirms `theta = 100` is absent from §4.1 and §5.1); checks that
`compute_rsd_codim` reproduces Table 3 (`432 / 592 / 800`); and runs a
self-contained pure-Python finite-size Esser–Bellini (PKC 2022) ISD evaluator
(Prange with M4RI, Dumer/Stern, BJMM depth 2 & 3 with exact half-split
representation counts, and May–Ozerov depth 2 & 3 with exact Indyk–Motwani and
exact Hamming-ball `d`-block nearest-neighbor search) with no external package
dependencies (and optionally invokes `cryptographic_estimators` when installed
and requested via `--with-cryptographic-estimators`).

Sanity benchmark on Classic McEliece `(3488, 2720, 64)` (self-contained,
const/log memory): Prange `171.27 / 175.69` (`+4.42`), Dumer `151.39 / 156.89`,
BJMM `139.68 / 146.25`, May–Ozerov `138.27 / 144.88` (`+6.61`).

### Eq. (10) evaluation and memory-access shift

| Category `(n, k_sd, w)`, cap | `lambda'` | Loss `log2(C(n,w)/(n/w)^w)` | Eq. (10) (`theta=100` / `theta=1`) | Self-contained Prange (const / log, shift) | Self-contained May–Ozerov (const / log, shift) | Self-contained const margin (`theta=100`, certified) | CE 2.1.1 May–Ozerov (const / log, shift) | CE 2.1.1 const margin (`theta=100`, certified) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| I `(10360, 9861, 56)`, `2^143` | 143 | 76.34 | `219.36` / `220.79` | `278.16` / `282.64` (`+4.48`) | `211.26` / `218.42` (`+7.15`) | `-8.10` (`134.90`) | `212.56` / `219.72` (`+7.16`) | `-6.80` (`136.20`) |
| III `(18396, 17712, 73)`, `2^160` | 207 | 100.69 | `307.70` / `309.13` | `382.39` / `386.95` (`+4.56`) | `303.36` / `310.68` (`+7.32`) | `-4.34` (`202.66`) | `300.69` / `307.97` (`+7.27`) | `-7.01` (`199.99`) |
| V `(19864, 18930, 104)`, `2^160` | 272 | 144.97 | `416.99` / `418.42` | `498.27` / `502.87` (`+4.59`) | `416.64` / `423.96` (`+7.32`) | `-0.35` (`271.65`) | `410.09` / `417.37` (`+7.28`) | `-6.90` (`265.10`) |

Notes on the two columns:

- Our self-contained evaluator implements finite-size integer Hamming-ball
  `d`-block nearest-neighbor filtering (which carries exact finite-block split
  penalties at larger syndrome lengths `m` on Categories III and V), whereas
  the `CryptographicEstimators 2.1.1` column (reported in
  [ngcc-harness#259](https://github.com/ngcc-dev/ngcc-harness/issues/259) and
  independently reproduced locally via `--with-cryptographic-estimators`, which
  also confirms CE 2.1.1 `Prange` shifts of `+4.54 / +4.62 / +4.65` bits) uses
  that library's continuous May–Ozerov NN model, placing log-memory margins at
  `+0.36 / +0.27 / +0.38` for `theta = 100` (turning negative at
  `-1.07 / -1.16 / -1.05` for literal `theta = 1`) and constant-memory
  shortfalls at `-6.80 / -7.01 / -6.90`.
- Both evaluators independently establish the exact mechanism: memory-capped
  May–Ozerov / BJMM shifts by **`7.15–7.32` bits** between logarithmic and
  constant memory access (vs **`4.48–4.59` bits** on memory-light Prange), and
  every category falls below eq. (10) under constant memory access (and further
  by `1.43` bits under literal `theta = 1`, to `-9.53 / -5.77 / -1.78` in our
  self-contained model).
- **Boundary control (`n - w`):** stepping down one block (`n - w = 10,304 /
  18,323 / 19,760`) lowers log-memory May–Ozerov by only `0.27 / 0.08 / 0.60`
  bits in our evaluator (`218.15 / 310.60 / 423.36`), reflecting the tight
  step size of §4.1's `"smallest n that is a multiple of w"` rule.

### Direct-RSD control (no attack on the RSD instances)

Evaluating the actual Table 3 RSD instances `(n, k_rsd, w)` directly (invoking
[`analysis/rsd_literature.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/SDitH/analysis/rsd_literature.py) plus free-memory
direct ISD in `reproduce_sdith_11.py`) confirms large positive margins in every
category:

| Category `(n, k_rsd, w)` | Target | Briaud–Øygarden ([ePrint 2023/176](https://eprint.iacr.org/2023/176)) | Wang et al. ([ePrint 2025/1284](https://eprint.iacr.org/2025/1284)) | Free-memory direct ISD on `(n, k_rsd, w)` (const / log) | Minimum margin above target |
|---|---:|---:|---:|---:|---:|
| I `(10360, 9928, 56)` | 143 | `285.21` | `265.18` | `202.36` / `209.99` | `+59.36` bits |
| III `(18396, 17804, 73)` | 207 | `383.95` | `367.96` | `277.68` / `285.68` | `+70.68` bits |
| V `(19864, 19064, 104)` | 272 | `503.84` | `479.52` | `383.93` / `392.14` | `+111.93` bits |

## Classification and limits

Low / Proof gap / Design under [`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md),
matching the proof-gap and memory-penalty precedents `MQOM-3`, `FAEST-2`, and
`UOV-3`. This finding does **not** weaken or contest the concrete hardness of
the SDitH v3 RSD instances: every known direct RSD attack (both algebraic and
free-memory ISD, as well as the reporter's `RegSDEstimator` runs at
`209.5 / 282.9 / 400.3` bits) remains roughly `60`–`128` bits above the
`143 / 207 / 272` NIST targets, and §5.1 itself notes that the SD-to-RSD
reduction `"might be overly conservative"`. The gap is strictly in the
submitted reduction argument — omitting `theta = 100` from the specification
text and leaving the eq. (10) category justification dependent on a disputed
logarithmic memory-access penalty.

**Remediation:** State `theta = 100` (matching `compute_rsd_codim`) and the
exact estimator version, memory-access convention, and eq. (10) margins
explicitly in §4.1 and §5.2; either increase `n` to restore eq. (10) margin
under constant memory access, or base the primary category justification on
direct RSD cryptanalysis while retaining Theorem 5.1 as supporting evidence.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_11.py
```

If `cryptographic_estimators` `2.1.1` is installed in the caller's environment,
passing `--with-cryptographic-estimators` additionally verifies the package
version (`2.1.1`), runs `MayOzerov` and `Prange` directly (~7 s), and checks
every CE `2.1.1` figure against the tabulated values within `0.05` bits (exiting
`77` / `SKIP` if `--with-cryptographic-estimators` is requested without the
package installed).

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-11
```
