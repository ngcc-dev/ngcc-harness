# SQIsign-17 — Informational: Unbounded ball-sampling loop and four assert-only signing status checks time out or read uninitialized bases on Release helper failure

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: NDEBUG/Release signing and ball sampler, all levels and trees
Discovery: Trivial
Exploitation: None on honest runs: lattice.c omits BoundIterationRBE and 4 signing statuses use assert only; under Reference p324_3 fault injection Sites 1, 3, and 4 fail closed (-1) while Site 2 times out (>=20x baseline)
Remediation: Local
Credit: Freeman Slaughter, with AI assistance (NDEBUG assert-only status census, unbounded ball-sampler divergence, and Release failure-injection analysis); independent reproduction and runtime witnesses by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-31

Freeman Slaughter originally reported the four `assert`-only signing helper
calls on 9 December 2026 by preprocessing each level with its Release flags,
and in a follow-up analysis connected them to the unbounded rejection loop in
`quat_lattice_sample_from_ball` and traced the Release (`-O2 -DNDEBUG`)
consequences at each site. The direct reduced-radius ball-sampler witness,
four-site Release failure-injection witnesses, and bounded/checked repair
controls were added here.

## Defect

Two coupled failure-handling omissions affect the signing path across all three
submitted trees (`Reference_Implementation`, `broadwell`, and `arm64`) and all
three parameter sets (`p324_3`, `p500_27`, and `p664_17`):

### 1. Omitted `BoundIterationRBE` cap in `quat_lattice_sample_from_ball`

In [Algorithm 4.83](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (`RandomBoundedElement`, physical page
52), Line 4 bounds rejection sampling by
`for i from 1 up to BoundIterationRBE do` and raises an exception on Line 14
if no odd-norm lattice element `<= B` is found, where Section 9.5 Eq. (20)
(physical page 117) and Table 9 (physical page 92) specify
`BoundIterationRBE = ceil(-lambda / log2(1 - p_{4,o})) = 1490`,
`2235`, and `2979` at Levels I, III, and V. In C,
`quat_lattice_sample_from_ball` (`lattice.c:158`)
(`lattice.c:158-228`) omits the iteration bound altogether (leaving even its
debug counter `// int cnt = 0;` commented out at line 195) and loops
unboundedly:

```c
do {
    ...
} while ((ibz_get(&tmp) % 4 == 0) || (ibz_cmp(&tmp, &rad) > 0));
```

Whenever `quat_lattice_bound_parallelogram` returns a non-trivial bounding box
that contains no odd-norm lattice vector within `radius`, no sample can
satisfy the exit condition and the loop cannot terminate. The witness below
observes this as a timeout; it does not separately prove that its constructed
box has no odd-norm point.

### 2. Four `assert`-only helper statuses in `protocols_sign` and `quat_response_element`

Four helpers on the signing path return a failure flag that is consumed only by
`assert`, which Release and KAT builds (`-DNDEBUG`) strip:

| Site | Operation and call site | Status variable | Measured Release (`-O2 -DNDEBUG`) outcome on helper `0` return |
|---|---|---|---|
| 1 | Commitment generation (`sign.c:247`, `commit`) | `ret`, `assert(ret)` | Leaves stack `Ecom_Eaux.B1` (`sign.c:229`) uninitialized; `ec_dbl_iter_basis` (`sign.c:346`) and `compute_dim2_isogeny_challenge` (`sign.c:357`) read uninitialized coordinates (C11 UB, invisible to MSan's carry-free `modis0` bit-55 shadow OR) before rejecting so `crypto_sign` returns `-1` (fail-closed) |
| 2 | Equivalent-ideal selection (`protocol.c:32`, `quat_ideal_small_equivalent_coprime`) | `resp`, `assert(resp)` | Leaves `sk_chall_ideal` as the unreduced `~298`-bit `Intersect` ideal, inflating `prod` (`protocol.c:40`) to `~466–470` bits and trapping the unbounded `quat_lattice_sample_from_ball` loop (`protocol.c:49`): `crypto_sign` had not returned at a `2` s `SIGALRM` timeout (`2.00` s elapsed), about `33x` the timed `60.4` ms healthy signing baseline |
| 3 | Lattice ball sampling (`protocol.c:49`, `quat_lattice_sample_from_ball`) | `ok`, `assert(ok)` | Leaves `deg_odd = 0`; `sign.c:287-289` computes `random_aux_norm = 2^RESPONSE_BITS` and `ibz_set_bound(..., RESPONSE_BITS + 1)` flips it to **`-2^RESPONSE_BITS`** via [SQIsign-12](/nist/reports/SQIsign-12.html) Item 1, after which auxiliary-ideal sampling / coprimality (`sign.c:295-315`) rejects and `crypto_sign` returns `-1` (fail-closed) |
| 4 | Ideal-to-isogeny conversion (`sign.c:326`, `dim2id2iso_ideal_to_isogeny_qlapoty`) | `qlapoty`, `assert(qlapoty)` | Early HD-chain failure (`dim2id2iso.c:87`) leaves stack `Ecom_Eaux.E2` (`A = 0`) and uninitialized `Ecom_Eaux.B2` (`sign.c:229`), read at `sign.c:338,347,357` before `compute_dim2_isogeny_challenge` rejects and `crypto_sign` returns `-1` (fail-closed) |

By contrast, `protocols_sign` properly checks the later call
`compute_dim2_isogeny_challenge` at `sign.c:357-359` (`assert(ret); if (!ret) goto err;`).
(If `commit` instead failed at its first step
`quat_random_ideal_O0_given_prime_norm`, whose own `assert(found)` at
`sign.c:18` is also stripped, `ideal_commit.norm` remains `0` and
`quat_ideal_mul_O0` raises `SIGFPE` division by zero.)

## Evidence

The reproducer checks Algorithm 4.83, Table 9, and Eq. (20) in the pinned
specification (when `pdftotext` is available) and five pinned source files
across all three trees, preprocesses `sign.c` and `protocol.c` across `p324_3`,
`p500_27`, and `p664_17` with and without `NDEBUG`, and runs two live Release
(`-O2 -DNDEBUG`) runtime suites on Reference `p324_3` only (the other levels
and the `broadwell` / `arm64` trees share the cited files but were not
executed):

- **Preprocessor census (`p324_3`, `p500_27`, `p664_17`):** Under `-DNDEBUG`,
  all four helper calls remain while `qlapoty`, `resp`, and `ok` appear only
  once (at their definition) and the statement after `commit` does not test
  `ret`; under `-UNDEBUG`, all four statuses are read.
- **Direct reduced-radius ball-sampler witness (`p324_3`):** On a valid 340-bit
  ideal-product lattice whose shortest dual-reduced vector has even reduced norm
  `m_1` (`160` bits) strictly below its second vector (`162` bits), calling
  unmodified `quat_lattice_sample_from_ball` at `radius = m_1` produces a
  non-trivial bounding parallelogram and had not returned at a `2` s `SIGALRM`
  timeout (`2.00` s elapsed), whereas the same call at normal
  `radius = 2^195 - 1` returns `1` in `4.2` ms (slowest of three timed calls,
  `4.1–4.2` ms; the timeout is about `477x` this baseline). A temporary-copy
  repair enforcing `BoundIterationRBE = 1490`
  cleanly returns `0`. The construction selects a lattice whose shortest
  reduced vector has norm `m_1` with `m_1 == 0 (mod 4)` and `m_1 < m_2` for
  the second reduced vector. That is consistent with no odd-norm point lying
  within radius `m_1`, but a dual-LLL-reduced basis need not realise the
  successive minima, so we report the outcome as an observed timeout rather
  than a proof of non-termination.
- **Four-site Release failure-injection witness (`p324_3`):** Injecting a `0`
  return from each callee while compiling `sign.c` and `protocol.c` unmodified
  under `-O2 -DNDEBUG` confirms that Sites 1, 3, and 4 return `-1` (with Site 3
  flipping `random_aux_norm` to `-2^196`, `197` bits, `< 0`) while Site 2
  leaves `sk_chall_ideal` at `298` bits (`prod` at `466` bits) and times out
  inside `quat_lattice_sample_from_ball` (`2` s `SIGALRM`, `2.00` s elapsed,
  set to at least `20x` the slowest of three timed healthy Release signing
  calls at `60.1–60.4` ms each, with every baseline signature verified outside
  the timed region). A temporary-copy repair
  adding `BoundIterationRBE = 1490` and explicit failure checks at all four
  sites makes Sites 1–4 all return `-1` immediately while healthy signing and
  verification succeed.

## Classification and limits

`Informational / Confirmed / Implementation`. Runtime evidence is limited to
Reference `p324_3`; the preprocessor census covers all three levels, and the
`broadwell` and `arm64` trees share the five pinned files byte-for-byte. The
two timeout outcomes are observed kills at `>= 20x` a measured healthy baseline, not
proofs of non-termination. Under honest random-oracle and
PRNG operation, the four helpers fail only with heuristically negligible
probability (`<= 2^-128` under Section 9.3–9.5 heuristics) and no uninjected
failing call or invalid accepted signature was produced. Every timed healthy
baseline signature is verified outside the timed region, and both timeout
checks enforce actual elapsed time `>= 20x` the measured baseline.

Enforce `BoundIterationRBE` (`1490`, `2235`, `2979`) inside
`quat_lattice_sample_from_ball`, change `quat_response_element` to return an
`int` status, and check `ret`, `resp`, `ok`, and `qlapoty` with explicit
`if (!...)` branches in Release builds so every failure cleans up and returns
`-1` without reading uninitialized stack bases or looping indefinitely.
[SQIsign-3](/nist/reports/SQIsign-3.html) and [SQIsign-21](/nist/reports/SQIsign-21.html) cover related
verifier-side error-checking and `NDEBUG` findings.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_17.py
```

The script needs a C compiler and `make` on POSIX, runs in about 8 seconds,
checks the specification text when `pdftotext` is available, and modifies no
submitted files in place.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-17
```
