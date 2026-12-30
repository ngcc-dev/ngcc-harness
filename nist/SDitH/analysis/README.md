# Algebraic RSD literature reproducer

`rsd_literature.py` evaluates three published algebraic results on the exact
binary Regular Syndrome Decoding instances used by SDitH v3.  It is a
deterministic, standard-library-only calculation; it does not build or execute
submission code.

Run it from the repository root:

```sh
python3 SDitH/analysis/rsd_literature.py
```

The script first reproduces one published row from each attack estimator:

* Briaud and Øygarden, *A New Algebraic Approach to the Regular Syndrome
  Decoding Problem and Implications for PCG Constructions*, IACR ePrint
  [2023/176](https://eprint.iacr.org/2023/176), Table 2, Modeling 2 over
  `F_2`: `(n,k,w)=(2^14,3482,198)`, `(f,u,d)=(197,11,2)`, 106 bits after
  rounding.  The implementation follows Equation (24) and Proposition 9.
* Wang et al., *A Hybrid Algorithm for the Regular Syndrome Decoding Problem*,
  IACR ePrint [2025/1284](https://eprint.iacr.org/2025/1284), Table 7:
  `(n,k,w)=(2^14,3482,338)`, `(f_bar,u_bar,g)=(100,6,3)`, 118.53 bits.  The
  implementation follows the optimized binary formula in Theorem 4.

It then applies both estimators to the parameters in SDitH v3 specification
Table 3 (displayed p.40 / physical PDF p.42):

| Category | q | n | k | w | block size b | claimed gate target |
|---|---:|---:|---:|---:|---:|---:|
| I | 2 | 10,360 | 9,928 | 56 | 185 | 143 |
| III | 2 | 18,396 | 17,804 | 73 | 252 | 207 |
| V | 2 | 19,864 | 19,064 | 104 | 191 | 272 |

The third calculation evaluates the degree-2 equation-counting ratio

```text
w * binom(b, 2) / binom(k + 1, 2)
```

from Cueto Noval et al., *On the Soundness of Algebraic Attacks Against
Code-based Assumptions*, IACR ePrint
[2025/415](https://eprint.iacr.org/2025/415), and checks the two field-size
hypotheses in Theorem 2.  The conjectural degree-2 boundary has ratio one.  The
proved polynomial-time results require `q >= b-1` with a `3/2` equation-count
factor, or `q >= sqrt(b)` with a `9/4` factor.  SDitH has `q=2`, so neither
large-field theorem applies.

The Briaud–Øygarden search uses their Section 7 restriction
`u < k/w - 1`, which excludes the region already reduced to regular Prange.
The Wang search requires `v >= 2`: its displayed binary cost contains
`log2(v^2/2)` and `log2(5v/2)`, so treating the degenerate `v=0` boundary as a
zero-cost solve would be an invalid extrapolation.

These values are arithmetic-operation estimates under the papers' modeling
assumptions.  They are not security lower bounds, and they are not directly
equivalent to the NIST gate-count targets.  Their purpose is to test whether
the newer algebraic methods supply a plausible attack lead.  The computed
costs remain above all three claimed targets; direct syndrome-decoding costs
recorded in the design survey are also lower than either algebraic estimate.

## External verifier-only forgery analysis and omitted-both hypothesis

**This section is auditor-devised modified-verifier analysis, not a
submitter-proposed fix or evidence against the pinned C code.** It records the
weak Fiat–Shamir analysis from
[`sdith/sdith#21`](https://github.com/sdith/sdith/issues/21) and the external
Category-I vector/cost report from
[`ngcc-harness#547`](https://github.com/ngcc-dev/ngcc-harness/issues/547) and
[`sdith/sdith#23`](https://github.com/sdith/sdith/issues/23), contributed by
Bhabani Sankar Das (`@007bsd`) with AI assistance. It does not alter the Low
pinned-interoperability classification in [SDitH-2](../../reports/SDitH-2.md).

### Target separation and reduction

A keyless forger never executes Algorithm 10. Deleting `Delta_wit` only from
the **verifier** therefore already leaves the effective witness unbound before
`(gamma, gamma') = ExpandBatchingChallenge(h_lines)` and permits the external
forgery vectors, even though that same verifier-only variant rejects honest
Algorithm 10 and submitted-C signatures. These two outcomes are consistent:
the honest signer and the keyless forger compute different `h_lines` inputs.

A separate **omitted-both** construction deletes `Delta_wit` from signer and
verifier. That additional hypothesis is needed only to postulate an
interoperable modified deployment in which honest signatures also verify; it
is not needed for keyless acceptance against the verifier-only target. Neither
variant is the pinned submission or a working supported deployment.

Under the verifier-only target, and separately under the omitted-both
interoperability hypothesis, a keyless attacker can fix `(salt, rseed)` and
hence `h_lines`, `(gamma, gamma')`, the batched columns `h_j^[gamma]`, and the
batched syndrome `y^[gamma]` before choosing a witness or message. Zhao,
Cheng, Zhang, and Sun ([ePrint 2026/3185](https://eprint.iacr.org/2026/3185),
repair E1 and footnote 2) independently note the analogous proof-level concern.
For one valid position `p_i` in each regular block, the constant PIOP term
reduces to the `lambda`-bit XOR-sum

```text
P_alpha(0) = y^[gamma] XOR XOR_i h_(i*b + p_i)^[gamma].
```

A solution can be reused for multiple messages because this precomputation is
message-independent. The resulting effective witness satisfies only the
`lambda`-bit batched projection, not necessarily the full RSD syndrome, so it
is not thereby an RSD secret key. Categories I/III/V have `(lambda,n,w,b,r) =
(128,10360,56,185,432)`, `(192,18396,73,252,592)`, and
`(256,19864,104,191,800)`. Idealized balanced Wagner `k = 8` estimates are
approximately `2^35`, `2^51`, and `2^67`, respectively; these are analytical
estimates, not executed Category-III/V attacks.

### External solve report and local vector checks

The external Category-I report attributes a memory-bounded Dinur /
Howgrave-Graham-Joux solve to `2^39.33` group-function evaluations plus
`2^39.39` list operations (`2^40.36` total operations, rounded to `2^40.4`),
`16.0 GiB` peak RSS, `92` minutes wall-clock, and `17,763` CPU-seconds. **These
cost values are external reporter evidence; the local analysis did not rerun
the 92-minute solve.** The local harness verifies the two supplied 4,914-byte
signatures and their hashes, not the solver transcript.

[`reproduce_algorithm12_omitted_delta_wit.py`](reproduce_algorithm12_omitted_delta_wit.py)
builds temporary Reference `cat1_fast` variants with the verifier-only or
omitted-both absorption deleted. Its `forged_exe_alg12` verifier-only path
accepts both external vectors; unmodified C rejects both, with cross-message,
wrong-key, and tamper controls. The same verifier-only variant
returns `honest_verify = 0` for the honest Algorithm 10/submitted-C signature;
the separate omitted-both control returns `honest_verify = 1`. Only `sig1`
receives the full extracted-witness, position, and syndrome checks: its
`214/432` mismatch uses shipped-C matrix/mux conventions, not an independent
specification certificate. `sig2` is not independently certified for root
seed, recomputed public fields, `h_lines`, gamma, witness, or positions. The
post-gamma accepted algebraic control uses the honest secret key, not an
independent keyless witness.

The harness now resets and counts capture-valid flags on every call; its final
local run recorded `616/616` verifier captures for each `Delta_wit` sweep,
`144/144` for each `cchk_u` sweep, and `8/8` algebraic captures. These are
supporting modified-C mechanism checks only. Pure and instrumented objects do
not have identical build inputs, runtime is limited to Reference `cat1_fast`,
and the old PQCgenKAT nonzero-exit observation is not used as the pinned KAT
proof. The numbered [SDitH-2 reproducer](../reproduce_sdith_2.py) separately
provides exact record-0 bytes and side-by-side unmodified acceptance versus
verifier-only rejection with complete clean-tree pins.

Run the modified-verifier harness explicitly as analysis:

```sh
python3 SDitH/analysis/reproduce_algorithm12_omitted_delta_wit.py
```

A `HYPOTHETICAL_CHECKS_PASS` result means only that the local modified-C checks
passed, including verifier-only external-vector acceptance and honest-signature
rejection plus the separate omitted-both controls. It is not a submitted-C
forgery, an independent Algorithm 12 implementation, an all-24-build/all-KAT
execution, a working supported deployment, or a reproduction of the external
solve cost.
