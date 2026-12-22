# SDitH-5 — Low: Thirteen further places where the code and KATs depart from the literal specification

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification text for all 12 parameter sets; the submitted code and KATs are internally consistent
Discovery: Moderate
Exploitation: Literal-specification interoperability, pseudocode correctness, and deterministic KAT keypair generation failures; no forgery or key-recovery consequence shown
Remediation: Local
Credit: Items 1-5 by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; items 6-8 identified in ePrint 2026/3185 by Xiangzheng Zhao, Yihang Cheng, Zhiyu Zhang, and Siwei Sun and independently verified against the submitted C package by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; items 9-12 reported by Bhabani Sankar Das (@007bsd) and independently verified against the submitted C package by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; item 13 identified in Anthropic crypto-notes (000008-threshold-mpc-in-the-head) and independently verified against the submitted C package by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22

## Inconsistencies

Each item compares the v3.0 specification text (printed pages; physical PDF
pages are two higher) with the submitted C implementation.
[SDitH-2](/nist/reports/SDitH-2.html) is a separate verifier `Hashlines` omission, and
[SDitH-6](/nist/reports/SDitH-6.html) covers the cipher-grinding pseudocode remark discrepancy.
Items 6–8 were noted in §2.2 and Appendix D.1 of Zhao, Cheng, Zhang, and Sun
([ePrint 2026/3185](https://eprint.iacr.org/2026/3185)) and verified against the
submitted C package; items 9–12 were reported in
[ngcc-harness#258](https://github.com/ngcc-dev/ngcc-harness/issues/258) and
independently verified here against the submitted C package; item 13 was
identified in Anthropic's [`crypto-notes`](https://github.com/anthropics/crypto-notes)
(`000008-threshold-mpc-in-the-head`, `code/schemes/README.md`) and
independently verified here against the submitted C package.

1. **Witness encoding.** Algorithm 1 lines 10–11 (p.11) drop the last
   coordinate of each chunk (`e_0 .. e_{mu_j - 2}`), whereas `rsd.c:269` omits
   coordinate 0 and the mux circuit (§3.2.6, p.34) reads an all-zero digit as
   position 0. A secret key re-encoded as Algorithm 1 writes it is rejected (0
   of 24 keys accepted across `cat1_fast`, `cat3_fast`, and `cat5_fast`).
2. **Gray map.** Algorithms 11 and 12 line 4 (pp.29–30) print
   `Delta_inv = psi([i*[0], ..., i*[tau-1]])`, while Algorithm 12 lines 14 and
   21 and `delta1_from_delta0_ref` need `psi(phi_Gray(i*))`. A build without
   the Gray map rejects its own signatures (0 of 3 accepted).
3. **ExpandH.** The specification (pp.17–18) describes one sequential PRG
   stream; the code places column `i` at counter blocks `4i` to `4i + 3` for
   `cat1_fast`. Only column 0 of the 12 tested columns matches the sequential
   stream; all 12 match the code layout.
4. **Challenge and grinding layout.** `ExpandEvaluationChallenge` (pp.18–19)
   draws `tau` 32-bit words before `v_pow`, whereas `sdith_prng.c` packs `tau`
   `kappa`-bit indices tightly before `v_pow`: under the specification's layout
   the grinding condition holds in 20 of 400 honest `cat1_fast` signatures
   (25.0 expected by chance; 400 of 400 under the code layout).
5. **Signature field order.** Algorithm 3 line 9 (p.13) serializes `h_piop`
   immediately after `salt`, whereas `map_signature`
   (`sdith_signature.c:238-250` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L238`))
   places `hash_piop` immediately before the 4-byte grinding counter at the
   tail of the signature: reading `h_piop` at Algorithm 3's offset satisfies
   grinding in 25 of 400 signatures (about chance; 400 of 400 at the code tail).
6. **Uninitialized `r_share[e]` accumulator in Algorithm 12.** Verifier
   Algorithm 12 line 10 (p.30 / PDF p.32) initializes an unused variable
   `r_eval[e] = 0`, leaving `r_share[e]` uninitialized before lines 14 and 16
   accumulate `r_share[e] += ...` (with line 12 also printing `seed[e][i]`
   instead of `seeds[e][i]` and line 16 printing undefined `phi_{mu_e}` instead
   of `phi_Gray`) and line 17 forms `Q <- [r_share[0], ..., r_share[tau-1]]`.
   In the submitted C verifier,
   `vole_expansion.c:433` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_expansion.c#L433`)
   explicitly zeroes the accumulator via `memset(q, 0, TAU * KAPPA * Lslice)`.
   Omitting that `memset` rejects 8 of 8 honest `cat1_fast` signatures when the
   caller's scratch buffer contains non-zero prior bytes (8 of 8 accepted by
   the unmodified build).
7. **`BAVC.Open` and `BAVC.Reconstruct` queue and padding guards in Algorithms 8 and 9.**
   On pp.23–24 (PDF pp.25–26):
   - Both Algorithm 8 line 8 and Algorithm 9 line 8 test `if |queue| >= 2`
     *after* popping `node_idx <- queue.Dequeue()` at line 7 and omit the C
     code's climb-to-root loop
     (`ggm.c:211-214` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/ggm.c#L211`),
     `vole_expansion.c:376-378` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_expansion.c#L376`),
     `vole_expansion.c:657-665` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_expansion.c#L657`)).
     Whenever all hidden paths merge in a proper subtree below the root or the
     last two active nodes sit at different depths, sibling seeds are silently
     dropped: 14 of the 400 tested `cat1_fast` signatures (3.5%, omitting up to
     768 opened leaves) and 134 of 4,566 valid `cat1_fast` challenges in a
     20,000-trial sweep (2.93%, omitting up to 1,024 opened leaves; 12.3% and
     up to 14,336 leaves on `cat1_short`).
   - Algorithm 8 line 17 right-pads `path` with zeros to `T_open * lambda` bits,
     and Algorithm 9 line 12 guards sibling extraction with
     `else if |path| < T_open * lambda` — which is already false on the very
     first sibling when `|path| == T_open * lambda`, rejecting 400 of 400
     padded `cat1_fast` openings (0% accepted). In addition, Algorithm 9 lines
     5 and 13 populate `tree[...]`, whereas lines 20–21 test `if tree[i] != empty`
     and expand uninitialized `nodes[i]` into `nodes[2i], nodes[2i+1]` (0 of
     400 openings reconstruct).
8. **Hidden-leaf commitment serialization order in Algorithms 8 and 9.**
   Algorithm 8 line 18 and Algorithm 9 lines 22–29 (pp.23–24 / PDF pp.25–26)
   serialize and consume `commit_{i*}` in repetition order `e = 0, ..., tau - 1`.
   The submitted C implementation
   (`ggm.c:155-161` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/ggm.c#L155`),
   `vole_expansion.c:465-472` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_expansion.c#L465`),
   `vole_expansion.c:725-729` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_expansion.c#L725`))
   sorts `hidden_leaves_idx` with `quickSort` and serializes
   `ggm_hidden_leaf_cmt` in increasing GGM leaf-index order
   `L + i*[e] * tau + e`. Across 400 honest `cat1_fast` signatures, 0 of 400
   have monotone `L + i*[e] * tau + e` (0% order match), and permuting
   `ggm_hidden_leaf_cmt` into Algorithm 8's repetition order causes unmodified
   `crypto_sign_open` to reject 16 of 16 signatures (16 of 16 accepted when
   restored to sorted leaf-index order).
9. **Gray-code MSB-vs-LSB bit order in §3.2.5.** On pp.25–26 (PDF pp.27–28),
   §3.2.5 defines `phi_Gray(i) = bin_kappa(i) XOR (bin_kappa(i) >> 1)` with
   `bin_kappa(i) := (b_{kappa-1}, ..., b_0)` (MSB-first) and
   `bin_kappa(i) >> 1 := (0, b_{kappa-1}, ..., b_1)`, together with
   `psi(v) = sum_{i=0}^{tau*kappa - 1} v_i * xi^i`. Read literally, coordinate
   0 of each `kappa`-bit block holds the *most* significant Gray bit, whereas
   `delta1_from_delta0_ref`
   (`vole_expansion.c:36-48` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_expansion.c#L36`),
   line 46) writes `pos ^ (pos >> 1)` LSB-first via `xorto_kappabit_uint` (and
   the prover/verifier `v`/`q` row loops follow the same LSB-first order).
   Even after restoring `phi_Gray` to Algorithms 11 and 12 (item 2), the
   printed MSB-first `psi(phi_Gray(i*))` matches the code value in 0 of 500
   random challenges per `(kappa, tau)` profile (500 of 500 match after
   reversing each `kappa`-bit chunk; live C `delta1_from_delta0_ref` across
   `cat1_fast`, `cat3_fast`, and `cat5_fast` matches LSB-first in 500 of 500
   and MSB-first in 0 of 500). End-to-end on `cat1_fast`, a consistent
   literal-Gray build accepts 8 of 8 of its own signatures but rejects 8 of 8
   signatures from the unmodified build (and vice versa: 0 of 8 accepted in
   both cross-build directions).
10. **Mux-tree incomplete-last-mux leaf count across all three categories.**
    §2.2 (p.8 / PDF p.10) states `mu_1 * mu_2 * ... * mu_d = n/w`, and
    Algorithms 17 and 18 (p.35 / PDF p.37) initialize only `m = n/w` leaves
    `node_{0,0..m-1}` while looping `h` over the full arity product
    `P = mu_1 * ... * mu_d` (Algorithm 17 line 4 also typos `node_{j,l}` inside
    a loop over `h`). Every submitted parameter set has `m < P`: Category I has
    `m = 185 < 192` (`[4,4,4,3]`), Category III has `m = 252 < 256`
    (`[4,4,4,4]`, extending [ePrint 2026/3185](https://eprint.iacr.org/2026/3185)
    Appendix B.1, which analyzed Categories I and V), and Category V has
    `m = 191 < 192` (`[4,4,4,3]`). The submitted prover and verifier resolve
    this via an unstated incomplete-last-mux rule per layer
    (`piop_circuit.c:701-711` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/piop_circuit.c#L701`),
    `piop_circuit.c:831-842` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/piop_circuit.c#L831`)).
    Exhaustive evaluation of the compiled verifier mux circuit across all
    `2^11 = 2,048` (Categories I and V) and `2^12 = 4,096` (Category III)
    control patterns confirms that regular-SD soundness holds in all three
    categories: every non-unitary pattern produces a nonzero unitarity term
    (`1,856/1,856`, `3,840/3,840`, `1,856/1,856`), all `m` in-range digit
    tuples select their own leaf (`185/185`, `252/252`, `191/191`) and
    round-trip through `rsd_encode_solution_ref`, and the `7 / 4 / 1`
    out-of-range unitary digit tuples alias cleanly to valid leaves `< m`
    (`cat1`: `185..187 -> 184`, `188..191 -> 176..179`; `cat3`:
    `252..255 -> 240..243`; `cat5`: `191 -> 188`) with `0` out-of-bounds leaf
    selections (whereas a literal contiguous `P`-leaf reading selects all
    `7 / 4 / 1` sentinel slots past `m`). For interoperability, a literal
    zero-padded full-arity (`P`-leaf) verifier rejects 24 of 24 honest
    signatures across `cat1_fast`, `cat3_fast`, and `cat5_fast` (8 per set;
    24 of 24 accepted by the unmodified verifier).
11. **Opposite `X^i` vs. `X^(d-2-i)` powers in `P0(X)` (§3.2.6, p.31).**
    The first bullet of §3.2.6 (p.31 / PDF p.33, matching §2 p.12 and
    Algorithms 13/14 line 7 on p.32 / PDF p.34) defines the masking polynomial
    `P0(X) := sum_{i=0}^{d-2} (sum_{j=0}^{lambda-1} xi^j P_{rnd,i,j}(X)) * X^(d-2-i)`
    with 0-based `P_rnd`. Directly below on the same page under "Parsing the
    input polynomials", the specification writes `X^i` instead (and declares
    1-based `P_{rnd,1,1} .. P_{rnd,d-1,lambda}` while summing from `0`). Since
    `d = 4` in every set, the two orderings differ; the submitted code
    (`vole_to_piop.c:9-30,55-160` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_to_piop.c#L9`),
    `sdith_signature.c:393-397,714-719` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L714`))
    follows Algorithms 13/14 (`X^(d-2-i)`). Applying the literal-prose `X^i`
    ordering via a 2-line edit to the `cat1_fast` verifier (`sdith_signature.c:716,718`)
    rejects 8 of 8 honest signatures (8 of 8 accepted by the unmodified
    verifier).
12. **Stale §4.1 prose parameters contradicting Tables 4 and 5.** On p.39
    (PDF p.41), "Proof system parameters" states that the `"short"` variants
    use `N = 2^11` for Category I and `N = 2^12` for Categories III and V, that
    `"fast"` uses `N = 2^8` for all three categories, and that the strategy
    yields `w_pow = 2` for every `"fast"` variant and `w_pow in {2, 6, 9}` for
    `"short"`. By contrast, Tables 4 and 5 (pp.40–41 / PDF pp.42–43) and
    `sdith_signature_parameters.c` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature_parameters.c`)
    agree on all 12 sets with `kappa = 11` (`N = 2^11`) for all `"short"` sets,
    `kappa = 7` (`N = 2^7`) for all `"fast"` sets, and `w_pow` values of
    `9, 7, 5` (short), `4, 5, 6` (fast, hash grinding), and `11, 12, 6` (fast,
    cipher grinding). Every table/code set satisfies `tau * kappa - log2(d) + w_pow = lambda`
    exactly (`d = 4`), whereas substituting §4.1's prose `kappa` with Table 4's
    `tau` yields negative `w_pow` on 5 of 6 hash-grinding profiles
    (`L3-short: -10`, `L5-short: -18`, `L1-fast: -14`, `L3-fast: -22`,
    `L5-fast: -30`).
13. **KeyGen `seed_sk` / `seed_pk` sampling order in Algorithm 2.**
    Algorithm 2 lines 1–2 (p.12 / PDF p.14) specify sampling
    `seed_sk <- {0, 1}^lambda` first and `seed_pk <- {0, 1}^lambda` second, and
    the §3.1.1 prose (p.11 / PDF p.13) likewise introduces `seed_sk` first and
    `seed_pk` second. By contrast, the submitted C implementation
    (`generator/sign.c:26-27` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/generator/sign.c#L26`),
    `sdith_signature.c:273-274` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L273`),
    both byte-identical across all 24 `Reference_Implementation` and
    `Optimized_Implementation` directories) draws one `2 * lambda`-bit buffer
    via `randombytes(entropy, entropy_bytes)` (`2 * lambda_bytes`,
    `sdith_signature.c:184-188` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L184`))
    and assigns `pk.pkey_seed = entropy0..lambda_bytes)` *first* and
    `skey_seed = entropy[lambda_bytes..2*lambda_bytes)` *second*. Across 24
    deterministic seeds spanning `cat1_fast`, `cat3_fast`, and `cat5_fast` (8
    keys per set), `crypto_sign_keypair` makes one `2 * lambda_bytes`
    `randombytes` call and copies `entropy[0..lambda_bytes)` into `pk` and `sk`
    (`24/24`, differing from `entropy[lambda_bytes..2*lambda_bytes)` in
    `24/24`); invoking `sdith_keygen` with literal Algorithm 2 order
    (`seed_sk = entropy[0..lambda_bytes)`,
    `seed_pk = entropy[lambda_bytes..2*lambda_bytes)`) matches `0/24`
    `crypto_sign_keypair` keypairs, whereas swapping the two `lambda`-byte
    halves matches `24/24`. All generated keys sign and verify cleanly under
    both conventions (`24/24` each), so the mismatch affects deterministic
    seed/DRBG-to-keypair KAT reproducibility rather than verification
    interoperability or security. As a positive control, signing Algorithm 3
    lines 3–4 (p.13 / PDF p.15) draws `salt` first and `rseed` second, matching
    [`generator/sign.c:42,45` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/generator/sign.c#L42`)
    and `sdith_signature.c:349-350` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L349`)
    (`sig.global_salt == entropy[0..lambda_bytes)` in `24/24` signatures).

Each check includes a passing control using the submitted C convention.

## Classification and limits

Low / Confirmed / Design: specification/code mismatches and pseudocode bugs
that break literal-specification correctness and interoperability against the
submitted C code and KATs (with item 12 documenting stale parameter-selection
prose contradicting the normative tables and item 13 affecting deterministic
seed/DRBG-to-keypair KAT generation rather than signature verification
interoperability). No forgery or key-recovery consequence is shown. Runtime
tests for items 2–8 and 11 were run on `cat1_fast` (and across `cat1_fast`,
`cat3_fast`, and `cat5_fast` for items 1, 9, 10, and 13; item 12 checks all 12
parameter sets against Tables 4 and 5); the relevant C sources (including
`generator/sign.c`) are byte-identical across all 24 reference and optimized
parameter-set directories. The cipher-grinding half of item 4 is a source check.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_5.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-5
```
