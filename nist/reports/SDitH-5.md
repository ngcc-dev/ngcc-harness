# SDitH-5 — Low: Eight further places where the code and KATs depart from the literal specification

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification text for all 12 parameter sets; the submitted code and KATs are internally consistent
Discovery: Moderate
Exploitation: Literal-specification interoperability and pseudocode correctness failures; no forgery or key-recovery consequence shown
Remediation: Local
Credit: Items 1-5 by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; items 6-8 identified in ePrint 2026/3185 by Xiangzheng Zhao, Yihang Cheng, Zhiyu Zhang, and Siwei Sun and independently verified against the submitted C package by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Inconsistencies

Each item compares the v3.0 specification text (printed pages; physical PDF
pages are two higher) with the submitted C implementation.
[SDitH-2](/nist/reports/SDitH-2.html) is a separate verifier `Hashlines` omission, and
[SDitH-6](/nist/reports/SDitH-6.html) covers the cipher-grinding pseudocode remark discrepancy.
Items 6–8 were noted in §2.2 and Appendix D.1 of Zhao, Cheng, Zhang, and Sun
([ePrint 2026/3185](https://eprint.iacr.org/2026/3185)) and are verified here
against the submitted C package.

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

Each check includes a passing control using the submitted C convention.

## Classification and limits

Low / Confirmed / Design: specification/code mismatches and pseudocode bugs
that break literal-specification correctness and interoperability against the
submitted C code and KATs. No forgery or key-recovery consequence is shown.
Runtime tests for items 2–8 were run on `cat1_fast` (and `cat1_fast`,
`cat3_fast`, `cat5_fast` for item 1); the relevant C sources are byte-identical
across all 12 reference parameter sets (and `ggm.c`, `vole_expansion.c`,
`sdith_signature.c` are also identical across all 12 optimized sets). The
cipher-grinding half of item 4 is a source check.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_5.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-5
```
