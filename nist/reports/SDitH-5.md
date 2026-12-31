# SDitH-5 — Low: Nineteen further places where the code and KATs depart from the literal specification

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification pseudocode and prose across all 12 parameter sets
Discovery: Moderate
Exploitation: Literal-specification interoperability, pseudocode correctness, and deterministic KAT keypair generation failures; no forgery or key-recovery consequence shown
Remediation: Local
Credit: Items 1-5 and 14-17 by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; items 6-8 identified in ePrint 2026/3185 by Xiangzheng Zhao, Yihang Cheng, Zhiyu Zhang, and Siwei Sun and independently verified against the submitted C package by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; items 9-12 reported by Bhabani Sankar Das (@007bsd) and independently verified against the submitted C package by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; item 13 identified in Anthropic crypto-notes (000008-threshold-mpc-in-the-head) and independently verified against the submitted C package by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; items 18-19 reported by Freeman Slaughter, with AI assistance, and independently verified against the submitted C package by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

## Inconsistencies

Each item compares the v3.0 specification text (printed pages; physical PDF
pages are two higher) with the submitted C implementation.
[SDitH-2](/nist/reports/SDitH-2.html) is a separate verifier `Hashlines` omission, and
[SDitH-6](/nist/reports/SDitH-6.html) covers the cipher-grinding and evaluation-challenge
counter-encoding divergences (counter-dependent line 1 versus its remark,
undocumented prefixes `5` and `6`, Category III `Enc*` versus 256-bit Rijndael,
the inverted `v_pow` skip remark, and undefined `MapToBits(ctr)` / counter byte
order).
Items 6–8 were noted in §2.2 and Appendix D.1 of Zhao, Cheng, Zhang, and Sun
([ePrint 2026/3185](https://eprint.iacr.org/2026/3185)) and verified against the
submitted C package; items 9–12 were reported in
[ngcc-harness#258](https://github.com/ngcc-dev/ngcc-harness/issues/258) and
independently verified here against the submitted C package; item 13 was
identified in Anthropic's [`crypto-notes`](https://github.com/anthropics/crypto-notes)
(`000008-threshold-mpc-in-the-head`, `code/schemes/README.md`) and
independently verified here against the submitted C package; items 18–19 were
reported by Freeman Slaughter and independently verified here against the
submitted C package.

1. **Witness encoding.** Algorithm 1 lines 10–11 (p.11) drop the last
   coordinate of each elementary subvector (`e_0 .. e_{mu_j - 2}`), whereas
   `rsd.c:269` omits coordinate 0 and the mux circuit (§3.2.6, p.34) reads an
   all-zero digit as position 0. A secret key re-encoded as Algorithm 1 writes
   it is rejected (0 of 24 keys accepted across `cat1_fast`, `cat3_fast`, and
   `cat5_fast`).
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
   (`sdith_signature.c:238-250`)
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
   `vole_expansion.c:433`
   explicitly zeroes the accumulator via `memset(q, 0, TAU * KAPPA * Lslice)`.
   Omitting that `memset` rejects 8 of 8 honest `cat1_fast` signatures when the
   caller's scratch buffer contains non-zero prior bytes (8 of 8 accepted by
   the unmodified build).
7. **`BAVC.Open` and `BAVC.Reconstruct` queue and padding guards in Algorithms 8 and 9.**
   On pp.23–24 (PDF pp.25–26):
   - Both Algorithm 8 line 8 and Algorithm 9 line 8 test `if |queue| >= 2`
     *after* popping `node_idx <- queue.Dequeue()` at line 7 and omit the C
     code's climb-to-root loop
     (`ggm.c:212-215`,
     `vole_expansion.c:376-378`,
     `vole_expansion.c:657-665`).
     Whenever all hidden paths merge in a proper subtree below the root or the
     last two active nodes sit at different depths, sibling seeds are silently
     dropped: 14 of the 400 tested `cat1_fast` signatures (3.5%, omitting up to
     768 opened leaves) and 134 of 4,566 valid `cat1_fast` challenges in a
     20,000-trial sweep (2.93%, omitting up to 1,024 opened leaves; 597 of
     4,923 valid `cat1_short` challenges, 12.13%, omitting up to 14,336 leaves).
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
   (`ggm.c:155-161`,
   `vole_expansion.c:465-472`,
   `vole_expansion.c:725-729`)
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
   (`vole_expansion.c:36-48`,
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
    `node_{0,0..m-1}` while looping `h` over `0 .. mu_{j+1}*...*mu_d - 1` at
    layer `j` so the layer-1 child indices `mu_1 * h + (1 + k)` span the full
    arity product `0 .. P - 1` (`P = mu_1 * ... * mu_d`; Algorithm 17 line 4
    also typos `node_{j,l}` inside a loop over `h`). Every submitted parameter set has `m < P`: Category I has
    `m = 185 < 192` (`[4,4,4,3]`), Category III has `m = 252 < 256`
    (`[4,4,4,4]`, extending [ePrint 2026/3185](https://eprint.iacr.org/2026/3185)
    Appendix B.1, which analyzed Categories I and V), and Category V has
    `m = 191 < 192` (`[4,4,4,3]`). The submitted prover and verifier resolve
    this via an unstated incomplete-last-mux rule per layer
    (`piop_circuit.c:701-711`,
    `piop_circuit.c:831-842`).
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
    The first bullet of §3.2.6 (p.31 / PDF p.33, matching §3.1.2 p.12 and
    Algorithms 13/14 line 7 on p.32 / PDF p.34) defines the masking polynomial
    `P0(X) := sum_{i=0}^{d-2} (sum_{j=0}^{lambda-1} xi^j P_{rnd,i,j}(X)) * X^(d-2-i)`
    with 0-based `P_rnd`. Directly below on the same page under "Parsing the
    input polynomials", the specification writes `X^i` instead (and declares
    1-based `P_{rnd,1,1} .. P_{rnd,d-1,lambda}` while summing from `0`). Since
    `d = 4` in every set, the two orderings differ; the submitted code
    (`vole_to_piop.c:9-30,55-160`,
    `sdith_signature.c:393-397,714-719`)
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
    `sdith_signature_parameters.c`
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
    (`generator/sign.c:26-27`,
    `sdith_signature.c:273-274`,
    both byte-identical across all 24 `Reference_Implementation` and
    `Optimized_Implementation` directories) draws one `2 * lambda`-bit buffer
    via `randombytes(entropy, entropy_bytes)` (`2 * lambda_bytes`,
    `sdith_signature.c:184-188`)
    and assigns `pk.pkey_seed = entropy[0..lambda_bytes)` *first* and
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
    `generator/sign.c:42,45`
    and `sdith_signature.c:349-350`
    (`sig.global_salt == entropy[0..lambda_bytes)` in `24/24` signatures).
14. **Underspecified `alpha'_base` serialization width in `Hash_lines`.**
    Algorithm 10 lines 13, 17, 19, and 24 (p.28 / PDF p.30) and Algorithm 12
    lines 17, 20–21, and 26 (p.30 / PDF p.32) type `V`, `Q`, `alpha'_eval`,
    and `alpha'_base` over `F_2^{... x (tau * kappa)}`
    (`alpha'_base in F_2^{(lambda + B) x (tau * kappa)}`) and apply the
    zero-padding embedding `psi: F_2^{tau * kappa} -> F_{2^lambda}` only to
    the witness and randomness rows (lines 19 and 22), without specifying how
    `Hash_lines` serializes or pads `alpha'_base`. The submitted C
    implementation
    (`sdith_signature.c:362-363,415,679-680,703`,
    `vole_expansion.c:797-844`,
    byte-identical across all 24 directories) zero-pads `v` and `q` from
    `tau * kappa` to `lambda` rows before transposing and hashes `lambda`-bit
    (`lambda / 8`-byte) rows for `alpha'_base` (`2,304 / 4,992 / 8,704` bytes
    for Categories I / III / V). Because `tau * kappa < lambda` on all 12
    parameter sets, both natural readings of the printed type — compact
    bit-packed `(lambda + B) x (tau * kappa)` hashing (strictly shorter than
    the code's `lambda`-padded hashing on every set: `2,142`–`2,268` vs.
    `2,304` B, `4,732`–`4,914` vs. `4,992` B, and `8,568`–`8,602` vs.
    `8,704` B) and per-row byte-padded `ceil(tau * kappa / 8)` hashing
    (strictly shorter on `cat1_fast_cipherpow` at `15` vs. `16` B/row /
    `2,160` vs. `2,304` B and `cat3_fast_cipherpow` at `23` vs. `24` B/row /
    `4,784` vs. `4,992` B) — fail interoperability against the code. In live
    builds, compact `(lambda + B) x (tau * kappa)` hashing self-verifies `8/8`
    yet fails `0/8` bidirectional cross-verification across `cat1_fast`,
    `cat1_fast_cipherpow`, `cat3_fast`, `cat3_fast_cipherpow`, and `cat5_fast`,
    and per-row byte-padded `ceil(tau * kappa / 8)` hashing likewise
    self-verifies `8/8` yet fails `0/8` bidirectionally on
    `cat1_fast_cipherpow` and `cat3_fast_cipherpow` (while coinciding `8/8`
    bidirectionally on the `cat1_fast` control, where
    `ceil(126/8) = 16 = lambda/8`).
15. **Category III witness/VOLE 4-slot byte-padding gap `[1084..1087]`.**
    Category III (`lambda = 192`, `w = 73`, `mu = [4, 4, 4, 4]`) is the only
    category whose raw witness bit length is not a multiple of 8: Algorithm 2
    line 3 (p.12 / PDF p.14) defines `|wit|_2 = w * ((mu_1 - 1) + ... + (mu_d - 1)) = 876`
    bits, whereas §4.2 (p.40 / PDF p.42) redefines
    `|wit|_2 := ceil_8(876) = 880` bits. Algorithms 10 and 12 (pp.28, 30 / PDF
    pp.30, 32) place `r_rnd` contiguously at VOLE slot `208 + 876 = 1084`
    (lines 18–19 and 22), have `ExpandConsistencyChallenge` draw `M` with
    `|wit| + (d - 1) * lambda = 1,452` columns (lines 15 and 19), and state no
    verifier check on the unused high bits `4..7` of byte `109` of `Delta_wit`.
    The submitted C code
    (`sdith_signature.c:74-80,378-382,615-620,683-685`,
    `vole_expansion.c:771-795`,
    all 24 directories) instead rounds `L` from `1,660` to `1,664`, pads
    `num_inputs_pairs` to `880` (inserting four unused VOLE slots
    `[1084..1087]` and shifting `r_rnd` to `1088`), sets `M` to `1,456`
    columns, and explicitly rejects signatures whose `Delta_wit[109] & 0xF0`
    padding bits are nonzero (`sdith_signature.c:615-620`). On both `cat3_fast`
    and `cat3_short`, isolated live builds confirm all three divergences:
    placing `r_rnd` contiguously at slot `1084` self-verifies `8/8` but fails
    `0/8` bidirectionally against unmodified C; drawing `M` with `1,452`
    columns self-verifies `8/8` but fails `0/8` bidirectionally against
    unmodified C; and setting bit `4` of byte `109` of `Delta_wit` is accepted
    `8/8` by a verifier omitting the unstated pad-bit check versus `0/8` by
    unmodified C (while unmodified honest signatures are accepted `8/8` by
    both). Unlike the `r_rnd` slot-offset and `M`-width layout mismatches
    (which fail bidirectional honest interoperability `0/8`), the omitted
    `Delta_wit` pad-bit check does not reject honest signatures and shows
    acceptance only once the C check at `sdith_signature.c:615-620` is removed,
    so that sub-item is a documentation/canonicality note rather than what
    justifies the Low rating.
16. **Algorithm 6 (`PRG`) Category III block-size contradiction.** §3.2.1
    (p.15 / PDF p.17) defines `n_{ctx-bitsize} = 256` for `Enc` on Category III
    so PRG calls can use full 32-byte Rijndael-256 blocks. However, Algorithm 6
    (`PRG`, p.17 / PDF p.19) line 1 computes
    `n_blocks <- ceil(8 * n_bytes / n_{block-bitsize})` using an undefined
    symbol `n_{block-bitsize}` (occurring nowhere else in the PDF), and line 5
    parses `(byte[0] || ... || byte[n_blocks * (lambda / 8) - 1])` — `lambda / 8 = 24`
    bytes per block on Category III instead of `n_{ctx-bitsize} / 8 = 32`
    bytes per block. All three Category III PRG paths in the submitted code —
    VOLE PRG (`vole_rng_ext_cat3_rijndael256_ctrle_ref` at
    `sdith_prng.c:137-145`
    and AVX2 at `sdith_prng_avx2.c:132-139`), `ExpandWitness` keygen PRG
    (`sdith_prng.c:1012-1030`,
    `sdith_prng_private.h:265-290`),
    and `ExpandH` (`sdith_prng.c:792-802,823-833`)
    — consume all 32 bytes per Rijndael-256 block. On `cat3_fast`, parsing
    `24` bytes per block per Algorithm 6 line 5 in the VOLE PRG self-verifies
    `8/8` but fails `0/8` bidirectionally against unmodified C, and parsing
    `24` bytes per block in `ExpandWitness` matches `0/8` unmodified `pk` and
    `0/8` unmodified `sk` values across 8 deterministic seeds (vs. `8/8`
    unmodified deterministic control; all `8/8` 24-B keypairs self-sign and
    verify cleanly).
17. **Algorithm 12 line 8 omits `BAVC.Reconstruct = bot` propagation.**
    Algorithm 9 (`BAVC.Reconstruct`, p.24 / PDF p.26) returns `bot` on line 15
    when the sibling path exceeds `T_open` nodes and on line 18 when the unused
    sibling-path padding is nonzero (`if |path| > 0 and path != 0 then return bot`),
    and Algorithm 4 lines 6–7 (p.14 / PDF p.16) reject whenever `Delta = bot`.
    However, static inspection of Algorithm 12 (`BLC.RecomputeEvaluation`,
    p.30 / PDF p.32) line 8 shows that it calls
    `h_com, seeds <- BAVC.Reconstruct(...)` and proceeds straight to Phase 3
    without checking for or propagating `bot`. By contrast, the submitted C
    verifier enforces both checks explicitly (`topen <= par.target_topen` at
    `sdith_signature.c:638`
    and full trailing-zero sibling-path cleanliness at
    `sdith_signature.c:646-647`).
    As a separate C runtime control illustrating the effect of omitting
    trailing-path validation (rather than testing how a literal Algorithm 12
    implementation handles a returned `bot`), on `cat1_fast` across 8 honest
    signatures with `topen < T_open` (collected from 15 signing attempts;
    trailing byte `0x00` in `8/8` and accepted `8/8` by unmodified C), flipping
    1 bit in the trailing zero byte of `ggm_sibling_path` is rejected `0/8` by
    unmodified C yet accepted `8/8` when the C trailing-zero validation check
    at `sdith_signature.c:646-647` is removed. Because honest signatures still
    verify `8/8` and acceptance of the mutated byte appears only when that C
    check is removed, item 17 is a pseudocode documentation/canonicality note
    and is not counted toward the Low rating.

18. **Systematic parity-check matrix `H` and consistency-check matrix block
    order in prose versus pseudocode and code.** Specification prose in §3.1.1
    (p.11 / PDF p.13, twice) and §3.2.2 (`ExpandH`, p.18 / PDF p.20) defines
    the systematic parity-check matrix as `H := (H' | I_{n-k})`, and prose in
    §2.1 (p.7 / PDF p.9: `M = [M' | I_{lambda+B}]`) and §3.2.5 (pp.27–28 / PDF
    pp.29–30, both prover and verifier prose: `[M | I_{lambda+B}]` with `P_wit`
    and `P_rnd` occupying the first `|wit| + (d - 1) * lambda` coordinates)
    places the identity block on the right. By contrast, Algorithm 2 line 5
    (p.12 / PDF p.14), Algorithm 21 line 2 (p.37 / PDF p.39), Algorithm 10
    lines 16–19 (p.28 / PDF p.30), Algorithm 12 lines 20–22 (p.30 / PDF p.32),
    and the submitted C implementation
    (`rsd.c:72-87,191-208`,
    `vole_expansion.c:803-843`,
    `sdith_signature.c:376-386,682-685`)
    place the identity blocks on the left as `H = [I_{n-k} | H']` and
    `[I_{lambda+B} | M]`. On `cat1_fast`, following either prose block order in
    an isolated verifier build rejects 8 of 8 honest signatures (`0/8`
    accepted, versus `8/8` accepted by the unmodified `[I | H']` and
    `[I_{lambda+B} | M]` verifier).
19. **`CommitSeed` swapped argument order at both BAVC call sites.** §3.2.3
    (p.21 / PDF p.23) defines `CommitSeed(salt, idx, seed)`, computing
    `1: tweak <- tau * N + idx`, `2–3: TweakSalt(salt, 2 * tweak + {0, 1}, 1)`,
    and `4–5: Enc*(key = seed, ptx = ...)`. However, both call sites in §3.2.4
    — Algorithm 7 (`BAVC.Commit`) line 7 (p.22 / PDF p.24) and Algorithm 9
    (`BAVC.Reconstruct`) line 26 (p.24 / PDF p.26) — invoke
    `CommitSeed(salt, seeds[e][i], i * tau + e)` with `seed` and `idx` swapped.
    Taken literally, passing the `lambda`-bit `seeds[e][i]` as `idx` overflows
    `TweakSalt`'s 24-bit tweak domain (`2 * (tau * N + seeds[e][i]) >= 2^24` on
    all `400/400` sampled `cat1_fast` leaf seeds) and keys `Enc*` with the small
    integer `i * tau + e`, whereas the submitted C implementation
    (`vole_expansion.c:218-222,456-463,726-728`,
    `sdith_prng.c:96-119`)
    passes the leaf node index `tau * N + i * tau + e` as the tweak and the
    expanded `seed` as the cipher key. This item is recorded strictly as a
    textual / domain-overflow pseudocode defect: literal execution of the
    swapped call is undefined (the specification gives no mapping for an
    out-of-domain tweak and no `lambda`-bit key encoding for the integer
    `i * tau + e`), so no runtime interoperability verifier is simulated and
    the item does not contribute to the Low rating.

Each runtime check includes a passing control using the submitted C
convention; item 19 is a source/specification-text check only.

## Classification and limits

Low / Confirmed / Design: specification/code mismatches and pseudocode bugs
that break literal-specification correctness and interoperability against the
submitted C code and KATs. The Low rating rests on the empirical honest-key /
bidirectional `0/8` interoperability failures in items 1–11, item 14
(underspecified `alpha'_base` serialization width in `Hash_lines`), item 15's
Category III `r_rnd` slot-offset and `M`-width layout, item 16's Category III
PRG block-size contradiction, and item 18's `H` and consistency-check matrix
block orders. By contrast, item 12
documents stale parameter-selection prose contradicting the normative tables,
item 13 affects deterministic seed/DRBG-to-keypair KAT generation rather than
signature verification interoperability, and item 15's unstated `Delta_wit`
pad-bit check and item 17's missing `BAVC.Reconstruct = bot` propagation do not
reject honest signatures and show acceptance only once a C check is removed,
and item 19's swapped `CommitSeed` arguments are a textual/domain-overflow
pseudocode defect with undefined literal behavior — so those sub-items are
documentation/canonicality notes rather than drivers of the Low rating. No forgery or key-recovery consequence is shown. Runtime
tests cover `cat1_fast` (items 2–8, 11, 17, 18), `cat1_fast` / `cat3_fast` /
`cat5_fast` (items 1, 9, 10, 13), `cat1_fast` / `cat1_fast_cipherpow` /
`cat3_fast` / `cat3_fast_cipherpow` / `cat5_fast` (item 14), `cat3_fast` and
`cat3_short` (item 15), `cat3_fast` (item 16), and all 12 parameter sets
against Tables 4 and 5 (item 12); all checked C sources (including
`generator/sign.c`, `sdith_prng_private.h`, and `vole_parameters.c`) are
byte-identical across all 24 reference and optimized parameter-set directories
(plus `sdith_prng_avx2.c` across all 12 optimized directories). The
cipher-grinding half of item 4 is a source check here, with live cipher-grinding
interoperability witnesses in [SDitH-6](/nist/reports/SDitH-6.html).

## Reproduction

```sh
python3 SDitH/reproduce_sdith_5.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-5
```
