# FAEST-14 — Low: Specification underspecification and prose-vs-pseudocode mismatches break literal-spec interoperability and KAT reproducibility

Severity: Low
Status: Confirmed
Layer: Design
Affected: `FAEST-spec.pdf` (Section 2.2, Figure 7.12, Section 8.1/Figure 8.2, Appendix B.3/B.8) for all twelve On-Ramp Round 3 FAEST and FAEST-EM parameter sets (`faest_128f` executed; submitted C/C++ packages ship precomputed `tables/tables_*.h` and `Reference_Implementation/table_generator/vole_mult_tables.py` and are internally consistent)
Discovery: Moderate
Exploitation: Literal-specification interoperability failures (0/8 bidirectional cross-verification under an Appendix B.6-valid alternate CRT table; 0/8 verifier acceptance and 0/200 `bavc_open` acceptance under §2.2 contiguous BAVC leaf order), 8/8 QuickSilver zero-constraint invariant failures (`639/640` encryption constraints with non-zero top coefficient) under literal Fig. 7.12 `DegLift` prose, and 0/8 deterministic KAT byte matches under §8.1 `H_3(x || k || mu || rho)` encoding; signing the same `(pk, msg, rho)` under two distinct Appendix B.6-valid CRT tables opens the same BAVC tree under two distinct challenges (17/17 differing repetitions); no forgery or key recovery against the internally consistent submitted packages
Remediation: Local
Credit: Anthropic crypto-notes (000006-faest, AMBIGUITIES.md); independent verification, Appendix B.6 basis check, and clean-checkout interoperability witnesses by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22

## Inconsistencies

An independent from-specification implementation study in Anthropic
[crypto-notes](https://github.com/anthropics/crypto-notes) (`000006-faest`,
`AMBIGUITIES.md`) identified points where `FAEST-spec.pdf` contradicts itself
or leaves normative choices underdetermined. Four verified specification-level
issues directly break literal-specification interoperability, QuickSilver
constraint invariants, or deterministic KAT reproducibility against the
submitted C/C++ implementations:

1. **Fig. 7.12 `ZK.AddRoundKeyBytes` `DegLift` prose vs. `Add` pseudocode (p. 54 vs. Fig. 7.3 p. 48 & Fig. 7.1 p. 45).**
   The prose describing `ZK.AddRoundKeyBytes` (p. 54) states that it *"lifts
   this degree-1 VOLE commitment to a byte to a degree-7 commitment and adds it
   to the state byte."* However, the only lifting operation defined in Section
   7 is `DegLift` (Fig. 7.3, p. 48), whose signer routine explicitly assumes a
   zero commitment (`where z = 0`) and **zeroes the top coefficient**:
   `Signer.DegLift(<z>^d_e; f) := (0, ..., 0, z_0, ..., z_{d-1}, 0)`. By
   contrast, Fig. 7.12 line 3 invokes `Add` (Fig. 7.1, p. 45:
   `rho_z(X) <- X^{d-d_1} rho_x(X) + X^{d-d_2} rho_y(X)`), which **preserves**
   the round-key byte's top coefficient `k_1 X^7`. The submitted C reference
   code
   (`faest_aes_128.c:474-485` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_aes_128.c#L474`))
   follows Fig. 7.12 line 3 (`Add`), adding `k_deg[1]` to `in_deg[7]` and
   `k_deg[0]` to `in_deg[6]`. Applying literal `Signer.DegLift` to the
   non-zero round-key byte violates Fig. 7.3's `z = 0` precondition, breaks the
   QuickSilver commitment relation `rho_o(Delta) == gamma_o` by `k_1 Delta^7`,
   and leaves a non-zero top coefficient `tmp[7] = k_1 != 0` on the resulting
   encryption constraint `z = b - o` (`FAEST-spec.pdf` Fig. 7.18 p. 61),
   causing any spec-faithful prover that enforces `z = 0` to abort.
2. **Appendix B.3 / B.8 CRT table non-uniqueness (pp. 145–149; §6.2 p. 37).**
   Appendix B (p. 145) states that its derivation rules allow *"regenerating or
   auditing the tables from scratch using only the parameters
   `(lambda, tau, w_grind)`"*, and Remark B.1 (p. 149) states that *"One aspect
   that cannot change is the ordering of the AND gates"*, fixing *"within a
   place, the gate order of the recursive construction."* Yet Appendix B.3
   (pp. 146–147) leaves multiple gate-order and basis choices unspecified:
   - the degree-`m` irreducible `Q(x) in F_4[x]` for the `F_4`-tower
     construction (`m in {3, 4}` for degrees 6 and 8),
   - the `F_2`-basis isomorphism `F_2[y]/q(y) -> F_4[x]/Q(x)` (choice of root
     `rho` among `d` Galois conjugates),
   - the choice of *"one degree-2 place of the projective line"* `Q_2` at
     `m = 4` (degree 8),
   - the order of evaluation points and the 3-gate order within each
     `F_4`-multiplication,
   - dynamic-programming tie-breakers among equal-cost formulas in `full_cost`
     and `short_cost` (affecting degrees 6 and 8, and degree 7 for `256f` /
     `EM-256f`), and
   - integer-vs-tuple lexicographic ordering of irreducible coefficient vectors.

   In the submission, these choices are fixed only by the code of
   `vole_mult_tables.py:470-675` (`FAEST/submission/nist_submission_round3/Reference_Implementation/table_generator/vole_mult_tables.py#L470`)
   and the shipped `tables/tables_*.h` headers. Notably, §6.2 (p. 37),
   Appendix B (p. 145), and Remark B.1 (p. 149) do point implementers to the
   shipped `tables` folder and `vole_mult_tables.py` as an offline verification
   reference; nevertheless, the specification text alone (including Appendix
   B.6's complete bilinearity verification) admits many distinct valid tables
   that do not interoperate. Moreover, as noted in `AMBIGUITIES.md`, if a
   signer key with repeated or deterministic `rho` ever signs the same
   `(pk, msg)` under two different Appendix B.6-valid tables, both signatures
   expand the exact same BAVC tree `(r, iv)` (identical `iv_pre` and
   `c_1..c_{tau-1}`) but produce different `c_mult`, `chall_3`, and `decom_I`,
   opening one committed tree under two distinct challenges.
3. **Fig. 8.2 `H_3(sk || mu || rho)` vs. §8.1 `sk` encoding (pp. 64–65).**
   Figure 8.1 (p. 64) defines `sk := k`, whereas the immediately accompanying
   §8.1 prose *"Representation of keys"* (p. 64) encodes the secret key as
   `sk = (x || k)`. Figure 8.2 line 2 (p. 65) then writes
   `(r, iv_pre) := H_3(sk || mu || rho)` without specifying whether `sk` is `k`
   or `x || k`. Both `Reference_Implementation`
   (`faest_impl.c:172-188` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L172`),
   identical across all 12 sets) and `Additional_Implementations/{avx2,aarch64}`
   (`faest.inc:56-65` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L56`),
   identical across all 12 sets) hash `k` only (`owf_key` / `sk.sk`). Hashing
   `x || k` breaks deterministic KAT reproducibility (`0/8` byte matches) even
   though emitted signatures still verify (`FAEST.Verify` never calls `H_3`).
4. **Overview §2.2 (p. 7) vs. normative Fig. 5.2 (p. 27) BAVC leaf order.**
   Section 2.2 (p. 7) describes partitioning the `L` BAVC tree leaves *"into
   `tau` consecutive blocks of size `N`, so that the `j`-th entry of the `i`-th
   committed vector is the leaf at index `i * N + j`."* By contrast, normative
   Figure 5.2 (`BAVC.PosInTree`, p. 27) and
   `bavc.c:97-105` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/bavc.c#L97`)
   interleave leaves across the `tau` repetitions
   (`L - 1 + tau * j + i` for `j < 2^(k-1)`). Normative Fig. 5.2 itself is
   unambiguous, and the overview contradiction is not merely cosmetic: placing
   each repetition in a contiguous `2^{d_i}` leaf block eliminates all
   cross-repetition path overlap in the GGM tree, forcing the opening size to
   equal `|S| = sum d_i = lambda - w_grind` identically on every challenge —
   strictly above `T_open` across all twelve parameter sets (`120 > 108` on
   `faest_128f`).

## Evidence

`FAEST/reproduce_faest_14.py` pins `FAEST-spec.pdf`, `Reference_Implementation`
(`faest_aes_128.c`, `tables/tables_128f.h`, `faest_impl.c`, `bavc.c` —
identical across all 12 sets), `table_generator/vole_mult_tables.py`, and
`Additional_Implementations/{avx2,aarch64}/*/faest.inc`, verifies every quoted
specification passage via `pdftotext`, runs complete Appendix B.6 verification,
and compiles unmodified `faest_128f` alongside four single-file temporary
variants in `tempfile.TemporaryDirectory()`:

- **Unmodified control (`faest_128f`):** `8/8` deterministic (`rho = 0^128`)
  signatures verify under `faest_128f_verify` and `crypto_sign_open`, with
  `0/640` encryption constraints having non-zero `tmp[7]` and `134/200` random
  challenges passing `bavc_open`.
- **Item 1 (`DegLift` prose edit to `faest_aes_128.c`):** zeroing `k_deg[1]`
  in `out_deg[7]` per Fig. 7.3 `Signer.DegLift` produces non-zero `tmp[7]` on
  **`639/640`** encryption constraint bytes across **`8/8`** signatures (vs.
  `0/640` unmodified), causing `8/8` signing aborts in any spec-faithful prover
  that enforces Fig. 7.3's `z = 0` precondition or Fig. 7.18's `z_7 = 0`
  postcondition. (Because `faest_aes_128.c` omits a `tmp[7] == 0` check and
  `zk_hash_128_7_update` hashes only degrees `0..6`, an unchecked C build
  silently masks the violated `tmp[7]` and still passes `8/8` under
  `faest_128f_verify`.)
- **Item 2 (Appendix B.6-valid alternate CRT table on `faest_128f`):**
  swapping gates `288` and `289` inside the degree-8 `F_4`-tower place
  (`[288..312)`) of `tables/tables_128f.h`:
  - Complete Appendix B.6 verification: both shipped and gate-swapped tables
    pass `M_tree == prod(M_i)`, `W_crt` (`120/120` columns), and **all
    `128 * 120 = 15,360` basis pairs `(x^i, e_j)` (`15,360 / 15,360` = 100%)**,
    while a 1-bit-corrupted control fails (`15,300 / 15,360`).
  - Interoperability: the alternate-table `faest_128f` build self-verifies
    **`8/8`**, yet cross-verification fails **`0/8`** in **both directions**
    (alternate signatures under unmodified `faest_128f_verify`/`crypto_sign_open`:
    `0/8`; unmodified signatures under alternate verifier: `0/8`).
  - Repeated-`rho` witness (`rho = 0^128` on `(pk_0, msg_0)`): the two
    valid-under-respective-tables signatures share byte-identical `iv_pre` and
    all `1,920` bytes of `c_1..c_{16}` (identical BAVC tree `(r, iv)`), while
    emitting distinct `c_mult`, `chall_3`, and `decom_I` whose opened challenge
    indices differ in **`17/17`** repetitions.
- **Item 3 (`H_3(x || k || mu || rho)` edit to `faest_impl.c`):** **`0/8`**
  deterministic signatures match unmodified `faest_128f` byte for byte
  (`8/8` `iv_pre` match independent Python `H_3(x || k || mu || 0^128)[16:32]`,
  vs. `8/8` matching `H_3(k || mu || 0^128)[16:32]` unmodified), while **`8/8`**
  still verify under unmodified `faest_128f_verify` and `crypto_sign_open`.
- **Item 4 (contiguous `pos_in_tree` edit to `bavc.c`):** a verifier using
  §2.2's contiguous leaf indexing rejects **`8/8`** unmodified `faest_128f`
  signatures (`0/8` accepted under both `faest_128f_verify` and
  `crypto_sign_open`), and `bavc_open` succeeds on **`0/200`** random
  challenges (vs. `134/200` unmodified) because contiguous power-of-2 leaf
  blocks force `|S| = 120 > T_open = 108` identically (`nDelta > T_open` holds
  across all `12/12` parameter sets).

## Classification and limits

Low / Confirmed / Design under
[classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), matching prior
specification-versus-code interoperability findings such as
[SDitH-5](/nist/reports/SDitH-5.html) and [QR-UOV-8](/nist/reports/QR-UOV-8.html). No
forgery or key-recovery attack is claimed against the submitted C and C++
packages, which ship precomputed `tables/tables_*.h` and
`vole_mult_tables.py` and are internally consistent across all twelve parameter
sets. Runtime witnesses were executed on `faest_128f`; the inspected source
templates (`faest_aes_128.c`, `faest_impl.c`, `bavc.c`, `faest.inc`) are
byte-identical across all twelve parameter sets.

## Remediation

- In Section 7.6 (p. 54), replace the `ZK.AddRoundKeyBytes` *"lifts this
  degree-1 VOLE commitment ... to a degree-7 commitment"* prose with an
  explicit reference to Fig. 7.1 `Add` (preserving the top coefficient `k_1 X^7`
  rather than calling `DegLift`).
- In Appendix B.3 and Remark B.1 (pp. 146–149), either normatively pin every
  `F_4`-tower polynomial `Q(x)`, quadratic place `Q_2`, isomorphism root `rho`,
  gate order, DP tie-breaker, and lexicographic convention, or designate the
  shipped table constants (or their cryptographic hashes) as the normative wire
  definition rather than claiming `(lambda, tau, w_grind)` alone fixes them.
- In Section 8.2 / Figure 8.2 (p. 65), write `H_3(k || mu || rho)` explicitly
  (distinguishing the `lambda`-bit key `k` from the encoded `(x || k)` secret
  key byte string of §8.1).
- In Section 2.2 (p. 7), update the overview's contiguous `i * N + j` leaf
  indexing description to match normative Fig. 5.2's interleaved layout (which
  is required for `|S| <= T_open`).

## Reproduction

```sh
python3 FAEST/reproduce_faest_14.py
```

Requires Python 3 (stdlib only), `gcc`, OpenSSL development headers
(`-lcrypto`), and `pdftotext`. Builds strictly inside a temporary directory and
leaves the submitted source tree untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-14
```
