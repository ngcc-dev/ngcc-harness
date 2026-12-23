# FAEST-14 — Low: Specification underspecification and prose-vs-pseudocode mismatches break literal-spec interoperability and KAT reproducibility

Severity: Low
Status: Confirmed
Layer: Design
Affected: `FAEST-spec.pdf` (Section 2.1, Section 7.5.2 / Figure 7.12, Section 8.1/Section 8.2/Figure 8.2, Appendix B.3/B.8) and deterministic-signing `rho` handling across all 36 submitted directories (`Reference_Implementation` 12 dirs `faest_impl.c:181-183` and `faest_<set>.c:90,128-138`; `Additional_Implementations/{avx2,aarch64}` 24 dirs `faest.inc:61-62` and `faest.hpp:22`) for all twelve On-Ramp Round 3 FAEST and FAEST-EM parameter sets (live witnesses executed on `faest_128f` Reference and AVX2; submitted C/C++ packages ship precomputed `tables/tables_*.h` and `Reference_Implementation/table_generator/vole_mult_tables.py` and agree internally on `H_3` inputs)
Discovery: Moderate
Exploitation: Literal-specification interoperability failures (0/8 bidirectional cross-verification under an Appendix B.6-valid alternate CRT table; 0/8 verifier acceptance and 0/200 `bavc_open` acceptance under §2.1 contiguous BAVC leaf order), 8/8 QuickSilver zero-constraint invariant failures (`639/640` encryption constraints with non-zero top coefficient) under literal Fig. 7.12 `DegLift` prose, and 0/8 KAT signature byte matches under §8.1 `H_3(x || k || mu || rho)` encoding (while still verifying 8/8); signing the same `(pk, msg, rho)` under two distinct Appendix B.6-valid CRT tables opens the same BAVC tree under two distinct challenges (17/17 differing repetitions); separately, a deterministic-mode convention divergence (`rho = NULL, rho_len = 0` omits `rho` from `H_3` rather than absorbing Fig. 8.2's `0^lambda`, yielding `5,019`–`5,151 / 5,170` differing bytes across 8/8 `faest_128f` trials with distinct `iv_pre` and BAVC trees that still mutually verify 8/8 across Reference and AVX2, while official KAT paths always pass a random `lambda`-bit `rho` and passing an explicit `0^lambda` buffer matches Fig. 8.2) and inconsistent `(!rho && rho_len)` null-with-nonzero-length validation (unpacked Reference `faest_<set>_unpacked_sign_with_randomness` and AVX2/AArch64 `faest_sign` accept `(NULL, 16)` identically to `(NULL, 0)` 8/8, whereas packed `faest_<set>_sign_with_randomness` returns `-1`) carry no shown security or KAT consequence; no forgery or key recovery against the submitted packages
Remediation: Local
Credit: Anthropic crypto-notes (000006-faest, AMBIGUITIES.md) (Items 1–4); independent verification, Appendix B.6 basis check, Item 5 deterministic-rho and null-length validation analysis, and clean-checkout interoperability witnesses by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

## Inconsistencies

An independent from-specification implementation study in Anthropic
[crypto-notes](https://github.com/anthropics/crypto-notes) (`000006-faest`,
`AMBIGUITIES.md`) identified four points (Items 1–4) where `FAEST-spec.pdf`
contradicts itself or leaves normative choices underdetermined, directly
breaking literal-specification interoperability, QuickSilver constraint
invariants, or KAT byte reproducibility against the submitted C/C++
implementations. Our implementation audit records a fifth, minor
deterministic-mode convention and API-validation discrepancy (Item 5) across
all 36 submitted C/C++ directories—with no shown security or KAT consequence,
because official NIST KAT signing always supplies a random `lambda`-bit `rho`
and calling the signing API with an explicit `0^lambda` buffer reproduces
Figure 8.2's suggested deterministic output:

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
   encryption constraint `z = b - o` (`FAEST-spec.pdf` Fig. 7.17
   `ZK.EncCstrnts`, p. 60, line 19; appended in Fig. 7.18 p. 61 and checked in
   Fig. 7.19 p. 63), causing any spec-faithful prover that enforces `z = 0` to
   abort.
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
   - dynamic-programming tie-breakers among equal-cost formulas in
     `full_cost(7)` (for `256f` / `EM-256f`; degrees 6 and 8 take the
     `F_4`-tower path rather than `full_cost`/`short_cost`) and equal-cost
     place-portfolio ties in `crt_search` (unless constrained by Table B.1's
     `m_inf = 3`), and
   - integer-vs-tuple lexicographic ordering of irreducible coefficient vectors.

   In the submission, these choices are fixed only by the code of
   `vole_mult_tables.py:468-680` (`FAEST/submission/nist_submission_round3/Reference_Implementation/table_generator/vole_mult_tables.py#L468`)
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
   (`faest.inc:58-66` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L58`),
   identical across all 12 sets) hash `k` only (`owf_key` / `sk.sk`). Hashing
   `x || k` breaks KAT byte reproducibility (`0/8` byte matches on fixed-`rho`
   trials, and identically on randomized NIST KATs) even though emitted
   signatures still verify (`FAEST.Verify` never calls `H_3`).
4. **Overview §2.1 (p. 7) vs. normative Fig. 5.2 (p. 27) BAVC leaf order.**
   Section 2.1 (p. 7) describes partitioning the `L` BAVC tree leaves *"into
   `tau` consecutive blocks of size `N`, so that the `j`-th entry of the `i`-th
   committed vector is the leaf at index `i * N + j`."* By contrast, normative
   Figure 5.2 (`BAVC.PosInTree`, p. 27) and
   `bavc.c:103-112` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/bavc.c#L103`)
   interleave leaves across the `tau` repetitions
   (`L - 1 + tau * j + i` for `j < 2^(k-1)`). Normative Fig. 5.2 itself is
   unambiguous, and the overview contradiction is not merely cosmetic: placing
   each repetition in a contiguous `2^{d_i}` leaf block eliminates all
   cross-repetition path overlap in the GGM tree, forcing the opening size to
   equal `|S| = sum d_i = lambda - w_grind` identically on every challenge —
   strictly above `T_open` across all twelve parameter sets (`120 > 108` on
   `faest_128f`).
5. **Deterministic-mode `rho = NULL` convention divergence vs. §8.2 / Fig. 8.2 `rho := 0^lambda` note and inconsistent `(!rho && rho_len)` validation (p. 65 vs. all 36 directories; no shown security or KAT consequence).**
   Figure 8.2's opening line (physical p. 65, immediately above line 1) notes
   `rho <- {0, 1}^lambda // For deterministic signing, set rho := 0^lambda`,
   and §8.2 prose on p. 65 states that *"in fully deterministic signing
   scenarios, `rho` may simply be set to `0^lambda`"*, after which Figure 8.2
   line 2 computes `(r, iv_pre) := H_3(sk || mu || rho)` — absorbing `lambda`
   zero bits into `H_3`. Official NIST KAT signing is unaffected because
   `crypto_sign` always generates a random `lambda`-bit `rho` via `rand_bytes`
   (`faest_<set>.c:111-114` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L111`),
   `api.hpp:58-60` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/api.hpp#L58`)),
   and calling the lower-level signing API with an explicit `(0^lambda, lambda/8)`
   buffer reproduces Figure 8.2's `rho := 0^lambda` output. By contrast, every
   submitted implementation documents a null or zero-length `rho` pointer as a
   deterministic-signing shorthand that **omits** `rho` from `H_3` altogether
   (computing `H_3(k || mu)` instead of `H_3(k || mu || 0^lambda)`):
   - across all 12 `Reference_Implementation` directories,
     `faest_impl.c:181-183` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L181`)
     absorbs `rho` only inside `if (rho && rho_size) { H3_update(&h3_ctx, rho, rho_size); }`;
   - across all 24 `Additional_Implementations/{avx2,aarch64}` directories,
     `faest.hpp:22` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.hpp#L22`)
     explicitly states `random_seed can be set to null for deterministic signatures`,
     and
     `faest.inc:61-62` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L61`)
     executes `if (random_seed) hasher.update(random_seed, random_seed_len);`
     (noting in an inline comment `NB: spec assumes rho is always given and \lambda bit long`).

   An application using the C/C++ documented `(NULL, 0)` shorthand therefore
   produces different signatures from an implementation following Figure 8.2's
   `rho := 0^lambda` note (`0/8` byte matches and `5,019`–`5,151 / 5,170`
   differing bytes across `8/8` `faest_128f` trials; `5,134 / 5,170` on trial
   0); however, both signatures mutually verify (`8/8` across Reference and
   AVX2), and because both `r` and `iv_pre` differ (distinct BAVC trees, `8/8`
   differing `c_1..c_{16}`), emitting both causes no key recovery. In
   addition, input validation for a null `rho` with a nonzero length is
   inconsistent across entry points: in all 12 Reference directories,
   `faest_<set>.c:90` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L90`)
   (`faest_<set>_sign_with_randomness`) checks `(!rho && rho_len)` and rejects
   `(NULL, 16)` with `-1`, whereas
   `faest_<set>.c:128-138` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L128`)
   (`faest_<set>_unpacked_sign_with_randomness`, guard at `:129`) omits
   `(!rho && rho_len)`, silently returns `0` on `(NULL, 16)`, and outputs a
   signature byte-identical to `(NULL, 0)`. Likewise, across all 24
   AVX2/AArch64 directories, `faest_sign` (`faest.inc:61-62`) checks only
   `if (random_seed)` with no `!random_seed && random_seed_len` guard,
   silently returning `true` on `(nullptr, 16)` with output byte-identical to
   `(nullptr, 0)`. Neither the deterministic-mode convention divergence nor
   this `(NULL, 16)` validation mismatch has a shown security or official KAT
   consequence.

## Evidence

`FAEST/reproduce_faest_14.py` pins `FAEST-spec.pdf`, `Reference_Implementation`
(`faest_aes_128.c`, `tables/tables_128f.h`, `faest_impl.c`, `bavc.c`, and all
12 `faest_<set>.c`), `table_generator/vole_mult_tables.py`, and
`Additional_Implementations/{avx2,aarch64}` (`faest.inc` and `faest.hpp`
across all 24 directories), verifies every quoted specification passage via
`pdftotext`, runs complete Appendix B.6 verification, and compiles unmodified
`faest_128f` (Reference, plus AVX2 when C++23 `g++` and AVX2/AES-NI/PCLMUL
are available) alongside four single-file temporary variants in
`tempfile.TemporaryDirectory()`:

- **Unmodified control (`faest_128f`):** `8/8` deterministic (`rho = 0^128`)
  signatures verify under `faest_128f_verify` and `crypto_sign_open`, with
  `0/640` encryption constraints having non-zero `tmp[7]` and `134/200` random
  challenges passing `bavc_open`.
- **Item 1 (`DegLift` prose edit to `faest_aes_128.c`):** zeroing `k_deg[1]`
  in `out_deg[7]` per Fig. 7.3 `Signer.DegLift` produces non-zero `tmp[7]` on
  **`639/640`** encryption constraint bytes across **`8/8`** signatures (vs.
  `0/640` unmodified), causing `8/8` signing aborts in any spec-faithful prover
  that enforces Fig. 7.3's `z = 0` precondition or Fig. 7.17/7.18's `z_7 = 0`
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
  §2.1's contiguous leaf indexing rejects **`8/8`** unmodified `faest_128f`
  signatures (`0/8` accepted under both `faest_128f_verify` and
  `crypto_sign_open`), and `bavc_open` succeeds on **`0/200`** random
  challenges (vs. `134/200` unmodified) because contiguous power-of-2 leaf
  blocks force `|S| = 120 > T_open = 108` identically (`nDelta > T_open` holds
  across all `12/12` parameter sets).
- **Item 5 (unmodified `faest_128f` deterministic `rho` and `(!rho && rho_len)`
  witnesses across Reference and AVX2):**
  - **Reference `(NULL, 0)` vs. `(0^16, 16)`:** across `8/8` trials, both
    return `0` and pass `faest_128f_verify` (`8/8`) and `crypto_sign_open`
    (`8/8`), with explicit `(0^16, 16)` reproducing Fig. 8.2's
    `H_3(k || mu || 0^16)[16:32]` (`8/8`), whereas the `(NULL, 0)` shorthand
    matches `H_3(k || mu)[16:32]` (`8/8`), yielding **`0/8`** exact matches,
    **`5,019`–`5,151 / 5,170`** differing bytes (`5,134 / 5,170` on trial 0),
    **`8/8`** distinct `iv_pre`, and **`8/8`** distinct `c_1..c_{16}` BAVC
    correction vectors (`(rho_zero, 0)` also returns `0` and matches
    `(NULL, 0)` `8/8`; official `crypto_sign` KAT paths always pass a random
    `lambda`-bit `rho` at `faest_<set>.c:111-114` and `api.hpp:58-60`).
  - **Reference `(!rho && rho_len)` guard asymmetry:** across `8/8` trials,
    packed `faest_128f_sign_with_randomness(..., NULL, 16)` returns **`-1`**
    (`8/8`), whereas `faest_128f_unpacked_sign_with_randomness(..., NULL, 16)`
    returns **`0`** (`8/8`), emits signatures byte-identical to `(NULL, 0)`
    (`8/8`), and verifies (`0`) under both `faest_128f_verify` and
    `crypto_sign_open` (`8/8`).
  - **AVX2 live control (`faest::faest_sign<faest::v3::faest_128_f>`):**
    matches unmodified Reference bit-for-bit on both `(0^16, 16)` (`8/8`) and
    `(nullptr, 0)` (`8/8`), cross-verifies `8/8`, and accepts `(nullptr, 16)`
    returning `true` (`8/8`) with output byte-identical to `(nullptr, 0)`
    (`8/8`).

## Classification and limits

Low / Confirmed / Design under
[classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), matching prior
specification-versus-code interoperability findings such as
[SDitH-5](/nist/reports/SDitH-5.html) and [QR-UOV-8](/nist/reports/QR-UOV-8.html). The Low
rating rests on Items 1–4 (literal-specification interoperability, QuickSilver
zero-constraint invariant, and KAT-reproducibility mismatches); Item 5 is an
auxiliary deterministic-mode convention and null-length API-validation
discrepancy with no shown security or official KAT consequence. No
forgery or key-recovery attack is claimed against the submitted C and C++
packages, which ship precomputed `tables/tables_*.h` and
`vole_mult_tables.py` and agree internally across Reference, AVX2, and AArch64
on all twelve parameter sets. Runtime witnesses were executed on `faest_128f`
(unmodified Reference and AVX2); the inspected source files
(`faest_aes_128.c`, `faest_impl.c`, `faest_<set>.c`, `bavc.c`, `faest.inc`,
`faest.hpp`) are verified across all 12 Reference and 24 AVX2/AArch64
directories.

## Remediation

- In Section 7.5 (§7.5.2, p. 54), replace the `ZK.AddRoundKeyBytes` *"lifts
  this degree-1 VOLE commitment ... to a degree-7 commitment"* prose with an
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
- In Section 2.1 (p. 7), update the overview's contiguous `i * N + j` leaf
  indexing description to match normative Fig. 5.2's interleaved layout (which
  is required for `|S| <= T_open`).
- Align Section 8.2 / Figure 8.2 (p. 65) and all 36 code directories on a
  single deterministic-signing `H_3` convention (either absorb `0^lambda` when
  `rho == NULL` / `rho_len == 0` or document omitting `rho` alongside
  `rho := 0^lambda` in §8.2 / Fig. 8.2),
  add the `(!rho && rho_len)` guard to
  `faest_<set>_unpacked_sign_with_randomness` (`faest_<set>.c:129`, all 12
  Reference directories), and reject `!random_seed && random_seed_len` in
  AVX2/AArch64 `faest_sign` (`faest.inc:61`, all 24 directories).

## Reproduction

```sh
python3 FAEST/reproduce_faest_14.py
```

Requires Python 3 (stdlib only), `gcc`, OpenSSL development headers
(`-lcrypto`), and `pdftotext`; an optional C++23 `g++` on an x86-64 CPU with
AVX2, AES-NI, and PCLMUL additionally runs the live AVX2 `faest_128f` control.
Builds strictly inside a temporary directory and leaves the submitted source
tree untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-14
```
