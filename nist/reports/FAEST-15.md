# FAEST-15 — Informational: Verifiers accept non-minimal grinding counters, so a deterministic second-counter signature exposes the signing key

Severity: Informational
Status: Confirmed
Layer: Design
Affected: Specification Figures 8.2–8.3 (pp. 65, 67) and all twelve parameter sets across Reference_Implementation (`faest_impl.c`) and Additional_Implementations/{avx2,aarch64} (`vector_com.inc`, `faest.inc`); live end-to-end key-recovery witnesses executed on `faest_128f` and `faest_em_128f`
Discovery: Moderate
Exploitation: Signer-side second-counter witness on `faest_128f` and `faest_em_128f`: emitting a second deterministic signature (`rho = 0`) with the second admissible grinding counter `ctr_2 > ctr_1` yields two distinct valid signatures accepted by unmodified `faest_<set>_verify` and `crypto_sign_open` with identical `iv_pre` and commitment prefix, enabling public key recovery (`17 / 17` repetitions) and fresh-message forgery with zero `sk` access; a fresh nonzero `rho_2` control yields distinct `iv_pre`, `0` compatible openings, `0` recovered keys, and no forgery; honest sequential signers always emit `ctr_1`
Remediation: Local
Credit: Anthropic crypto-notes (000006-faest); independent verification and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22

## Defect

In the On-Ramp Round 3 FAEST specification ([`FAEST-spec.pdf`](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/FAEST_specifications.pdf),
Section 8.2, Figure 8.2, p. 65), `FAEST.Sign` specifies an optional
deterministic mode (`rho := 0^lambda`) and searches for a grinding counter in
ascending order (`ctr = 0, 1, ...`) until `chall_3 = H_2^3(chall_2 || a_0 ||
... || a_{d_zk-1} || ctr)` has `w_grind` trailing zero bits and `BAVC.Open`
succeeds within `T_open` tree nodes. All shipped signers follow this ascending
scan and return the **least** admissible counter `ctr_1`:

- **Reference implementation (all 12 parameter sets):** `faest_sign`
  (`faest_impl.c:463-486` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L463`))
  increments `ctr` from `0` and breaks on the first counter passing
  `check_challenge_3`, `decode_all_chall_3`, and `bavc_open`.
- **AVX2 and AArch64 implementations (all 24 directories):** the vectorized
  grinding loop in
  `vector_com.inc:1008-1063` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vector_com.inc#L1008`)
  evaluates counters in ascending batches of four (`1012-1026`), scans lanes
  `i = 0..3` in ascending order (`1028-1062`), and returns the first admissible
  counter `*counter_out = counter - 4 + i`.

However, the normative verification algorithm `FAEST.Verify` (Figure 8.3,
p. 67) and both shipped C/C++ verifiers
(`faest_impl.c:496-577` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L496`)
and
`faest.inc:234-404` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L234`))
accept **any** admissible counter `ctr`. They hash the counter supplied in the
signature once and check `chall'_3 == chall_3`, without verifying that no
smaller counter `ctr' < ctr` was admissible (enforcing minimality would force
every verifier to repeat the signer's grinding search).

This creates a sharp operational footgun for deterministic signing (or any
repeated-`rho` signing), as reported in
[Anthropic crypto-notes (`000006-faest`)](https://github.com/anthropics/crypto-notes):
if a deterministic signer ever emits two valid signatures `sig_1` and `sig_2`
on the same `(pk, msg)` using two distinct admissible counters `ctr_1 != ctr_2`
— for example, via a multi-threaded parallel grinding implementation that
returns whichever worker thread finishes first rather than the minimum
admissible counter, or a transient fault skipping `ctr_1` — then:

1. Both signatures derive the identical `(r, iv_pre) = H_3(k || mu || rho)` and
   `iv = H_4(iv_pre || mu)`, hence the identical BAVC commitment tree `com`,
   VOLE corrections `(c_1, ..., c_{tau-1}, c_mult)`, VOLE consistency hash
   `u_tilde`, masked extended witness `d = w XOR u`, and QuickSilver proof
   `(a_1, ..., a_6)`.
2. Both `sig_1` and `sig_2` verify under unmodified `FAEST.Verify` and
   `crypto_sign_open`, but open the same BAVC tree at two distinct challenges
   `chall_3^(1) != chall_3^(2)`.
3. In every repetition `i in {0 .. tau - 1}` where the decoded leaf indices
   differ (`Delta_i^(1) != Delta_i^(2)`), `sig_2`'s BAVC opening reveals the
   exact leaf seed that `sig_1` kept hidden (and vice versa). With all `N_i`
   leaves of repetition `i` known, any public observer holding only
   `(pk, msg, sig_1, sig_2)` evaluates `ConvertToVOLE` on repetition `i`, XORs
   `c_{i-1}` when `i > 0` to reconstruct the VOLE mask `u`, computes
   `k = (d XOR u)[0..lambda/8)`, and confirms `OWF(k, x) == y` publicly.

## Evidence

`FAEST/reproduce_faest_15.py` pins the SHA-256 digests of `FAEST-spec.pdf`,
`faest_impl.c`, `bavc.c`, and `vole.c` across all 12 `Reference_Implementation`
directories, and `vector_com.inc` and `faest.inc` across all 24
`Additional_Implementations/{avx2,aarch64}` directories; verifies the Figure
8.2 and Figure 8.3 anchors in `FAEST-spec.pdf` via `pdftotext`; confirms that
all 12 reference and 24 AVX2/AArch64 signers scan counters ascending while
verifiers check `ctr` only once; and runs strictly process-isolated end-to-end
witnesses on `faest_128f` and `faest_em_128f` in a temporary directory
(building unmodified sources with submitted `Makefile` flags `-O3 -std=gnu11
-march=native -DNDEBUG -DHAVE_OPENSSL` for `sig_1`, verification, public key
recovery, and forgery, plus a separate temporary 2-line second-counter copy of
`faest_impl.c` that skips only the first admissible counter `ctr_1` to emit
`sig_2`, deleting the secret key bundle before invoking the attacker process):

| Parameter set | `ctr_1` (unmodified) | `ctr_2` (det., `rho = 0`) | Both pass unmodified `verify` & `open` | Identical `iv_pre` & prefix before `decom_I` | Shared-leaf clashes | Compatible hidden leaves & exact `k` recoveries | Fresh-message forgery (`verify` / `open`) | Fresh-`rho` control (`ctr_2_fresh`, `iv_pre` eq, hidden leaves, recoveries) |
|---|---:|---:|---|---|---:|---|---|---|
| `faest_128f` | `152` | `534` | yes (`0` / `0`) | yes | `0` | `17 / 17` (all identical, exact `k`) | `0` / `0` | `575`, `iv_pre` distinct, `0` / `0` |
| `faest_em_128f` | `530` | `551` | yes (`0` / `0`) | yes | `0` | `17 / 17` (all identical, exact `k`) | `0` / `0` | `755`, `iv_pre` distinct, `0` / `0` |

- **Honest determinism control (both sets):** calling unmodified
  `faest_<set>_sign_with_randomness(..., NULL, 0)` twice on the same `(sk, msg)`
  outputs byte-identical signatures (`ctr_1 = 152` for `faest_128f`, `ctr_1 =
  530` for `faest_em_128f`).
- **Process-isolated key recovery and forgery (both sets):** the attacker
  binary receives only `(pk, msg, sig_1, sig_2_det, sig_2_fresh)` and never
  reads `sk`. From `(pk, msg, sig_1, sig_2_det)`, it reconstructs the exact
  16-byte signing key `k` across all `17 / 17` repetitions (`0` leaf clashes),
  signs a fresh message using only `(pk, k)` via unmodified
  `faest_<set>_sign`, and passes both unmodified `faest_<set>_verify == 0` and
  `crypto_sign_open == 0`.
- **Fresh-`rho` control (both sets):** signing `sig_2_fresh` with a fresh
  nonzero 16-byte `rho_2` still verifies under unmodified `verify` (`0`) and
  `crypto_sign_open` (`0`), but yields distinct `iv_pre`, distinct `com`, `0`
  compatible tree openings, `0` recovered keys, and no forgery.

## Classification and limits

Informational / Confirmed / Design. Under the project classification policy
([classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md)), a behavior that
requires inputs an honest party following the specification and shipped code
never produces stays `Informational`, matching the [MQOM-11](/nist/reports/MQOM-11.html)
precedent:

- **Honest sequential signers never emit `ctr_2`:** Figure 8.2 and all 36
  shipped C/C++ implementation directories (`Reference_Implementation` and
  `Additional_Implementations/{avx2,aarch64}`) deterministically select the
  least admissible counter `ctr_1`, and the default NIST `crypto_sign` /
  `faest_<set>_sign` APIs additionally sample a fresh `lambda`-bit `rho` on
  every call (which blocks key recovery even if a non-minimal counter is
  chosen).
- **Third parties cannot construct `sig_2`:** producing a second valid opening
  of the committed BAVC tree at `ctr_2 != ctr_1` requires the secret root seed
  `r` / key `k`; an external adversary doing so from `sig_1` alone would break
  EUF-CMA/SUF-CMA.
- **Distinct from [FAEST-1](/nist/reports/FAEST-1.html) (`Low`):** `FAEST-1` is triggered by
  honest sequential deterministic signing across a short/fast profile pair
  because `H_3` omits a parameter-set identifier. Here, normal sequential
  deterministic signing on a single parameter set always emits `ctr_1`; the
  exposure occurs only if an implementation non-deterministically selects a
  non-minimal grinding counter (such as an uncoordinated multi-threaded
  grinding race) or suffers a counter-skipping fault while reusing `rho`.
- **Scope:** live witnesses were executed on `faest_128f` and `faest_em_128f`;
  the remaining 10 parameter sets share the identical specification and C/C++
  grinding and verification structure.

## Remediation

Document explicitly in specification Section 8.2 (p. 65) that any deterministic
(`rho = 0^lambda`) or repeated-`rho` signer **must** emit the unique least
admissible grinding counter `ctr_1` — in particular, any parallelized grinding
implementation must coordinate across threads to return the minimum admissible
counter rather than the first thread to finish — and recommend hedged signing
with fresh per-signature randomness `rho` (as already used by default in
`faest_<set>_sign` and `crypto_sign`) so separate signing attempts never reuse
a BAVC tree.

## Reproduction

Requires Python 3, `gcc`, OpenSSL `libcrypto` development headers, and
`pdftotext`. Builds strictly in a temporary directory and leaves `submission/`
untouched.

```sh
python3 FAEST/reproduce_faest_15.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-15
```
