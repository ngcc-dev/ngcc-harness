No: the only Critical finding is the Lead kem-22-5, which does not decide the answer; if it held, the combined centered-offset and t = 16 repair would remain below the 10% impact threshold.

Impact: none
Scope: none
With leads: No; ciphertext +32 bytes (1,680 -> 1,712 B, +1.90%), public key and polynomial-operation counts unchanged; Parameter set (large), specification and code
Assessed: 2026-12-31

## Attacks considered

- kem-22-5: Mithril-256 exact two-tail failures support reduced-margin key recovery and a conditional ~2^44.4 full-margin cost model (Design, Lead)

## Remediation

- **kem-22-5.** Lead; it does not decide the answer. The shipped `+126` decoder offset creates the exact modular failure window `512 <= (Delta + r + 124 mod 2048) < 1536`; `kem-22-6` also increases the wrapped-row variance. The required repair is therefore combined: use the centered `-126` offset from `kem-22-1` **and** raise Mithril-256 `epsilon_t` from 3 (`t = 8`) to 4 (`t = 16`) in the specification and implementations. Centered offset alone is modeled at `2^-220.17`, which does not meet Table 2's `2^-280` correctness bound. The combined repair is modeled at `2^-297.28`. Scope: `Parameter set (large), specification and code`. Ciphertext grows from `3 * 2 * 16 + 11 * 9 * 16 = 1,680` B to `4 * 2 * 16 + 11 * 9 * 16 = 1,712` B (`+32 / 1,680 = +1.90%`); the `1,648` B public key and polynomial-operation counts are unchanged. No runtime measurement is claimed.

## Evidence

- Baseline sizes and correctness target: `kem-22-spec.pdf` Table 2 and §4 serialization give Mithril-256 public key `64 + 11 * 9 * 16 = 1,648` B, ciphertext `3 * 2 * 16 + 11 * 9 * 16 = 1,680` B, and claimed DFR `2^-280`; `parameters.h` in `Implementations/Reference_Implementation/Mithril-256/` confirms the sizes.
- Live witness: `sh kem-22/reproduce_mithril256_linear_failure_lead.sh` verifies the exact two-tail decoder identity over 16,777,216 simplified cases per build and zero live mismatches in Reference, Optimized, and Additional trees. At reduced `marg = 450`, one genuine Reference key is recovered with `0 / 1,152` secret-coefficient errors; the run records 24,132 upper-tail and zero lower-tail positions, so lower-tail recovery is not claimed as live evidence.
- Model boundary and repair arithmetic: the same witness prints Gaussian decomposition values `-281.79`, `-220.17`, `-36.53`, and `-28.73`, and evaluates `dfr_log2(9, 2, 16, 3430.0, False) = -297.28` with ciphertext `1,680 -> 1,712` B. The full-margin `~2^44.45` attack cost remains conditional on hardcoded median/anchor inputs, unmeasured deterministic-LWR deep tails, and `T'^-2` extrapolation; it is not a demonstrated break.
