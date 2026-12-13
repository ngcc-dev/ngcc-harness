No: the costed repair of kex-09-11 is a stated limit of 2^64 sessions per static key, which changes no key, message or operation of TriQ-KEX-128, -256, -384 or -512.

Impact: none
Scope: Single line (small), specification
Assessed: 2026-12-12

## Attacks considered

- kex-09-11: Same-key multi-instance decoding of the static TriQ-KEM ciphertexts puts all TriQ-KEX sets below target (Design, Confirmed)

## Remediation

- **kex-09-11.** Root cause: every session encapsulates once to each party's static TriQ-KEM key (CT_A under ek_B in M1, CT_B under ek_A in M2; §III-E and §III-F, physical pp. 7–8), and every such ciphertext gives n rotated targets u = r1 + h·r2 for one [2n, n] decoding search. The finding's estimate falls below target only after 2^73 (TriQ-KEX-128), 2^77 (TriQ-KEX-256, -384) and 2^78 (TriQ-KEX-512) honest sessions under one static key. The costed repair is a stated limit of 2^64 sessions per static key, which bounds the honest ciphertexts under that key to 2^64 whichever role the party takes; the finding's Fix proposes a per-key limit below the first crossing. All eight `parameters.h` files equal the TriQ-KEM files of the same tree, so the finding's estimator gives at that limit the same 2^130.500, 2^260.775, 2^389.227 and 2^517.231 as for TriQ-KEM, all at or above target. The limit is on honest sessions: use with static keys, the CK+ notion of Theorem V.1 (physical p. 11) and the FSXY construction are kept, and attacker-generated encapsulations supply no unknown decoding targets. The ephemeral key and CT_T are used once and are not affected. Scope: Single line, specification. Impact: none. Alternative without a limit, as costed for TriQ-KEM at 2^80 ciphertexts per key: the smallest weights wr that reach the targets at unchanged n are 69, 133, 197 and 261 (from 67, 132, 196 and 260), and if n grows in proportion to the error products with the stated shape kept, the TriQ-KEM encapsulation key grows about 6%, 1.5%, 1.0% and 0.8% and the ciphertext about half as much (judgment). TriQ-KEX carries the same objects: its static public key is the TriQ-KEM encapsulation key, M1 holds one ciphertext and one ephemeral key, and M2 two ciphertexts (§IV-B, physical p. 10), so at TriQ-KEX-128 the static public key would grow about 5.9%, M1 about 4.0% and M2 about 3.0% (judgment). These values are costing aids, not proposed parameters. Not checked: the estimator was not re-run for TriQ-KEX, because the instance is the TriQ-KEM one; the failure bounds of Table 4 (physical p. 12) at the alternative's parameters; and the work of the alternative.

## Evidence

- Baseline: Table 2 (physical p. 10) gives |ek_KEM| = 2054 / 6328 / 12255 / 19768 and |c_KEM| = 4086 / 12472 / 24335 / 39320 bytes, and Table 3 the public keys (equal to |ek_KEM|), M1 = 6148 / 18808 / 36598 / 59096 and M2 = 8180 / 24952 / 48678 / 78648 bytes. Control from §IV-B: |M1| = 4 + 4 + |c_KEM| + |ek_KEM| = 8 + 4086 + 2054 = 6148 and |M2| = 8 + 2 · 4086 = 8180 at TriQ-KEX-128; 8 + 39320 + 19768 = 59096 and 8 + 78640 = 78648 at TriQ-KEX-512. The limit changes none of these values.
- Parameters: Table 1 (physical p. 10) gives n = 16301 / 50363 / 97651 / 157627 and wr = 67 / 132 / 196 / 260, as in TriQ-KEM; the finding reports all eight `parameters.h` files byte-identical to TriQ-KEM's (`cmp`).
- Estimator figures: those of the TriQ-KEM costing, from the pinned `dsDOOM` loaded by `security/reproduce_code_multi_instance.py` with length 2n, dimension n, weight 2wr and n·2^64 targets: 2^130.500 (memory 2^91.993), 2^260.775 (2^95.243), 2^389.227 (2^97.152) and 2^517.231 (2^98.533); at 2^80 targets per key, 2^125.247, 2^254.586, 2^382.493 and 2^510.565.
- Alternative at TriQ-KEX-128: n about 17,277 gives |ek| = 16 + 2160 = 2176 (+5.9%) and |c| = 2160 + 2016 + 32 = 4208 (+3.0%), so M1 = 8 + 4208 + 2176 = 6392 (+4.0%) and M2 = 8 + 2 · 4208 = 8424 (+3.0%).
- Source: static encapsulations at `KEX_AlgorithmInstance.c:365, 408` (TriQ-KEX-128), with the static keys from `kex_init_a` and `kex_init_b` (`:320, 336`); ciphertext randomness `src/ref/triq_pke.c:96–102`.
