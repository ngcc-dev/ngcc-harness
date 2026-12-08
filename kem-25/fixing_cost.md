No: the repair of kem-25-8, a Probable finding, adds one Barrett reduction to each 4-coefficient Karatsuba product of the NEV-D3 multiplication, which raises that multiplication's modular reductions by 7.7% and the KEM operations by less.

Impact: key generation, encapsulation and decapsulation +0% to +7.7% at NEV-D3 (judgment)
Scope: Single line (small), code
Assessed: 2026-12-08

## Attacks considered

- kem-25-8: NEV-D3 multiplication wraps unreduced 16-bit sums, and rejected honest ciphertexts give the secret key (Implementation, Probable)

## Remediation

- **kem-25-8.** The root cause is that block 3 of every 4-coefficient Karatsuba product leaves `mont_mul4` as an unreduced nine-term sum of Montgomery products, so that the block-7 argument of `mont_mul8` and the block-3/11 sums that `poly_mont_mul` forms from these blocks in `int16_t` can wrap. The costed repair Barrett-reduces block 3 before it is stored. Each Montgomery product is below q in absolute value, so the nine-term sum fits in `int16_t` and the existing 16-bit `barrett_reduce` applies. Scope: Single line, code: one statement in `mont_mul4` and one in `mont_double_mul4`, at reference `poly.c:302,347` and AVX2 `poly.c:317,446`, where the vector form is the five-instruction Barrett sequence the AVX2 file already uses (`:2077–2081`). The specification multiplies in the NTT domain without fixing a reduction schedule and stays as it is. Impact: per 128-lane `poly_mont_mul`, +1,152 Barrett reductions against 12,288 Montgomery and 2,688 Barrett reductions, +7.7% of its reductions; its multiplications and additions do not change. The fix proposed in #150 Barrett-reduces blocks 3 and 11 in `mont_mul8` and `mont_double_mul8` after block 7 has been formed from them. It adds 768 reductions (+5.1%), but the block-7 argument still sums three unreduced nine-term blocks and can wrap, so it is not the costed repair. Not checked: the AArch64 and NEON trees beyond their shared `poly.c`.

## Evidence

- Baseline sizes, Table 2 (physical p. 22): NEV-D3 public key 3,072 bytes and ciphertext 3,072 bytes, unchanged by the repair. Control: `POLY_BYTES` 3072 (`params.h:115`), which the uncompressed sets use for both (`:200`, `:202`).
- Baseline work, reference `poly.c`: for `PARAM_N/NTT_DIM == 16` with `NTT_DIM` 128 (`params.h:108–109`), `poly_mont_mul` (`:951–982`) calls `mont_mul8` three times and twists 15 blocks with one Montgomery reduction per lane (`:975–976`). Each `mont_mul8` (`:353–374`) calls `mont_mul4` three times and makes seven Barrett reductions per lane (`:367`, and two at `:370–371` for each of three blocks). Each `mont_mul4` (`:263–306`) makes nine Montgomery reductions per lane.
- Calculation: Montgomery reductions 128 × (3 × 3 × 9 + 15) = 12,288; Barrett reductions 128 × 3 × 7 = 2,688; added Barrett reductions 128 × 3 × 3 = 1,152; 1,152 / (12,288 + 2,688) = 7.7%. The proposal of #150 adds 128 × 3 × 2 = 768, or 5.1%.
- Calls per operation (`owpke.c`): key generation one product (`:118`) and an inversion and invertibility test whose `mont_mul8` and `mont_square8` calls also reach the repaired routines (`poly.c:983–1043`, `:996–997`, `:1019–1020`, `:1057–1058`; `mont_square8` calls `mont_double_mul4` at `:458`); encapsulation one product (`:142`); decapsulation one product (`:164`) and the re-encryption's one. Each also runs forward and inverse NTTs, sampling and SHA-3, which the repair does not change.
