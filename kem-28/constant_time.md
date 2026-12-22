# Constant-time review — kem-28 OAEP-NTRU

Scope: representative reference instance `Implementations/Reference_Implementation/OAEP-NTRU-648/KEM_AlgorithmInstance.c`; other levels, optimized copies and compiled machine code are not certified by this source review.

Secret-bearing values: private decapsulation key, recovered message/error state, rejection secret and shared secret. Public values: public key, ciphertext and encoded lengths. A decoder result is not automatically public merely because its ciphertext input is public.

- Source trace: `Implementations/Reference_Implementation/OAEP-NTRU-648/KEM_AlgorithmInstance.c:190` — The decapsulation accumulator incorporates private decryption/check results and is returned as `fail` at line 209. `fail` is an `int8_t` that ORs the 0/1 range and `poly_sotp_inv` results with `ct[i] ^ sigma[i]` over the tag bytes (line 202), so the return value is the bytewise OR of the tag difference, not a single validity bit; `memcpy(ss, …)` at line 205 copies the derived key before the return whatever `fail` is (kem-28-2).
- Branches, indexed accesses and division/remainder: this first pass classifies only the traced operand above. Public-seed rejection and fixed-divisor arithmetic are not treated as leaks; absence of other leaks has not been proved.

Assessment: No new side-channel report is promoted from this representative reference path. Lower-level decoding, sampling and compiler output remain open audit work.

Optimized update (`kem-28-7`): Dynamic taint and disassembly review of `Implementations/Optimized_Implementation/OAEP-NTRU-2592/asm/basemul_full.s` (`poly_basemul_asm`) confirmed four unrolled `vptest`/`jnz` branches (`ACCUM_OUT_OF_CENTER`) on secret polynomial coefficient ranges (`|coeff| > 14,256`), actively triggered on ~20% of blocks during every honest `kem_keygen` (from uncentered `finv` `c2` outputs of `asm/baseinv_full.s`) and during `kem_dec` (Valgrind Memcheck flags `108`/`216` errors at the four `jne` sites versus `0` on Optimized `648`/`1296`, Reference `2592`, and branchless-patched `2592` controls). Filed as Low finding `kem-28-7` in `report.md` (witness: `kem-28/reproduce_2592_basemul_branch.sh`).

Reproduction is source/dataflow inspection at the cited location. A remote timing claim needs repeated same-public-input tests with changed secret state and an independent public-value control.

