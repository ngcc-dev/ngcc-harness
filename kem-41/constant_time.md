# Constant-time review — kem-41 ZEN

Scope: representative reference instance `Implementations/Reference_Implementation/ZEN_128/KEM_AlgorithmInstance.c`; other levels, optimized copies and compiled machine code are not certified by this source review.

Secret-bearing values: private decapsulation key, recovered message/error state, rejection secret and shared secret. Public values: public key, ciphertext and encoded lengths. A decoder result is not automatically public merely because its ciphertext input is public.

- Source trace: `Implementations/Reference_Implementation/ZEN_128/KEM_AlgorithmInstance.c:154` — The wrapper decrypts to a private message, then performs fixed-length ciphertext comparison and shared-key masking. No secret branch is established by this line.
- Branches, indexed accesses and division/remainder: this first pass classifies only the traced operand above. Public-seed rejection and fixed-divisor arithmetic are not treated as leaks; absence of other leaks has not been proved.

Assessment: `pke_dec` computes the SimpleDecoding comparison with masks but uses its result to select the address of the store `t2[idx]` (`pke.c:184-186`); this is filed as kem-41-3. Key generation indexes the table `qinv[det]` with a value derived from the secret `f` (`ntt.c:341`, reached from `pke.c:48`). The wrapper's ciphertext comparison and key selection are masked in the source; the compiled key selection is discussed below. Sampling and compiler output remain open audit work.

Reproduction is source/dataflow inspection at the cited location. A remote timing claim needs repeated same-public-input tests with changed secret state and an independent public-value control.

Compiled-code check (2026-12-06): the key selection `ss[i] = (ssp[i] & (-mask)) | (kr[i] & (~(-mask)))` (`KEM_AlgorithmInstance.c:174` in reference ZEN_128, `:165` in x86AVX2 ZEN_128) is compiled by Clang 21.1.8 into a `cmov` of the source pointer followed by a load from it, in all three x86AVX2 builds at the Makefile flags and in reference ZEN_256 and ZEN_512 at `-O2`. The address read therefore depends on the FO validity bit. GCC builds and reference ZEN_128 keep the masked form. This is filed as kem-41-9 (Low). The ARMv8 trees were not checked, and no timing or cache measurement has been made.
