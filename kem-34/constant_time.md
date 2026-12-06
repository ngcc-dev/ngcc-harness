# Constant-time review — kem-34 Rudraksh2

Scope: representative reference instance `Implementations/Reference_Implementation/lwekem256/indcpa.c`; other levels, optimized copies and compiled machine code are not certified by this source review.

Secret-bearing values: private decapsulation key, recovered message/error state, rejection secret and shared secret. Public values: public key, ciphertext and encoded lengths. A decoder result is not automatically public merely because its ciphertext input is public.

- Source trace: `Implementations/Reference_Implementation/lwekem256/indcpa.c:147` — `rej_uniform` branches on XOF words while expanding the public matrix seed. The value is public-derived, not a secret-key side channel.
- Branches, indexed accesses and division/remainder: this first pass classifies only the traced operand above. Public-seed rejection and fixed-divisor arithmetic are not treated as leaks; absence of other leaks has not been proved.

Assessment: No side-channel report is promoted from this representative source path. Compiled code was checked on 2026-12-06 for the decapsulation selections only (below); lower-level decoding, sampling and the rest of the compiler output remain open audit work.

Reproduction is source/dataflow inspection at the cited location. A remote timing claim needs repeated same-public-input tests with changed secret state and an independent public-value control.

Compiled-code check (2026-12-06): `kem_dec` selects the rejection key with the masked `cmov(kr, kr + KEM_SYMBYTES, KEM_SYMBYTES, fail)` (`KEM_lwekem128.c:132`; `verify.c:41-48`). The submitted `CMakeLists.txt` builds the optimized tree in Release mode with interprocedural optimisation, which CMake passes to Clang as `-flto=thin`; Clang 21.1.8 then branches on `fail` before the 16-byte rejection-key copy (`verify.c:24`). GCC with the same CMake file and the reference build at `-O2` stay branch-free. This is filed as kem-34-9 (Low). The masked Minal codeword selection (`minal.c:66`, `:70`) becomes a branch only with full `-flto`, which no submitted build uses, and is not filed. No timing measurement has been made.
