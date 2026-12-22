# Constant-time review — kem-21 MAMBA-Viper

Scope: representative reference instance `Implementations/Reference_Implementation/MAMBA-Viper-128/kem.c`; other levels, optimized copies and compiled machine code are not certified by this source review.

Secret-bearing values: private decapsulation key, recovered message/error state, rejection secret and shared secret. Public values: public key, ciphertext and encoded lengths. A decoder result is not automatically public merely because its ciphertext input is public.

- Source trace: `Implementations/Reference_Implementation/MAMBA-Viper-128/kem.c:55` — Decapsulation passes the secret key and public ciphertext to `viper_pke_dec`, then uses a mask-based `cmov` at line 62 for implicit rejection. No secret branch is established by the cited wrapper. The `API_PKC/Native_Implementation` copies of `kem.c` instead select with `ok ? kr : z` inside a `memcpy` at line 61; this defect has been dynamically confirmed via multi-compiler disassembly and Valgrind Memcheck and promoted to `kem-21-7` in `report.md`.
- Branches, indexed accesses and division/remainder: this first pass classifies only the traced operand above. Public-seed rejection and fixed-divisor arithmetic are not treated as leaks; absence of other leaks has not been proved. `viper_pke_dec` and `viper_reencrypt_check` call the E8 codec in `viper_e8.c`, where `e8_unrank` (lines 55-69), `e8_rank` (lines 72-89) and `d8_candidate` (lines 141-156) loop and branch on the message label, the decoded residues and the rounding parity, and index `e8_count_cache` by running sums of those values; gcc 15.2.0 with the Makefile's `-O2 -std=c99` keeps conditional jumps at `viper_e8.c:60`, `:78` and `:141`. At Viper-128 (η=2) `viper_sample_secret` reads `cbd2_lut` at an index taken from the secret seed expansion (`viper.c:429-430`).

Assessment: The representative `Implementations/` `cmov` path remains clean (confirmed under Valgrind Memcheck, including `-O3 -flto`), while the `API_PKC/Native_Implementation` `kem.c:61` `ok ? kr : z` defect has been dynamically confirmed and promoted to `kem-21-7` in `report.md`. Lower-level decoding, sampling and remaining compiler output remain open audit work.

Reproduction is source/dataflow inspection at the cited location. A remote timing claim needs repeated same-public-input tests with changed secret state and an independent public-value control.

