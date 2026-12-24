# Constant-time review — kem-37 TriQ-KEM

Scope: initial source review covered representative reference instance `Implementations/Reference_Implementation/TriQ-KEM-128/src/ref/vector.c`; subsequent compiled-code checks below extend coverage to all four optimized trees (`kem-37-1`, `kem-37-9`). Neither pass certifies the absence of other leaks across all functions, compilers or platforms.

Secret-bearing values: private decapsulation key, recovered message/error state, rejection secret and shared secret. Public values: public key, ciphertext and encoded lengths. A decoder result is not automatically public merely because its ciphertext input is public.

- Source trace: `Implementations/Reference_Implementation/TriQ-KEM-128/src/ref/vector.c:69` — The fixed-weight sampler re-expands the secret PKE seed during every decapsulation; reject/duplicate loops and XOF fetches depend on that seed, as in TriQ-KEX.
- Branches, indexed accesses and division/remainder: this first pass classifies only the traced operand above. Public-seed rejection and fixed-divisor arithmetic are not treated as leaks; absence of other leaks has not been proved.

Assessment: Confirmed secret-seed-dependent work (`kem-37-1`, Medium): `reproduce_ct_sampler.c` observes one versus multiple XOF fetches for two seeds. This does not prove full-key recovery.

Reproduction is source/dataflow inspection at the cited location. A remote timing claim needs repeated same-public-input tests with changed secret state and an independent public-value control.

Decapsulation also re-encrypts the recovered message (`kem-37-2`, Medium / Lead): `src/common/kem.c:192-200` derives `theta_prime` from secret-key-recovered `m_prime`, then `src/ref/triq_pke.c:113-115` calls secret-derived bounded-density and fixed-weight samplers (`src/ref/vector.c:244-253`). This is distinct from re-expanding the persistent private seed. The [Guo et al. HQC/BIKE mechanism](https://eprint.iacr.org/2021/1485.pdf) makes it a key-recovery lead, but no TriQ-specific oracle or extraction has been shown.

Optimized and compiled-code follow-up (2026-12-24):
- `kem-37-1` (Medium / Confirmed, extended): all four `Optimized_Implementation/TriQ-KEM-{128,256,384,512}` trees run the same variable-work support re-expansion (`src/common/kem.c:192` → `src/opt/triq_pke.c:218` → `src/opt/parsing.c:19–22` → `src/opt/vector.c:70–101,188–192`), confirmed by Valgrind memcheck at the §VI-B `-O3` AVX2 flags under GCC 15.2 and Clang 21.1.8 (`kem-37/reproduce_opt_support_sampler.sh`).
- `kem-37-9` (Low / Confirmed): at the submitted `-O3` AVX2 flags, GCC 15.2 compiles the optimized Reed-Muller `find_peaks` mask (`src/opt/reed_muller.c:186–190`) into three conditional jumps on bits 4–6 of every decoded symbol across all four optimized trees (`-13/-11/-8` Callgrind instructions/block at 128; `-10/-7/-5` at 256/384/512; confirmed standalone and inside `kem_dec`). Reference builds, Clang 21.1.8 `-O3`, GCC `-O2` and a one-line compiler value barrier are clean (`kem-37/reproduce_rm_find_peaks_branch.sh`). No wall-clock timing channel or key recovery is shown.
