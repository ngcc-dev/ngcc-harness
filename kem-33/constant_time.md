# Constant-time review — kem-33 QUBE

Scope: initial source review covered representative reference instance `Implementations/Reference_Implementation/qube-256/src/ref/vector.c`; subsequent findings and compiled-code checks below extend coverage to the optimized x86 trees (`kem-33-1`, `kem-33-13`). Neither pass certifies the absence of other leaks across all functions, compilers or platforms.

Secret-bearing values: private decapsulation key, recovered message/error state, rejection secret and shared secret. Public values: public key, ciphertext and encoded lengths. A decoder result is not automatically public merely because its ciphertext input is public.

- Source trace: `Implementations/Reference_Implementation/qube-256/src/ref/vector.c:96` — The fixed-weight sampler called from `qube_pke_decrypt` repeats until enough distinct positions are drawn; its reject/duplicate branch at line 102 depends on the persistent secret seed.
- Branches, indexed accesses and division/remainder: this first pass classifies only the traced operand above. Public-seed rejection and fixed-divisor arithmetic are not treated as leaks; absence of other leaks has not been proved.

Assessment: Confirmed secret-seed-dependent loop (`kem-33-1`, Medium, covering both reference and optimized sets): `reproduce_ct_sampler.c` observes 254 versus 231 XOF draws for two seeds in the unmodified reference sampler. This does not prove full-key recovery.

Reproduction is source/dataflow inspection at the cited location. A remote timing claim needs repeated same-public-input tests with changed secret state and an independent public-value control.

Two further decapsulation paths were missed in the first pass. `src/common/kem.c:155-160` re-encrypts secret-key-recovered `m_prime`; `src/ref/qube.c:124-136` then rejection-samples encryption supports from coins derived from that message. The [Guo et al. rejection-sampling attack](https://eprint.iacr.org/2021/1485.pdf) motivates testing this path, but its HQC/BIKE key-recovery equations have not been transferred to QUBE. Separately (`kem-33-2`, Medium), `src/ref/qube.c:182-192` expands the private seed into `y_support` and multiplies by public ciphertext `u` through `src/ref/gf2x.c:14-25,44-63`; branch outcomes and output addresses depend directly on each private support position. This direct support trace is distinct from the seed-sampler draw count. A concrete observation channel and full support recovery remain to be demonstrated before calling it shared-secret extraction.

Optimized and compiled-code follow-up (2026-12-24):
- `kem-33-13` (Low / Confirmed): at the submitted `CMakeLists.txt` `-O3` AVX2 flags, GCC 15.2 compiles the optimized Reed-Muller `find_peaks` mask (`src/x86/qube-*/reed_muller.c:225–229`) into three conditional jumps on bits 4–6 of every decoded symbol across `qube-1`, `qube-3`, `qube-4` and `qube-5` (plus unbuilt `qube-6`, `qube-7` and `qube-8`; `-13/-11/-8` Callgrind instructions/block; confirmed standalone with and without `-flto` and inside full `crypto_kem_dec`). Reference `qube-128`, Clang 21.1.8 `-O3`, GCC `-O2` and a one-line compiler value barrier are clean (`kem-33/reproduce_rm_find_peaks_branch.sh`). No wall-clock timing channel or key recovery is shown.
