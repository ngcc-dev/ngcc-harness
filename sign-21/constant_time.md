# Constant-time review — 21 ReSolveD-alpha

Scope: reference implementation, representative instance only: `Implementations/Reference_Implementation/ReSolveD-alpha-384f/SIG_AlgorithmInstance.c`. Other instances and optimized implementations have not been proven source-equivalent. This is a source-level triage, not a constant-time certification.

Secret: witness/secret key and per-proof random tapes until revealed. Public: verification key, message, Fiat–Shamir challenge and opened transcript.

- Branch/loop trace: `Implementations/Reference_Implementation/ReSolveD-alpha-384f/SIG_AlgorithmInstance.c:75` — The wrapper checks the secret-key length, which is public. Secret-witness operations in the deeper ReSolveD code need a separate taint trace.
- Table lookups and division/remainder: this source triage does not certify their absence or constant-time compilation. Only the explicitly traced operands above are classified. Public lengths, fixed parameters and verifier checks are not findings.

Assessment: Valgrind taint runs with the secret seed marked found the optimized noise sampler's table lookup and both trees' noise-bit stores, filed as `sign-21-7` (Low), and the reference AES and Rijndael-256 S-box table, filed as `sign-21-8` (Low). A compiler/architecture-specific timing and cache test is still needed before claiming constant-time behavior or exploitable leakage.

Recheck the cited source line and its caller before reusing this result. A timing claim requires controlled same-public-input tests with changed secret state and a public-value control.
