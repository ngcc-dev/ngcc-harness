# Constant-time audit — hash-27

Scope: archived reference implementation, fixed digest parameters and fixed message length. Message contents and intermediate state are secret; length-dependent block count is documented but not treated as a candidate-specific vulnerability. Alternate optimized implementations and microarchitectural measurements remain outside this pass.

Reference entry: `Vedak/Implementations/Reference_Implementation/Vedak-1024/CryptHash_AlgorithmInstance.c:310`.

`apply_S` reads the 256-byte `S_BOX_8` at eight state-derived byte indices per word (`CryptHash_AlgorithmInstance.c:57,167-180` in Vedak-512; `:165-178` in Vedak-768/1024), giving cache-line-dependent addresses (finding: hash-27-1, Low).

Separately, `set_bit_msb_first` has an `if (bit)` on every input bit (`:160-165,275-277` in Vedak-512; `:158-163,273-275` in Vedak-768/1024), and the archive ships no Makefiles. While GCC `-O2` and `-Os` compile that path to `cmovne` (`cj=0`), GCC `-O0`/`-O1`/`-O3` and Clang `-O0`..`-O3` retain a conditional jump (`bt; jae`, `cj=1` under Valgrind Memcheck). Under Callgrind, `-O3` builds show an exact `-1` instruction per message 1-bit slope on 4,096-bit messages, and local `__rdtscp` timing shows large message-dependent differences (~253k–284k cycles all-zero vs random on 4,096-byte messages) that vanish (`|t| < 2.3`) in branchless-patched controls keeping `S_BOX_8` intact and in the Optimized AVX2 tree. Finding: hash-27-4 (Medium, measured).

Status: measured issue (hash-27-4) and source-confirmed issue (hash-27-1). See the cited source lines; do not infer a full key-recovery or forgery attack from this result alone.
