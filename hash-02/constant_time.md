# Constant-time audit — hash-02

Scope: archived reference implementation, fixed digest parameters and fixed message length. Message contents and intermediate state are secret; length-dependent block count is documented but not treated as a candidate-specific vulnerability. Alternate optimized implementations and microarchitectural measurements remain outside this pass.

Reference entry: `AXIS/Implementations/Reference_Implementation/AXIS-1024/CryptHash_AlgorithmInstance.c:6`.

`axis_core_hash_bits` selects a separate non-byte-aligned path (`axis_core.c:1698-1704`). Its nonlinear update reaches `axis_flip_bit`, whose condition depends on state/message bits (`axis_core.c:160,633-638`); GCC `-O2` retains conditional jumps in the generic path. Byte-aligned fast paths are bit-sliced during absorption and permutation (`axis_core.c:1592-1596`), but only AXIS-512 packs its digest branchlessly (`axis_write_digest512_seq32`). Finding: hash-02-2.

Measured on 2026-11-17 with the reference AXIS-512 and the submission's flags: for 501-bit messages the instruction count varies with the message, and an all-zero message runs about 12,900 cycles faster than random ones. `axis_write_digest_bit` (`axis_core.c:1152-1158`) also branches on each digest bit in this path. A 504-bit AXIS-512 control shows no dependence. With a measured channel hash-02-2 is rated Medium.

Extended on 2026-12-22: byte-aligned AXIS-768 and AXIS-1024 in all six reference and optimized trees still call the branching `axis_write_digest_bit` (`Ref:1152-1158`, branch `:1156`; `Opt:1412-1418`, branch `:1416`) via `axis_write_digest768_seq32` (`Ref:1383-1396`, `Opt:2097-2110`) and `axis_write_digest1024_seq32_scalar_order` (`Ref:1196-1202`, `Opt:1477-1483`). When the timing observer also sees the returned digest, this output branch adds no information; it is a secret-dependent leak when AXIS derives an unexposed output (such as an internal key, secret nonce, or KDF/PRF value), whereas the non-byte-aligned `axis_flip_bit` state branch leaks even when the digest is public. Under Valgrind Memcheck, byte-aligned inputs trigger conditional-jump taint (`cj=3` at AXIS-768, `cj=1`/`8` at AXIS-1024) across GCC `-O2`/`-O3`, Clang `-O2`/`-O3`, and optimized `portable`/`avx2`/`best` builds, Callgrind instruction counts obey exact digest-weight laws (`+8*HW(digest)` in reference AXIS-1024), and local `__rdtscp` timing shows measurable fixed-vs-random and `HW(digest)` dependence; all vanish on byte-aligned AXIS-512 and on branchless-patched controls. Finding: hash-02-2 (extended).

The optimized tree's byte-aligned path indexes 256-entry packing tables with message bytes when BMI2 is not used (`axis_pack_message64_reverse_block`), including the Makefile's portable and AVX2 targets. Finding: hash-02-5 (Low; no timing difference measured).

Status: measured issue (hash-02-2) and source-confirmed issue (hash-02-5). See the cited source lines; do not infer a full key-recovery or forgery attack from this result alone.

