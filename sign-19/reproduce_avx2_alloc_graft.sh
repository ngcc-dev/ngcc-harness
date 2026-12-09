#!/bin/sh
# sign-19-11: one failed 32-byte allocation in pseudoXOFx4_avx2_aligned makes the
# AVX2 SM3 signer emit a valid signature in which the top GWOTS key signs a
# non-canonical root; with one honest signature this gives a grafting forgery.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2

A="sign-19/Implementations and Test_Vectors/Implementations/Optimized_Implementation/avx2/Phoenix-SM3-128f-avx2"
CC=${CC:-gcc}
grep -q avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP sign-19-11: no AVX2 CPU"; exit 77; }
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP sign-19-11: $CC not found"; exit 77; }

grep -qF 'output_buf[i] = (unsigned char *)malloc(total_blocks_needed * 32);' "$A/pseudoXOF_avx2.c" &&
grep -qF 'for (int j = 0; j < i; j++) free(output_buf[j]);' "$A/pseudoXOF_avx2.c" &&
grep -qF 'pseudoXOFx4_avx2_aligned(' "$A/thash_sm3_simplex4.c" &&
grep -qF 'treehashx4(root, auth_path, ctx,' "$A/merkle.c" &&
grep -qF 'uint32_t gwots_counter = get_gwots_counter(sig);' "$A/sign.c" || {
    echo "NOT CONFIRMED sign-19-11: cited lines changed in $A"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# Submitted AVX2 Makefile flags; sign.c and gwots.c are included by the witness.
set --
for f in address.c auxfunc.c counter.c hash_sm3.c sm3_drng.c hash_sm3x4.c hash_sm3x8.c \
         merkle.c octopus.c pseudoXOF_avx2.c randombytes.c tfors.c thash_sm3_simple.c \
         thash_sm3_simplex8.c thash_sm3_simplex4.c utils.c utilsx1.c utilsx4.c utilsx8.c \
         gwotsx1.c sm3_avx2.c sm3_x4.c sm3_x8.c drng.c; do
    set -- "$@" "$A/$f"
done
"$CC" -O3 -std=c99 -march=native -DAVX2_OPTIMIZED -DPARAMS=phoenix-sm3-128f -I"$A" \
    -DALLOW_DEEP_TREES -DSUBMISSION_DRNG -DPARAMNAME='"Phoenix-SM3-128f"' -w \
    -Wl,--wrap=malloc -o "$tmp/graft" "$here/reproduce_avx2_alloc_graft.c" "$@" -lm || {
    echo "NOT CONFIRMED sign-19-11: build failed"; exit 1; }

# Default: the allocation found by the long scan. NGCC_LONG=1 rescans the layer-15 region.
if [ "${NGCC_LONG:-0}" = 1 ]; then out=$("$tmp/graft" 119300 124600 5); else out=$("$tmp/graft" 123655 123656 1); fi
rc=$?
printf '%s\n' "$out"
[ $rc -eq 0 ] || { echo "NOT CONFIRMED sign-19-11: witness exited with $rc"; exit 1; }
echo "$out" | grep -q '^honest signature: verify=0' &&
echo "$out" | grep -q 'faulty signature verify=0' &&
echo "$out" | grep -q "^attacker's own signature before grafting: verify=-1" &&
echo "$out" | grep -q '^forged signature on .*: verify=0; same signature on the victim.s message: verify=-1' || {
    echo "NOT CONFIRMED sign-19-11: forgery or a control failed"; exit 1; }
echo "ATTACK sign-19-11 Phoenix-SM3-128f-avx2 CONFIRMED: one failed 32-byte allocation, then a grafted signature on an unsigned message verifies"
exit 0
