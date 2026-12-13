#!/bin/sh
# sign-19-12: the reference Phoenix-SM3 trees expand H_msg, the GWOTS+C
# bitmask and the H2 index pool through mgf1_sm3, a void wrapper that drops
# the contest pseudoXOF status (sm3_drng.c:227-231). A failed input copy
# leaves the caller's stack buffer unwritten and sig_sign still returns 0.
#
# Checks the wrapper and its three callers in all ten reference SM3 trees,
# then builds Phoenix-SM3-128f with the harness flags and fails, one signature
# at a time, the input copy of every pseudoXOF call of one sig_sign. Control:
# the unfaulted signature verifies. About 20 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-19-12
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
ref="sign-19/Implementations and Test_Vectors/Implementations/Reference_Implementation"
n=0
for d in "$ref"/Phoenix-SM3-*; do
    grep -Fq '    pseudoXOF(outlen * 8, in, inlen * 8, out);' "$d/sm3_drng.c" &&
        grep -Fq 'void mgf1_sm3(unsigned char *out, unsigned long outlen,' "$d/sm3_drng.c" &&
        grep -Fq '    mgf1_sm3(bufp, SPX_DGST_BYTES, seed, 2*SPX_N + SPX_SM3_OUTPUT_BYTES);' "$d/hash_sm3.c" &&
        grep -Fq '    mgf1_sm3(rnd, sizeof(rnd), hash_input, sizeof(hash_input));' "$d/hash_sm3.c" &&
        grep -Fq '    mgf1_sm3(bitmask_out, inblocks * SPX_N, buf, SPX_N + SPX_SM3_ADDR_BYTES);' "$d/thash_sm3_simple.c" &&
        n=$((n + 1))
done
[ "$n" = 10 ] || bad "wrapper or callers found in $n of 10 reference SM3 trees"
echo "source: all 10 reference SM3 trees drop the pseudoXOF status in mgf1_sm3, used for H_msg, H2 and the GWOTS+C bitmask"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
S="address.c counter.c merkle.c octopus.c randombytes.c sign.c tfors.c utils.c utilsx1.c gwots.c gwotsx1.c SIG_AlgorithmInstance.c hash_sm3.c sm3_drng.c thash_sm3_simple.c auxfunc.c drng.c"
# shellcheck disable=SC2086
(cd "$ref/Phoenix-SM3-128f" && gcc -O2 -fPIC -std=gnu11 -w -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -I. \
    -DPARAMS=phoenix-sm3-128f -DALLOW_DEEP_TREES -DSUBMISSION_DRNG -DPARAMNAME='"Phoenix-SM3-128f"' \
    -Wl,--wrap=pseudoXOF,--wrap=malloc -o "$tmp/p" "$here/reproduce_ref_mgf1_status.c" $S -lm) >"$tmp/cc" 2>&1 ||
    { cat "$tmp/cc"; bad "build failed"; }
out=$("$tmp/p" 2>/dev/null); st=$?
printf '%s\n' "$out"
[ "$st" = 0 ] || bad "no single failure gave rc=0 with an invalid signature, or the control failed"
echo "ATTACK $id Phoenix-SM3-128f CONFIRMED: single failed pseudoXOF input copies make sig_sign return 0 with a signature that does not verify"
exit 0
