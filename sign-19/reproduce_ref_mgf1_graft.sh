#!/bin/sh
# sign-19-12: in the reference Phoenix-SM3 trees mgf1_sm3 drops the pseudoXOF
# status (sm3_drng.c:227-231). When the input copy of the top layer's GWOTS+C
# bitmask expansion fails, merkle_sign keeps the stale stack bitmask
# (merkle.c:28,50), grinds the counter against it and signs genuine chain
# values at positions the verifier does not derive; sig_sign returns 0. With
# any ordinary signature through the same top key this gives a grafting forgery.
#
# Builds Phoenix-SM3-128f with the harness flags, signs 24 messages honestly and
# again with that allocation failing, recovers the faulty chain positions by
# hashing against the honest signature, and grafts from the cheapest pair on
# NGCC_JOBS processes (default: all CPUs). About 10 seconds on 28 cores.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-19-12
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
ref="sign-19/Implementations and Test_Vectors/Implementations/Reference_Implementation"
d="$ref/Phoenix-SM3-128f"
grep -Fq '    pseudoXOF(outlen * 8, in, inlen * 8, out);' "$d/sm3_drng.c" &&
    grep -Fq '    mgf1_sm3(bitmask_out, inblocks * SPX_N, buf, SPX_N + SPX_SM3_ADDR_BYTES);' "$d/thash_sm3_simple.c" &&
    grep -Fq '    unsigned char bitmask[SPX_N];' "$d/merkle.c" &&
    grep -Fq '        thash_init_bitmask(bitmask, 1, ctx, pk_addr);' "$d/merkle.c" ||
    bad "cited lines changed in $d"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
S="address.c counter.c merkle.c octopus.c randombytes.c tfors.c utils.c utilsx1.c gwotsx1.c hash_sm3.c sm3_drng.c thash_sm3_simple.c auxfunc.c drng.c"
# shellcheck disable=SC2086
(cd "$d" && gcc -O2 -fPIC -std=gnu11 -w -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -I. \
    -DPARAMS=phoenix-sm3-128f -DALLOW_DEEP_TREES -DSUBMISSION_DRNG -DPARAMNAME='"Phoenix-SM3-128f"' \
    -Wl,--wrap=malloc,--wrap=thash_init_bitmask -o "$tmp/graft" "$here/reproduce_ref_mgf1_graft.c" $S -lm) >"$tmp/cc" 2>&1 ||
    { cat "$tmp/cc"; bad "build failed"; }
jobs=${NGCC_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}
out=$("$tmp/graft" 24 "$jobs" 2>/dev/null); st=$?
printf '%s\n' "$out"
[ "$st" = 0 ] || bad "witness exited with $st"
echo "$out" | grep -q '^24 signatures with the top-layer bitmask expansion failing: every one returned 0 and does not verify; top-layer chain positions recovered from an honest signature in 24;' &&
    echo "$out" | grep -q "^attacker's own signature before grafting: verify=-1" &&
    echo "$out" | grep -q '^forged signature on .*: verify=0; same signature on the victim.s message: verify=-1' ||
    bad "forgery or a control failed"
echo "ATTACK $id Phoenix-SM3-128f CONFIRMED: one failed allocation in the top-layer bitmask expansion, then a grafted signature on an unsigned message verifies"
exit 0
