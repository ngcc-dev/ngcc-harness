#!/bin/sh
# sign-07-12 (verification path): the final challenge hash of CS_Verify,
# H(mu, HBYTES, mu, sizeof(mu)) (cs.c:197), drops the pseudoXOF status. If its
# fixed-size input copy fails, mu[0..HBYTES) keeps the public H(H(pk) || M)
# and cs.c:198 compares the challenge seed with it, so a signature built from
# the public key alone (z0 = z1 = 0 and a free hint) verifies.
#
# Checks the macro and the in-place hash in all six trees, then builds each
# reference set with malloc wrapped. Controls: the forged signature without the
# failure, the forgery on a message differing in one byte under the failure,
# and an honest signature under the failure are all rejected. About 5 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
root=$(pwd)
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-07-12: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-07-12 (verification): $1"; exit 1; }
impl=sign-07/Implementations
[ -d "$impl/Reference_Implementation/CS-128" ] && [ -f sign-07/patches/common/NTT.h ] || bad "tree not found"
for d in "$impl"/Reference_Implementation/CS-* "$impl"/Optimized_Implementation/CS-*; do
    grep -Fq '#define H(OUT, OUTLEN, IN, INLEN) pseudoXOF((OUTLEN) * 8, IN, (INLEN) * 8, OUT)' "$d/symmetric.h" &&
        grep -Fq '    H(mu, HBYTES, buf, HBYTES + len);' "$d/cs.c" &&
        grep -Fq '    H(mu, HBYTES, mu, sizeof(mu));' "$d/cs.c" &&
        grep -Fq '    for (i = 0; i < HBYTES; i++) { fail |= mu[i] ^ cwave[i]; }' "$d/cs.c" &&
        grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" || bad "$d differs from the archive"
done
echo 'source: all six trees hash the verifier challenge in place over mu through the H macro, which drops the pseudoXOF status'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
src='SIG_AlgorithmInstance.c auxfunc.c bits-hints.c conversion.c cs.c drng.c encodings.c ntt.c sampling.c'
for v in 128 256 512; do
    d=$impl/Reference_Implementation/CS-$v
    (cd "$d" && TMPDIR=$scratch gcc -O2 -w -fpermissive -fcommon -I. -I"$root/sign-07/patches/common" \
        -Wl,--wrap=malloc -o "$scratch/cs$v" "$here/reproduce_verify_challenge_fault.c" $src -lm) >"$scratch/cc" 2>&1 ||
        { cat "$scratch/cc"; bad "CS-$v build failed"; }
    out=$("$scratch/cs$v" 2>/dev/null) || bad "CS-$v run failed"
    printf 'CS-%s: %s\n' "$v" "$(echo "$out" | tr '\n' ' ')"
    case "$out" in *RESULT=OK*) ;; *) bad "CS-$v: forgery or controls differ" ;; esac
done
echo 'ATTACK sign-07-12 CS-128/256/512 CONFIRMED: with the fixed-size cs.c:197 hash allocation failed, CS_Verify accepts a signature built from the public key and message alone; without the failure it is rejected'
exit 0
