#!/bin/sh
# sign-07-12: a failed allocation in H(K || rnd || mu) (cs.c:95) leaves the mask
# seed rhoprime unwritten; CS_Sign returns a valid signature anyway, and in the
# README build (gcc *.c -O2) the stale seed repeats, so two faulted signatures
# give the secret polynomials from public data.
#
# Checks the H macro and the rhoprime derivation in all six trees, then builds
# each reference set with the README flags (plus -fcommon and the harness NTT.h
# stand-in, without which the sources do not compile) and malloc wrapped. Eight
# rounds of one ordinary and one faulted signature; every pair whose z0 differ
# by a short polynomial is solved for s from public data and compared with the
# key. Control: the same rounds with no failure give no such pair.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
root=$(pwd)
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-07-12: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-07-12: $1"; exit 1; }
impl=sign-07/Implementations
[ -d "$impl/Reference_Implementation/CS-128" ] && [ -f sign-07/patches/common/NTT.h ] || bad "tree not found"
for d in "$impl"/Reference_Implementation/CS-* "$impl"/Optimized_Implementation/CS-*; do
    grep -Fq '#define H(OUT, OUTLEN, IN, INLEN) pseudoXOF((OUTLEN) * 8, IN, (INLEN) * 8, OUT)' "$d/symmetric.h" &&
        grep -Fq 'uint8_t rho[SEEDBYTES], K[SEEDBYTES], tr[HBYTES], rhoprime[HBYTES];' "$d/cs.c" &&
        grep -Fq 'H(rhoprime, HBYTES, buf, 2 * HBYTES + SEEDBYTES);' "$d/cs.c" &&
        grep -Fq 'ExpandMask(y, rhoprime, kappa);' "$d/cs.c" &&
        grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" || bad "$d differs from the archive"
done
echo 'source: all six trees derive rhoprime through the H macro, which drops the pseudoXOF status, and expand the masks from it'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
get() { printf '%s\n' "$1" | tail -n 1 | tr ' ' '\n' | sed -n "s/^$2=//p"; }
src='SIG_AlgorithmInstance.c auxfunc.c bits-hints.c conversion.c cs.c drng.c encodings.c ntt.c sampling.c'
ok=0
for v in 128 256 512; do
    d=$impl/Reference_Implementation/CS-$v
    (cd "$d" && TMPDIR=$scratch gcc -O2 -w -fpermissive -fcommon -I. -I"$root/sign-07/patches/common" \
        -Wl,--wrap=malloc -o "$scratch/cs$v" "$here/reproduce_stale_mask_seed.c" $src -lm) >"$scratch/cc" 2>&1 ||
        { cat "$scratch/cc"; bad "CS-$v build failed"; }
    out=$("$scratch/cs$v" rho 8 2>/dev/null) || bad "CS-$v run failed"
    ctl=$("$scratch/cs$v" none 8 2>/dev/null) || bad "CS-$v control failed"
    printf 'CS-%s: %s\n' "$v" "$out"
    printf 'CS-%s control: %s\n' "$v" "$ctl"
    [ "$(get "$out" failures)" = 8 ] && [ "$(get "$out" faulted_valid)" = 8 ] || bad "CS-$v: faulted calls did not all return valid signatures"
    [ "$(get "$ctl" same_mask_pairs)" = 0 ] || bad "CS-$v control shows a shared mask"
    if [ "$(get "$out" key_recovered_pairs)" -ge 1 ]; then
        echo "ATTACK sign-07-12 CS-$v CONFIRMED: faulted signatures return 0 and verify; $(get "$out" key_recovered_pairs) pairs share a mask and give s from public data"
        ok=$((ok + 1))
    else
        echo "CS-$v: faulted signatures return 0 and verify; no repeated mask in this run (the stale seed differs per call in this build)"
    fi
done
[ "$ok" -ge 1 ] || bad "no repeated mask at any level"
exit 0
