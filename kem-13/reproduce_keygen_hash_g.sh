#!/bin/sh
# kem-13 (DKEM): key generation ignores the status of dke_hash_g, a void wrapper around the contest
# pseudoXOF that expands the coins in place. One failed helper allocation makes kem_keygen return 0 with
# a working key pair whose public matrix seed is the raw DRNG coins and whose secret is sampled from an
# unwritten noise seed. Checks the cited lines in the reference, optimized and AArch64 trees, builds the
# three reference sets with the Makefile defines (gcc -O2) and malloc wrapped, and runs N fresh processes
# (default 12; NGCC_LONG=1: 40). Requires rc 0, the coins in pk, a working key pair and a secret other
# than the specified one in every faulted run; reports how many noise-seed bytes vary between runs.
# Control: unfaulted key generation.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-13-5
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id (key generation): $1"; exit 1; }
N=12; [ "${NGCC_LONG:-0}" = 1 ] && N=40
impl=kem-13/Implementations
for m in 128 256 512; do
    for d in "$impl"/Reference_Implementation/DKEM-$m "$impl"/Optimized_Implementation/DKEM-$m "$impl"/Additional_Implementation/AArch64_NEON/DKEM-$m; do
        grep -Fq '    dke_hash_g(buffer, DKE_SEEDBYTES, buffer);' "$d/dkecpa.c" &&
        grep -Fq '    pseudoXOF(seed_bytes * 8 * 2, seed, seed_bytes * 8, out64);' "$d/dke_hash.c" || bad "$d differs from the archive"
    done
done
echo 'source: the DKEM trees expand the key-generation coins in place through a void pseudoXOF wrapper'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
fail=0
for m in 128 256 512; do
    d=$impl/Reference_Implementation/DKEM-$m
    (cd "$d" && gcc -std=gnu99 -w -O2 -fcommon -DDKE_FORCE_SCALAR -DDKE_MODE=$m -DDKE_HASH=0 -DDKE_RANDOM=0 -I. \
        -Wl,--wrap=malloc,--wrap=pseudoXOF -o "$scratch/w$m" "$here/reproduce_keygen_hash_g.c" sm3.c dke_sm3.c dke_hash.c \
        reduce.c ntt.c poly.c polyvec.c random_sampling.c dke_utils.c packing.c verify.c dkecpa.c dkecca.c \
        KEM_AlgorithmInstance.c drng.c auxfunc.c -lm) 2>"$scratch/cc" || { cat "$scratch/cc"; bad "DKEM-$m build failed"; }
    : >"$scratch/f"; : >"$scratch/c"
    i=1; while [ $i -le $N ]; do "$scratch/w$m" 1 $i 2>/dev/null >>"$scratch/f"; "$scratch/w$m" 0 $i 2>/dev/null >>"$scratch/c"; i=$((i + 1)); done
    ok=$(grep -c '^rc=0 faults=1 rho_is_coins=1 roundtrip=1 secret_differs_from_unfaulted=1 sigma:' "$scratch/f")
    cok=$(grep -c '^rc=0 faults=0 rho_is_coins=0 roundtrip=1 secret_differs_from_unfaulted=0 sigma:' "$scratch/c")
    v=$(awk -F'sigma:' '{ n = split($2, c, " "); for (i = 1; i <= n; i++) { if (NR == 1) f[i] = c[i]; else if (f[i] != c[i]) d[i] = 1 } }
                        END { k = 0; for (i in d) k++; print k " of " n }' "$scratch/f")
    echo "DKEM-$m: faulted kem_keygen rc 0 with the raw coins as rho, a working key pair and another secret: $ok/$N; noise-seed bytes that vary between runs: $v; control $cok/$N"
    if [ "$ok" -eq "$N" ] && [ "$cok" -eq "$N" ]; then
        echo "ATTACK $id DKEM-$m key generation CONFIRMED: one failed dke_hash_g allocation gives kem_keygen rc 0 with the DRNG coins published as rho and the secret sampled from an unwritten noise seed"
    else echo "NOT CONFIRMED $id (key generation): DKEM-$m"; fail=1; fi
done
exit $fail
