#!/bin/sh
# kem-34-7 (extension): Rudraksh2's indcpa_keypair drops the pseudoXOF status
# of every s- and e-sample and reuses one stack buffer, so failed e-calls give
# e_i = s_{L-1} and a noiseless public key b = A*s_hat + s_hat_{L-1}, while
# kem_keygen returns 0.
#
# Checks the cited lines in all six x86 trees, then builds each reference and
# optimized set with malloc wrapped. For each set: an unfaulted control, the L
# e-call allocations failing once each, and every allocation failing from the
# first e-call to the end of kem_keygen. An attacker holding only pk solves the
# linear system mod q and decapsulates honest encapsulations to pk.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-34-7: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-34-7: $1"; exit 1; }

impl=kem-34/Implementations
for tree in Reference Optimized; do
    for s in 128 256 512; do
        d=$impl/${tree}_Implementation/lwekem$s
        [ "$(grep -c '	uint8_t buf1\[KEM_ETA \* KEM_N / 4\];' "$d/indcpa.c")" = 1 ] &&
            [ "$(grep -Ec '^			pseudoXOF \(buf1len \* 8, noiseseed1?, \(KEM_SYMBYTES \+ 1\) \* 8, buf1\);$' "$d/indcpa.c")" = 2 ] &&
            grep -Fq '	indcpa_keypair (pk, sk);' "$d/KEM_lwekem$s.c" &&
            grep -Fq '	hash_h (sk + KEM_SECRETKEYBYTES - 2 * KEM_SYMBYTES, pk, KEM_PUBLICKEYBYTES);' "$d/KEM_lwekem$s.c" &&
            grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" ||
            bad "$tree lwekem$s differs from the archive"
    done
done
echo 'source: all six x86 trees sample s and e through one buffer buf1 and drop every pseudoXOF status in key generation'
grep -q avx2 /proc/cpuinfo 2>/dev/null || echo 'note: no AVX2 reported; optimized sets may fail to run'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for tree in Reference Optimized; do
    for s in 128 256 512; do
        d=$impl/${tree}_Implementation/lwekem$s
        x=
        [ $tree = Optimized ] && x="$(cd "$d" && ls *.S) -mavx2 -mbmi2 -mpopcnt"
        (cd "$d" && gcc -O2 -w -I. -DKEM_HEADER="\"KEM_lwekem$s.h\"" -Wl,--wrap=malloc -o "$scratch/t" \
            "$here/reproduce_noiseless_keygen.c" auxfunc.c drng.c cbd.c indcpa.c minal.c ntt.c poly.c \
            polyvec.c reduce.c verify.c KEM_lwekem$s.c $x) 2>"$scratch/cc" ||
            { cat "$scratch/cc"; bad "$tree lwekem$s build failed"; }
        out=$("$scratch/t" 2>/dev/null) || bad "$tree lwekem$s run failed"
        echo "$out" | sed "s/^/$tree lwekem$s /"
        echo "$out" | grep -Eq '^control: rc=0 noise_calls=([0-9]+) failed=0 rank=([0-9]+)/\2 distinct=[0-9]+ accept=0 same=0 owner=8/8 attacker=0/8$' ||
            bad "$tree lwekem$s control differs"
        echo "$out" | grep -Eq '^e-calls: rc=0 noise_calls=[0-9]+ failed=[0-9]+ rank=([0-9]+)/\1 distinct=[0-9] accept=1 same=1 owner=8/8 attacker=8/8$' ||
            bad "$tree lwekem$s e-call fault differs"
        echo "$out" | grep -Eq '^persist: rc=0 noise_calls=[0-9]+ failed=[0-9]+ rank=([0-9]+)/\1 distinct=[0-9] accept=1 same=1 owner=0/8 attacker=8/8$' ||
            bad "$tree lwekem$s persisting fault differs"
        echo "ATTACK kem-34-7 $tree lwekem$s CONFIRMED: failed noise allocations give rc=0 and a noiseless pk; the secret solved from pk decapsulates 8/8 honest encapsulations"
    done
done
exit 0
