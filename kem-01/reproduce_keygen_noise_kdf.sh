#!/bin/sh
# kem-01-5 (extension): Aigis-Enc+ key generation discards the status of its noise KDF (hashkdf.c void wrappers over
# the contest pseudoXOF), so one failed helper allocation makes kem_keygen return 0 with a working key
# pair whose secret s is decoded from stale stack. Builds the three reference trees (Makefile sources,
# -DPARAMS=N -DUSE_NICCS_API, gcc -O2) with malloc wrapped and runs N fresh processes per level with
# different DRBG seeds (default 20; NGCC_LONG=1: 40). Counts the coefficients of s that are the same in
# every faulted run, so known to anyone with the same build. Requires rc 0 and a working key pair in
# every faulted run and more than a fifth of s fixed at II and III; control: unfaulted runs, none fixed.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-01-5
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id (key generation): $1"; exit 1; }
N=20; [ "${NGCC_LONG:-0}" = 1 ] && N=40
impl=kem-01/Implementations
for d in "$impl"/Reference_Implementation/Aigis-Enc+-* "$impl"/Optimized_Implementation/avx2/Aigis-Enc+-* \
         "$impl"/Additional_Implementation/neon/Aigis-Enc+-* "$impl"/Additional_Implementation/aarch64/Aigis-Enc+-*; do
    grep -Fq 'pseudoXOF(outlen * 8, in, inlen * 8, out);' "$d/hashkdf.c" &&
    grep -Fq 'void kdf256(uint8_t *out, int outlen, uint8_t *in, int inlen)' "$d/hashkdf.c" &&
    grep -Fq 'poly_ss_getnoise(&skpv,noiseseed,0);' "$d/owcpa.c" &&
    grep -Fq '#define KDF kdf256' "$d/api.h" || bad "$d differs from the archive"
done
for p in 1 2 3; do n=$(echo I II III | cut -d' ' -f$p)
    d=$impl/Reference_Implementation/Aigis-Enc+-$n
    grep -Fq '	uint8_t buf[ETAS_BYTES];' "$d/poly.c" && grep -Fq '	cbd_etas(r, buf);' "$d/poly.c" &&
    grep -Fq '  owcpa_keypair(pk, sk);' "$d/kem.c" || bad "$d/poly.c or kem.c differs from the archive"
done
echo 'source: the KDF wrappers of all twelve trees drop the pseudoXOF status; the reference noise samplers use the unchecked buffer'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
fixed() {  # coefficients identical in every line of $1 (after the colon); prints "<fixed> <zero among them> <distinct runs>"
    awk -F: '{ n = split($2, c, " "); for (i = 1; i <= n; i++) { if (NR == 1) v[i] = c[i]; else if (v[i] != c[i]) d[i] = 1 }
               s[$2] = 1; N = n } END { f = 0; z = 0; for (i = 1; i <= N; i++) if (!(i in d)) { f++; if (v[i] == 0) z++ }
               r = 0; for (k in s) r++; print f, z, r }' "$1"
}
fail=0
for p in 1 2 3; do n=$(echo I II III | cut -d' ' -f$p)
    d=$impl/Reference_Implementation/Aigis-Enc+-$n
    (cd "$d" && gcc -O2 -w -I. -Ikat_test -DPARAMS=$p -DUSE_NICCS_API -Wl,--wrap=malloc,--wrap=cbd_etas \
        -o "$scratch/w$p" "$here/reproduce_keygen_noise_kdf.c" cbd.c fips202.c poly.c reduce.c precomp.c ntt.c \
        polyvec.c owcpa.c kem.c verify.c hashkdf.c gen_a.c pack.c kat_test/auxfunc.c \
        kat_test/KEM_AlgorithmInstance.c kat_test/drng.c kat_test/rng.c) 2>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "Aigis-Enc+-$n build failed"; }
    : >"$scratch/f$p"; : >"$scratch/c$p"
    i=1; while [ $i -le $N ]; do
        "$scratch/w$p" s $i 2>/dev/null >>"$scratch/f$p"; "$scratch/w$p" none $i 2>/dev/null >>"$scratch/c$p"; i=$((i + 1))
    done
    ok=$(grep -c '^rc=0 faults=1 roundtrip=1 :' "$scratch/f$p"); cok=$(grep -c '^rc=0 faults=0 roundtrip=1 :' "$scratch/c$p")
    set -- $(fixed "$scratch/f$p"); F=$1 Z=$2 R=$3
    set -- $(fixed "$scratch/c$p"); CF=$1
    nn=$((256 << p))
    echo "Aigis-Enc+-$n: faulted keygen rc 0 with a working key pair in $ok/$N fresh processes, $R distinct s; $F of $nn coefficients of s fixed in every run ($Z of them 0); control $cok/$N working, $CF fixed"
    [ "$ok" -eq "$N" ] && [ "$cok" -eq "$N" ] && [ "$CF" -eq 0 ] || { echo "NOT CONFIRMED $id: Aigis-Enc+-$n run or control"; fail=1; continue; }
    if [ $p -gt 1 ]; then
        if [ $((F * 5)) -gt $nn ]; then
            echo "ATTACK $id Aigis-Enc+-$n key generation CONFIRMED: one failed noise-KDF allocation gives kem_keygen rc 0 with a working key pair in which $F of $nn secret coefficients are the same for every DRBG seed (residual secret dimension $((nn - F)))"
        else echo "NOT CONFIRMED $id: Aigis-Enc+-$n only $F fixed coefficients"; fail=1; fi
    fi
done
exit $fail
