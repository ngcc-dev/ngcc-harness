#!/bin/sh
# BW-KEM: kyber_iccs_hash_g zeroes its output when the contest pseudohash
# fails (symmetric-iccs.c:31-35) and returns void; crypto_kem_keypair_derand
# and crypto_kem_enc_derand return 0 (kem.c:37, :99). At C256 and C512 the
# first allocation of kem_keygen and kem_enc is pseudohash's message buffer
# (auxfunc.c:229 / :358). The driver fails exactly that allocation once and
# checks: key generation returns 0 with the same key pair for two DRBG seeds
# and rho = 0; an outsider's own faulted key generation decapsulates an honest
# sender's key to the victim; a faulted kem_enc returns 0 with ss = 0.
# Controls: unfaulted runs, and C128 (hash_g is SM3; no fixed key).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-08-5
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_hash_alloc_failure.c
[ -f "$drv" ] || bad "driver $drv missing"
ref=kem-08/Implementations/Reference_Implementation

# source checks (reference trees)
for L in 256 512; do
    d=$ref/BW_KEM_C$L; o=$((L / 4))
    [ -f "$d/symmetric-iccs.c" ] || bad "$d not found"
    [ $L = 256 ] && h='if(pseudohash(512, in, (unsigned long long)inlen * 8ULL, out) != 0)' \
                 || h='if(pseudohash(1024, in, (unsigned long long)inlen * 8ULL, out) != 0)'
    grep -Fq "$h" "$d/symmetric-iccs.c" || bad "$d hash_g differs"
    grep -Fq "kyber_zero_bytes(out, $o);" "$d/symmetric-iccs.c" || bad "$d zeroing differs"
    grep -Fq 'hash_g(buf, buf, KYBER_SYMBYTES+1);' "$d/indcpa.c" || bad "$d indcpa.c differs"
    grep -Fq 'hash_g(kr, buf, KYBER_SYMBYTES+PREFIXHASHBYTES);' "$d/kem.c" || bad "$d kem.c differs"
    grep -Fq 'if (crypto_kem_keypair_derand(pk, sk, coins) != 0)' "$d/KEM_AlgorithmInstance.c" || bad "$d wrapper differs"
    grep -Fq 'cascade_0200_msg = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 2);' "$d/auxfunc.c" || bad "$d auxfunc.c differs"
done
grep -Fq 'if(sm3hash(256, in, (unsigned long long)inlen * 8ULL, out) != 0)' "$ref/BW_KEM_C128/symmetric-iccs.c" || bad "C128 hash_g differs"
# source checks (the five other C256/C512 trees: same zeroing hash_g, by source)
for f in kem-08/Implementations/Optimized_Implementation/resource-optimized/BW_KEM_C256_AVX2 \
         kem-08/Implementations/Optimized_Implementation/resource-optimized/BW_KEM_C512_AVX2 \
         kem-08/Implementations/Optimized_Implementation/performance-optimized/BW_KEM_C256_AVX2 \
         kem-08/Implementations/Optimized_Implementation/performance-optimized/BW_KEM_C512_AVX2 \
         kem-08/Implementations/Additional_Implementation/ARM-reference/crypto_kem/bw-kem-256/ref \
         kem-08/Implementations/Additional_Implementation/ARM-reference/crypto_kem/bw-kem-512/ref \
         kem-08/Implementations/Additional_Implementation/ARM-performance-optimized/crypto_kem/bw-kem-256/m4fspeed \
         kem-08/Implementations/Additional_Implementation/ARM-performance-optimized/crypto_kem/bw-kem-512/m4fspeed \
         kem-08/Implementations/Additional_Implementation/ARM-resource-optimized/crypto_kem/bw-kem-256/m4fstack \
         kem-08/Implementations/Additional_Implementation/ARM-resource-optimized/crypto_kem/bw-kem-512/m4fstack; do
    s=$f/symmetric-iccs.c
    [ -f "$s" ] || bad "$s not found"
    case $f in *256*) h=512; o=64 ;; *) h=1024; o=128 ;; esac
    { grep -Fq "if(pseudohash($h, in, (unsigned long long)inlen * 8ULL, out) != 0)" "$s" ||
      grep -Fq "int rc = pseudohash($h, in, (unsigned long long)inlen * 8ULL, out);" "$s"; } &&
    grep -Fq "kyber_zero_bytes(out, $o);" "$s" || bad "$s hash_g differs"
done
echo "source: hash_g zeroes its output on a pseudohash error and returns void in all six C256/C512 trees; the KEM core returns 0"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for L in 128 256 512; do
    d=$ref/BW_KEM_C$L
    [ $L = 128 ] && defs="-DBWKEM128_INTERNAL_COMPAT -DBWKEM128_USE_ICCS_AUXFUNC" || defs="-DBWKEM_C${L}_USE_ICCS_AUXFUNC"
    (cd "$d" && gcc -std=c99 -O2 -w -I. $defs -Wl,--wrap=malloc -o "$scratch/c$L" "$drv" \
        BWcoding.c cbd.c indcpa.c kem.c ntt.c poly.c polyvec.c randombytes_api.c reduce.c \
        symmetric-iccs.c verify.c auxfunc.c drng.c KEM_AlgorithmInstance.c) >"$scratch/cc$L" 2>&1 &
done
wait
rc=0
for L in 128 256 512; do
    [ -x "$scratch/c$L" ] || { cat "$scratch/cc$L"; bad "C$L build failed"; }
    out=$("$scratch/c$L" 2>"$scratch/err$L") || bad "C$L run failed"
    echo "$out" | sed "s/^/BW_KEM_C$L: /"
    site=$(grep -o 'auxfunc.c, line [0-9]*' "$scratch/err$L" | sort | uniq -c | tr -s ' ' | tr '\n' ';')
    echo "BW_KEM_C$L: helper messages: $site"
    echo "$out" | grep -q '^keygen control: rc=0,0 failed=0 size=0 pk_seed1==pk_seed2:0 rho_zero:0$' || bad "C$L keygen control"
    echo "$out" | grep -q '^victim control: keygen rc=0 enc rc=0 owner_dec rc=0 match:1 outsider_dec rc=-1 match:0$' || bad "C$L victim control"
    echo "$out" | grep -q '^enc control: rc=0 failed=0 size=0 ss_zero:0 recipient rc=0 match:1$' || bad "C$L enc control"
    if [ $L = 128 ]; then
        echo "$out" | grep -q '^keygen fault  : rc=0,0 failed=2 size=[0-9]* pk_seed1==pk_seed2:0 rho_zero:0$' || bad "C128 negative control"
        echo "C128 control: a failed first allocation does not give a fixed key (hash_g is SM3)"
    else
        sz=$((L / 8 + 3))   # pseudohash buffer for hash_g(coins || k): SYMBYTES + 1 + 2
        echo "$out" | grep -q "^keygen fault  : rc=0,0 failed=2 size=$sz pk_seed1==pk_seed2:1 rho_zero:1\$" || bad "C$L keygen fault"
        echo "$out" | grep -q '^victim fault  : keygen rc=0 enc rc=0 owner_dec rc=0 match:1 outsider_dec rc=0 match:1$' || bad "C$L outsider"
        echo "$out" | grep -q '^enc fault  : rc=0 failed=1 size=[0-9]* ss_zero:1 recipient rc=-1 match:0$' || bad "C$L enc fault"
        echo "ATTACK $id BW_KEM_C$L CONFIRMED: one failed $sz-byte pseudohash allocation makes kem_keygen return 0 with a fixed key pair (rho = 0) that an outsider recomputes and uses to decapsulate an honest sender's key; a failed kem_enc allocation returns ss = 0"
    fi
done
exit $rc
