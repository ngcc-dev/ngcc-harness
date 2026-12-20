#!/bin/sh
# kem-37-8: a failed allocation in key generation or encapsulation returns
# success with a key anyone can compute.
# aux_xof_stream zeroes its output when the contest pseudoXOF fails and returns
# void (src/common/symmetric.c:50-52); hash_i drops pseudoXOF's status
# (:104-105) and leaves keypair_seed = {0} (triq_pke.c:31,43); hash_g writes
# zeros on error (:143-144), as does hash_j (:167-169); crypto_kem_keypair
# and crypto_kem_enc return 0 (kem.c:84, :151), so the wrapper checks never
# fire. For each of the eight trees (unmodified sources, Makefile flags, GCC),
# the driver fails the 1st or 2nd malloc inside crypto_kem_keypair, hash_i,
# crypto_kem_enc, hash_g or hash_j and checks the result against keys computed
# from public data; unfaulted runs are the controls. All failing allocations are in
# the contest pseudoXOF/pseudohash (auxfunc.c); the candidate code has none.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-37-8
jobs=${NGCC_JOBS:-2}
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_alloc_failure.c
[ -f "$drv" ] || bad "driver $drv missing"
impl=kem-37/Implementations
opt_ok=1
for f in avx2 bmi1 pclmulqdq; do grep -qw $f /proc/cpuinfo 2>/dev/null || opt_ok=0; done

for t in Reference Optimized; do for L in 128 256 384 512; do
    d=$impl/${t}_Implementation/TriQ-KEM-$L
    s=$d/src/common/symmetric.c
    [ -f "$s" ] || bad "$d not found"
    sed -n '/^static void aux_xof_stream/,/^}/p' "$s" | grep -Fq 'memset(output + taken, 0, remaining);' || bad "$s aux_xof_stream zeroing not found"
    sed -n '/^void hash_i/,/^}/p' "$s" | grep -Fq 'pseudoXOF((unsigned long long)outlen * 8ULL, msg,' || bad "$s hash_i differs"
    sed -n '/^void hash_i/,/^}/p' "$s" | grep -q '!= 0' && bad "$s hash_i checks a status"
    sed -n '/^void hash_g/,/^}/p' "$s" | grep -Fq 'memset(output, 0, outlen);' || bad "$s hash_g differs"
    v=ref; [ $t = Optimized ] && v=opt
    grep -Fq 'uint8_t keypair_seed[2 * SEED_BYTES] = {0};' "$d/src/$v/triq_pke.c" || bad "$d triq_pke.c differs"
    grep -Fq 'hash_i(keypair_seed, seed);' "$d/src/$v/triq_pke.c" || bad "$d triq_pke.c differs"
    grep -Fq 'prng_get_bytes(seed_kem, SEED_BYTES);' "$d/src/common/kem.c" || bad "$d kem.c differs"
    grep -Fq 'prng_get_bytes(m, PARAM_SECURITY_BYTES);' "$d/src/common/kem.c" || bad "$d kem.c differs"
    [ "$(sed -n '/^int crypto_kem_keypair/,/^}/p' "$d/src/common/kem.c" | grep -c 'return')" = 1 ] || bad "$d crypto_kem_keypair has another return"
    grep -Fq 'if (crypto_kem_keypair(pk, sk) != 0)' "$d/KEM_AlgorithmInstance.c" || bad "$d wrapper differs"
    grep -Fq 'cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);' "$d/auxfunc.c" || bad "$d auxfunc.c differs"
    grep -rlE '\b(malloc|calloc|realloc)\(' "$d/src" "$d/KEM_AlgorithmInstance.c" >/dev/null 2>&1 && bad "$d candidate code allocates"
done; done
echo "source: in all eight trees aux_xof_stream zeroes its output on a pseudoXOF error and returns void, hash_i ignores pseudoXOF's status, hash_g writes zeros on error, crypto_kem_keypair returns 0; the candidate code itself calls no malloc"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
build() { # tree level
    d=$impl/$1_Implementation/TriQ-KEM-$2
    if [ $1 = Reference ]; then
        v=ref; x=""; inc="-I. -Isrc/common -Isrc/common/triq-$2 -Isrc/ref -Isrc/ref/triq-$2"
        src="src/ref/gf.c src/ref/gf2x.c src/ref/triq_pke.c src/ref/parsing.c src/ref/reed_muller.c src/ref/reed_solomon.c src/ref/vector.c"
    else
        v=opt; x="-mavx -mavx2 -mbmi -mpclmul"; inc="-I. -Isrc/opt/triq-$2 -Isrc/opt -Isrc/common -Isrc/common/triq-$2"
        src="src/opt/gf.c src/opt/triq-$2/gf2x.c src/opt/triq_pke.c src/opt/parsing.c src/opt/reed_muller.c src/opt/triq-$2/reed_solomon.c src/opt/vector.c"
    fi
    (cd "$d" && gcc -std=c99 -O3 -Wall -Wextra $x $inc \
        -Wl,--wrap=malloc -Wl,--wrap=crypto_kem_keypair -Wl,--wrap=crypto_kem_enc -Wl,--wrap=hash_i -Wl,--wrap=hash_g -Wl,--wrap=hash_j \
        -o "$scratch/$v$2" "$drv" KEM_AlgorithmInstance.c drng.c auxfunc.c \
        src/common/code.c src/common/crypto_memset.c src/common/fft.c src/common/kem.c src/common/symmetric.c $src) \
        >"$scratch/cc_$v$2" 2>&1
}
trees="ref128 ref256 ref384 ref512"
[ $opt_ok = 1 ] && trees="$trees opt128 opt256 opt384 opt512" || echo "note: CPU lacks AVX2/BMI/PCLMUL; optimized trees not run"
n=0
for b in $trees; do
    t=Reference; [ "${b%???}" = opt ] && t=Optimized
    build $t ${b#???} &
    n=$((n + 1)); [ $((n % jobs)) = 0 ] && wait
done
wait

expect() { # tree mode n pattern...
    out=$("$scratch/$1" "$2" "$3" 2>"$scratch/err") || bad "$1 $2 $3 run failed"
    site=$(sed -n 's/.*failed at \(.*auxfunc\.c\), line \([0-9]*\).*/auxfunc.c:\2/p' "$scratch/err" | sort -u | tr '\n' ' ')
    echo "  $2 #$3: ${site:-no allocation failed}| $out"
    shift 3
    for p in "$@"; do echo "$out" | grep -Fq "$p" || bad "expected '$p'"; done
}
for b in $trees; do
    L=${b#???}; kind=reference; [ "${b%???}" = opt ] && kind=optimized
    [ -x "$scratch/$b" ] || { cat "$scratch/cc_$b"; bad "TriQ-KEM-$L $kind build failed"; }
    echo "TriQ-KEM-$L $kind:"
    expect $b none 1 'keygen_rc=0,0 same_pk:0 ==KG0(seed_kem=0):0 ==KG1(keypair_seed=0):0 owner_agrees:1 attacker_KG0_key==sender:0 attacker_KG1_key==sender:0'
    for k in 1 2; do
        expect $b keypair $k 'keygen_rc=0,0 same_pk:1 ==KG0(seed_kem=0):1' 'owner_agrees:1 attacker_KG0_key==sender:1'
    done
    if [ $L = 128 ]; then
        expect $b hash_i 1 'fired=0' 'hash_i_allocs=0' 'same_pk:0' 'attacker_KG1_key==sender:0'
    else
        for k in 1 2; do
            expect $b hash_i $k 'keygen_rc=0,0 same_pk:1 ==KG0(seed_kem=0):0 ==KG1(keypair_seed=0):1' 'owner_agrees:1 attacker_KG0_key==sender:0 attacker_KG1_key==sender:1'
        done
    fi
    expect $b enc 999 'fired=0' 'enc_rc=0 key==G(H(pk),0,salt):0 key==0:0 recipient_agrees:1'
    for k in 1 2; do
        expect $b enc $k 'fired=1' 'enc_rc=0 key==G(H(pk),0,salt):1 key==0:0 recipient_agrees:1'
    done
    if [ $L = 384 ] || [ $L = 512 ]; then
        expect $b hash_j 1 'fired=1,1' 'dec_rc=0,0 rejection_key_unfaulted==0:0 rejection_key==0:1 honest_agrees:1'
        rej=", and one in decapsulating an invalid ciphertext the all-zero rejection key"
    else
        expect $b hash_j 1 'fired=0,0' 'hash_j_allocs=0' 'rejection_key==0:0 honest_agrees:1'
        rej=""
    fi
    if [ $L = 128 ]; then
        expect $b hash_g 1 'fired=0' 'hash_g_allocs=0' 'key==0:0 recipient_agrees:1'
        echo "ATTACK $id TriQ-KEM-$L $kind CONFIRMED: a failed contest-helper allocation in key generation returns 0 with the key pair KeyGen(seed_kem = 0), whose secret key decapsulates honest encapsulations; one in encapsulation returns 0 with m = 0, so the key is G(H(pk), 0, salt); hash_i and hash_g do not allocate at this level (controls)"
    else
        expect $b hash_g 1 'fired=1' 'enc_rc=0' 'key==G(H(pk),0,salt):0 key==0:1 recipient_agrees:0'
        echo "ATTACK $id TriQ-KEM-$L $kind CONFIRMED: a failed contest-helper allocation in key generation returns 0 with KeyGen(seed_kem = 0), or, inside hash_i, with the key pair of keypair_seed = 0 whose secret key pk || 0 decapsulates honest encapsulations; in encapsulation it returns 0 with m = 0 (key G(H(pk), 0, salt)) or, inside hash_g, the all-zero key$rej"
    fi
done
exit 0
