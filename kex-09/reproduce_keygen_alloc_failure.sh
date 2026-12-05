#!/bin/sh
# kex-09-7: a failed allocation under prng_get_bytes(seed_kem) in static key
# generation leaves seed_kem all zero (src/common/symmetric.c:30-33 or :36-38;
# optimized 128/256: :30-32), crypto_kem_keypair returns 0 anyway (kem.c:70),
# and kex_init_a returns 0 with the public key pair KeyGen(seed_kem = 0).
# For each of the eight trees (unmodified sources, Makefile flags, GCC), the
# driver makes the 1st or 2nd malloc inside kex_init_a's crypto_kem_keypair
# return NULL (control: none) and checks: init returns 0; two key generations
# from different DRBG seeds give the same key; the key equals KeyGen(0)
# computed from public inputs; an attacker holding only that decapsulation key
# completes a session as A with an honest B that derives the same key.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-09-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_keygen_alloc_failure.c
[ -f "$drv" ] || bad "driver $drv missing"
impl=kex-09/TriQ-KEX/Implementations
opt_ok=1
for f in avx2 bmi2 pclmulqdq; do grep -qw $f /proc/cpuinfo 2>/dev/null || opt_ok=0; done
for t in Reference Optimized; do for L in 128 256 384 512; do
    d=$impl/${t}_Implementation/TriQ-KEX-$L
    [ -f "$d/src/common/symmetric.c" ] || bad "$d not found"
    if [ $t$L = Optimized128 ] || [ $t$L = Optimized256 ]; then
        grep -Fq 'uint8_t buf[total == 0 ? 1U : total];' "$d/src/common/symmetric.c" || bad "$d symmetric.c differs"
    else
        grep -Fq 'uint8_t *buf = (uint8_t *)malloc(total == 0 ? 1U : total);' "$d/src/common/symmetric.c" || bad "$d symmetric.c differs"
    fi
    [ "$(sed -n '/^static void aux_xof_stream/,/^}/p' "$d/src/common/symmetric.c" | grep -Fc 'memset(output, 0, output_size);')" -ge 1 ] || bad "$d zeroing not found"
    grep -Fq 'prng_get_bytes(seed_kem, SEED_BYTES);' "$d/src/common/kem.c" || bad "$d kem.c differs"
    grep -Fq 'if (crypto_kem_keypair(pka, ska + SK_KEM_OFF) != 0) return -21;' "$d/KEX_AlgorithmInstance.c" || bad "$d wrapper differs"
    grep -Fq 'cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);' "$d/auxfunc.c" || bad "$d auxfunc.c differs"
done; done
echo "source: aux_xof_stream zeroes its output on a NULL malloc (reference, optimized 384/512) or a pseudoXOF error (all trees) and returns void; crypto_kem_keypair returns 0"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
build() { # tree level variant failn
    d=$impl/$1_Implementation/TriQ-KEX-$2; v=$3
    if [ "$v" = ref ]; then
        src="src/ref/gf.c src/ref/gf2x.c src/ref/triq_pke.c src/ref/parsing.c src/ref/reed_muller.c src/ref/reed_solomon.c src/ref/vector.c"; x=""
    else
        src="src/opt/gf.c src/opt/triq-$2/gf2x.c src/opt/triq_pke.c src/opt/parsing.c src/opt/reed_muller.c src/opt/triq-$2/reed_solomon.c src/opt/vector.c"; x="-mavx2 -mpclmul -mbmi2"
    fi
    (cd "$d" && gcc -std=c99 -O3 -w $x -DFAILN=$4 -I. -Isrc/common -Isrc/common/triq-$2 -Isrc/$v -Isrc/$v/triq-$2 \
        -Wl,--wrap=malloc -Wl,--wrap=crypto_kem_keypair -o "$scratch/$v$2_$4" "$drv" KEX_AlgorithmInstance.c drng.c \
        auxfunc.c src/common/code.c src/common/crypto_memset.c src/common/fft.c src/common/kem.c src/common/symmetric.c $src) \
        >"$scratch/cc_$v$2_$4" 2>&1
}
trees="ref128 ref256 ref384 ref512"
[ $opt_ok = 1 ] && trees="$trees opt128 opt256 opt384 opt512" || echo "note: CPU lacks AVX2/BMI2/PCLMUL; optimized trees not run"
for b in $trees; do
    L=${b#???}; t=Reference; v=ref; [ "${b%???}" = opt ] && { t=Optimized; v=opt; }
    for n in 0 1 2; do build $t $L $v $n & done
done
wait
for b in $trees; do
    L=${b#???}; kind=reference; [ "${b%???}" = opt ] && kind=optimized
    seedb=$((L / 8)); own=0; helper=0
    for n in 0 1 2; do
        [ -x "$scratch/${b}_$n" ] || { cat "$scratch/cc_${b}_$n"; bad "TriQ-KEX-$L $kind build failed"; }
        out=$("$scratch/${b}_$n" 2>"$scratch/err") || bad "TriQ-KEX-$L $kind run failed"
        nerr=$(grep -c 'Memory allocation failed' "$scratch/err")
        sz=$(echo "$out" | sed -n 's/.*failed_sizes=\([0-9]*\),.*/\1/p')
        case $n:$sz in
            0:0) site="none (control)";;
            *:$seedb) site="$seedb-byte stream buffer, symmetric.c:28 (candidate code)";;
            *:101) site="101-byte input buffer in contest pseudoXOF, auxfunc.c:486";;
            *) site="$sz-byte output buffer in contest pseudoXOF, auxfunc.c:493";;
        esac
        echo "TriQ-KEX-$L $kind: failed allocation: $site; helper messages: $nerr"
        echo "TriQ-KEX-$L $kind:   $out"
        if [ $n = 0 ]; then
            echo "$out" | grep -q 'init_a=0,0 pk_seed1==pk_seed2:0 pk==KeyGen0.pk:0 sk_kem==KeyGen0.sk:0 pkA!=pkB:1 attacker_as_A_key==B_key:0 (rc 0,1,0,0)' ||
                bad "TriQ-KEX-$L $kind control"
        else
            echo "$out" | grep -q 'init_a=0,0 pk_seed1==pk_seed2:1 pk==KeyGen0.pk:1 sk_kem==KeyGen0.sk:1 pkA!=pkB:1 attacker_as_A_key==B_key:1 (rc 0,1,0,0)' ||
                bad "TriQ-KEX-$L $kind failn=$n"
            [ "$sz" = "$seedb" ] && own=1 || helper=1
        fi
    done
    if [ $own = 1 ]; then
        echo "ATTACK $id TriQ-KEX-$L $kind CONFIRMED: a failed candidate allocation (symmetric.c:28) or contest-helper allocation in key generation returns success with the public key pair KeyGen(seed_kem = 0); an attacker with it completes a session as A with an honest B"
    else
        echo "ATTACK $id TriQ-KEX-$L $kind CONFIRMED (contest-helper allocations only): a failed pseudoXOF allocation in key generation returns success with the public key pair KeyGen(seed_kem = 0); an attacker with it completes a session as A with an honest B"
    fi
done
exit 0
