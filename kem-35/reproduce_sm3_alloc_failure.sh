#!/bin/sh
# kem-35-2: in the Scloud+ SM3 family, scloudplus_F/G/K are void and zero
# their output when the SM3 pseudoXOF path fails; kem_keygen, kem_enc and
# kem_dec still return 0. One failed fixed-size allocation gives a fixed key
# pair (F), an encapsulated key K(0^h || ct) (G) or an all-zero key (K).
# Builds reference SM3 at all five levels with the Makefile's sources and
# defines, and AVX2 SM3 with the optimized CMakeLists flags (malloc
# interposed because those flags include -flto). Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-35-2
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
I='kem-35/Implementations and Test_Vectors/Implementations'
C="$I/_shared/scloudplus_core"; A="$I/_shared/api_pkc"
chk() { grep -Fq -- "$2" "$1" || bad "$1 differs from the archive: $2"; }
chk "$C/common/hash_sm3_portable.c" '			labeled = (uint8_t *)malloc(labeled_len);'
chk "$C/common/hash_sm3_portable.c" '	if (sm3_pseudoXOF_labeled(outlen * 8ULL, SCLOUDPLUS_HASH_LABEL_K, input,'
chk "$C/common/hash_sm3_portable.c" '		sm3_zero_output(output, scloudplus_G_bytes);'
chk "$C/avx2/hash_sm3_avx2.c" '			labeled = (uint8_t *)malloc(labeled_len);'
chk "$C/ref/sm3_reference.c" '	cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);'
chk "$C/common/pke.c" '	scloudplus_F(seed, scloudplus_pke_keygen_expand_bytes, alpha,'
chk "$C/common/kem.c" '	scloudplus_K(ss, scloudplus_ss, kc, scloudplus_ctx + scloudplus_hash_bytes);'
chk "$C/common/kem.c" '	scloudplus_K(ss, scloudplus_ss, ctx1, scloudplus_ctx + scloudplus_hash_bytes);'
echo 'source: F, G and K are void wrappers that zero their output on error; keygen/encaps/decaps return 0'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
need() { printf '%s\n' "$1" | grep -Fqx -- "$2" || bad "$3: missing '$2'"; }
for L in 128 192 256 384 512; do
    K="$I/Reference_Implementation/Scloudplus-$L/kem"
    gcc -O2 -std=gnu11 -w -fno-strict-aliasing -fwrapv -D_GNU_SOURCE -DSCLOUDPLUS_FAMILY_SM3 \
        -DSCLOUDPLUS_TIER_REFERENCE -DSCLOUDPLUS_REF_FAMILY_SM3 -I"$K" -I"$C/include" -I"$C/common" -I"$A" \
        -Wl,--wrap=malloc -o "$scratch/ref$L" "$here/reproduce_sm3_alloc_failure.c" "$K/KEM_AlgorithmInstance.c" \
        "$C/common/encode.c" "$C/common/kem.c" "$C/common/pke.c" "$C/common/sample.c" "$C/common/util.c" \
        "$C/ref/matrix_reference.c" "$C/ref/pack_reference.c" "$C/common/hash_sm3_portable.c" \
        "$C/ref/sm3_reference.c" "$A/kat_random.c" api/drng.c 2>"$scratch/cc" || { cat "$scratch/cc"; bad "reference $L build failed"; }
    "$scratch/ref$L" sizes | sed "s/^/Ref: /"
    out=$("$scratch/ref$L" 2>/dev/null) || bad "reference $L run failed"
    printf '%s\n' "$out" | sed "s/^/Ref: /"
    for w in \
        "keygen control rc=0,0 fired=0 pk1==pk2:0 sk1==sk2(pke part):0 pk1==attacker pk:0 attacker decaps sender's key:0" \
        "keygen F-fault rc=0,0 fired=2 pk1==pk2:1 sk1==sk2(pke part):1 pk1==attacker pk:1 attacker decaps sender's key:1" \
        'encaps control rc=0,0 fired=0 ss==K(0^h||ct):0 ss==0:0 receiver agrees:1' \
        'encaps G-fault rc=0,0 fired=1 ss==K(0^h||ct):1 ss==0:0 receiver agrees:0' \
        'encaps K-fault rc=0,0 fired=1 ss==K(0^h||ct):0 ss==0:1 receiver agrees:0' \
        'decaps control rc=0 fired=0 ss==0:0' \
        'decaps K-fault rc=0 fired=1 ss==0:1'; do
        need "$out" "L$L $w" "reference $L"
    done
    echo "ATTACK $id Scloudplus-$L-SM3 reference CONFIRMED: failed F allocation gives a fixed key pair that a third keygen reproduces and decapsulates; failed G gives ss = K(0^h||ct); failed K glue allocation gives ss = 0 in kem_enc and kem_dec; all return 0"
done
if ! grep -qw avx2 /proc/cpuinfo 2>/dev/null; then
    echo "SKIP $id AVX2: CPU has no AVX2 (reference sets confirmed above)"; exit 0
fi
for L in 128 192 256 384 512; do
    K="$I/Optimized_Implementation/Scloudplus-$L/kem"
    gcc -std=c99 -O3 -mavx2 -mbmi2 -mpopcnt -maes -funroll-loops -flto -w -DOVERRIDE_MALLOC \
        -DSCLOUDPLUS_FAMILY_SM3 -DSCLOUDPLUS_TIER_OPTIMIZED -DSCLOUDPLUS_BACKEND_AVX2 -DSCLOUDPLUS_AVX2_FAMILY_SM3 \
        -I"$K" -I"$C/include" -I"$C/common" -I"$A" -o "$scratch/avx$L" "$here/reproduce_sm3_alloc_failure.c" \
        "$K/KEM_AlgorithmInstance.c" "$C/common/encode.c" "$C/avx2/hash_sm3_avx2.c" "$C/common/kem.c" \
        "$C/avx2/matrix_avx2.c" "$C/ref/pack_reference.c" "$C/common/pke.c" "$C/common/sample.c" \
        "$C/common/util.c" "$C/avx2/sm3_avx2.c" "$C/avx2/sample_avx2.c" "$A/kat_random.c" "$A/drng.c" \
        2>"$scratch/cc" || { cat "$scratch/cc"; bad "AVX2 $L build failed"; }
    out=$("$scratch/avx$L" 2>/dev/null) || bad "AVX2 $L run failed"
    printf '%s\n' "$out" | grep -F -e 'K-fault' -e control | sed "s/^/AVX2: /"
    for w in \
        'encaps control rc=0,0 fired=0 ss==K(0^h||ct):0 ss==0:0 receiver agrees:1' \
        'encaps K-fault rc=0,0 fired=1 ss==K(0^h||ct):0 ss==0:1 receiver agrees:0' \
        'decaps control rc=0 fired=0 ss==0:0' \
        'decaps K-fault rc=0 fired=1 ss==0:1'; do
        need "$out" "L$L $w" "AVX2 $L"
    done
    echo "ATTACK $id Scloudplus-$L-SM3 AVX2 CONFIRMED: failed K glue allocation gives ss = 0 in kem_enc and kem_dec, both returning 0"
done
exit 0
