#!/bin/sh
# kem-16-3: HARE's own symmetric wrappers (_shared/hare_core/common/
# symmetric_api_pkc.c) return void and write zeros when their malloc fails
# (:118-125 xof_get_bytes, :179-183 hash_i, :207-211 hash_g) or when pseudoXOF
# reports an error (:133-138, :190-193, :218-221). crypto_kem_keypair and
# crypto_kem_enc return 0 regardless (kem.c:83, :151).
# For HARE-128/256/384/512, reference (CMake reference flags) and optimized
# x86 (CMake x86 flags) builds of the unmodified sources, the driver fails one
# allocation inside a chosen wrapper call and checks:
#  - keygen, xof_get_bytes(seed_PKE) (own malloc :118, or the helper's :486):
#    same pk for two DRBG seeds, pk == HARE-PKE.KeyGen(0), and an attacker key
#    built from KeyGen(0) decapsulates an honest sender's key;
#  - keygen, hash_i (own malloc :179): same pk, and the attacker key with
#    dk_PKE = 0 decapsulates an honest sender's key;
#  - enc, hash_g (own malloc :207): rc 0 with K = 0, receiver rejects.
# Unfaulted controls must show none of this.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-16-3
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_keygen_alloc_failure.c
[ -f "$drv" ] || bad "driver $drv missing"
R="kem-16/Implementations and Test_Vectors/Implementations"
C="$R/_shared/hare_core"
S="$C/common/symmetric_api_pkc.c"
[ -f "$S" ] || bad "$S not found"
[ -f api/auxfunc.c ] || bad "api/auxfunc.c not found"
chk() { grep -Fq -- "$2" "$1" || bad "$1 differs: '$2' not found"; }
[ "$(grep -Fc 'framed = (uint8_t *)malloc(1u + SEED_BYTES);' "$S")" = 2 ] || bad "$S framing mallocs differ"
chk "$S" 'framed = (uint8_t *)malloc(in_len);'
chk "$S" 'memset(output, 0, output_size);'
chk "$S" 'memset(output, 0, 2u * SEED_BYTES);'
chk "$S" 'memset(output, 0, out_len);'
chk "$S" 'void xof_get_bytes(shake256_xof_ctx *xof_ctx, uint8_t *output, uint32_t output_size) {'
chk "$C/common/kem.c" 'xof_get_bytes(&ctx_kem, seed_pke, SEED_BYTES);'
chk "$C/common/kem.c" 'hash_g(K_theta, hash_ek_kem, m, c_kem_t.salt);'
chk "$C/ref/hqc.c" 'hash_i(keypair_seed, seed);'
chk api/auxfunc.c 'cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);'
[ "$(sed -n '/^int crypto_kem_keypair/,/^}/p' "$C/common/kem.c" | grep -c 'return 0;')" = 1 ] || bad "kem.c keypair return differs"
echo "source: symmetric_api_pkc.c zeroes outputs on a failed malloc or pseudoXOF error and returns void; crypto_kem_keypair/crypto_kem_enc return 0"

opt_ok=1
for f in avx2 pclmulqdq; do grep -qw $f /proc/cpuinfo 2>/dev/null || opt_ok=0; done
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
WRAP="-Wl,--wrap=malloc,--wrap=xof_get_bytes,--wrap=hash_i,--wrap=hash_g"
build() { # kind level
    if [ "$1" = ref ]; then
        I="$R/Reference_Implementation/HARE-$2/kr"
        set -- "$1" "$2" "$C"/common/*.c "$C"/ref/*.c
        flags="-std=c99 -O2 -w"
    else
        I="$R/Optimized_Implementation/HARE-$2/kr"
        set -- "$1" "$2" "$C"/common/*.c "$C/ref/compression_kr.c" "$C/ref/hqc.c" "$C/ref/parsing.c" \
            "$C"/x86_64/avx256/*.c
        flags="-std=c99 -O3 -march=x86-64 -mavx2 -mpclmul -fomit-frame-pointer -w -DHARE_X86_OPTIMIZED=1 \
-DHARE_X86_AVX2_VECTOR=1 -DHARE_X86_PCLMUL_GF=1 -DHARE_X86_PCLMUL_GF2X=1 -DHARE_X86_SELECTED_GF2X=1 \
-DHARE_X86_AVX2_RM=1 -DHARE_X86_RS_ERASURE=1"
    fi
    k=$1; l=$2; shift 2
    # shellcheck disable=SC2086
    gcc $flags -DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1 -I"$I" -I"$C/common" -I"$C/ref" \
        -I"$C/x86_64/avx256" -Iapi "$drv" "$@" "$I/KEM_AlgorithmInstance.c" api/auxfunc.c api/drng.c \
        $WRAP -o "$scratch/$k$l" >"$scratch/cc_$k$l" 2>&1
}
builds="ref128 ref256 ref384 ref512"
[ $opt_ok = 1 ] && builds="$builds opt128 opt256 opt384 opt512" || echo "note: CPU lacks AVX2/PCLMUL; optimized trees not run"
n=0
for b in $builds; do
    build "${b%???}" "${b#???}" &
    n=$((n + 1)); [ $((n % 3)) = 0 ] && wait
done
wait
for b in $builds; do
    L=${b#???}; kind=reference; [ "${b%???}" = opt ] && kind=optimized
    [ -x "$scratch/$b" ] || { cat "$scratch/cc_$b"; bad "HARE-$L $kind build failed"; }
    out=$("$scratch/$b" 2>/dev/null) || bad "HARE-$L $kind run failed"
    echo "$out" | sed "s/^/HARE-$L $kind: /"
    sb=$(echo "$out" | sed -n '1s/.*SEED_BYTES=\([0-9]*\).*/\1/p')
    g=$((1 + 3 * sb))   # hash_g framing buffer: 1 + SEED + PARAM_SECURITY + SALT bytes, all equal here
    exp() { echo "$out" | grep -Fq -- "$1" || bad "HARE-$L $kind: expected '$1'"; }
    exp "keygen fault=none (control) failed=0,0 size=0 rc=0,0 same_pk_two_seeds=0 pk==KeyGen_PKE(0)=0 owner_dec_ok=1 attacker(dk=KeyGen_PKE(0).dk)=0 attacker(dk=0)=0"
    exp "keygen fault=xof_get_bytes(seed_PKE) malloc#1 failed=1,1 size=$((sb + 1)) rc=0,0 same_pk_two_seeds=1 pk==KeyGen_PKE(0)=1 owner_dec_ok=1 attacker(dk=KeyGen_PKE(0).dk)=1 attacker(dk=0)=0"
    exp "keygen fault=xof_get_bytes(seed_PKE) malloc#3 failed=1,1 size=$((sb + 5)) rc=0,0 same_pk_two_seeds=1 pk==KeyGen_PKE(0)=1 owner_dec_ok=1 attacker(dk=KeyGen_PKE(0).dk)=1 attacker(dk=0)=0"
    exp "keygen fault=hash_i malloc#1 failed=1,1 size=$((sb + 1)) rc=0,0 same_pk_two_seeds=1 pk==KeyGen_PKE(0)=0 owner_dec_ok=1 attacker(dk=KeyGen_PKE(0).dk)=0 attacker(dk=0)=1"
    for s in 50 51; do
        exp "enc fault=none (control) seed=$s failed=0 size=0 rc=0 K_all_zero=0 receiver_rc=0 receiver_same_K=1"
        exp "enc fault=hash_g malloc#1 seed=$s failed=1 size=$g rc=0 K_all_zero=1 receiver_rc=-1 receiver_same_K=0"
    done
    echo "ATTACK $id HARE-$L $kind CONFIRMED: HARE's own $((sb + 1))-byte framing malloc failing in key generation (symmetric_api_pkc.c:118 or :179) returns 0 with a fixed key pair that a public-data attacker key decapsulates; its $g-byte hash_g malloc (:207) gives K = 0 with rc 0"
done
exit 0
