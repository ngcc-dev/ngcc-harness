#!/bin/sh
# kem-17-9: HEP-QC's wrappers in common/symmetric.c (xof_init :43,
# xof_proc :114-115, hash_g :69) and hep_qc_pke_keygen (PKE_HEP_QC.c:44)
# ignore the status of the contest pseudoXOF/pseudohash, which return an
# error without writing their output when their first malloc fails
# (auxfunc.c:486, :229). kem_keygen and kem_enc return 0 regardless
# (KEM_HEP_QC.c:107, :162).
# For HEP-QC-1/3/5/7 (reference, Makefile flags), the driver fails the
# first malloc inside one chosen helper call and checks, against unfaulted
# controls, that key generation returns a fixed key pair that a public-data
# attacker key decapsulates, and that encapsulation returns 0 with a key
# computable from pk and ct (m = 0) or equal to zero. The global PRNG is
# not seeded (kem-17-1 is untouched): successive key generations differ
# without the fault.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-17-9
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_helper_status_dropped.c
[ -f "$drv" ] || bad "driver $drv missing"
I=kem-17/Implementations/Implementations
[ -f "$I/common/symmetric.c" ] || bad "$I/common/symmetric.c not found"
chk() { grep -Fq -- "$2" "$1" || bad "$1 differs: '$2' not found"; }
chk "$I/common/symmetric.c" '    pseudoXOF(CTX_LEN * 8, seed, seed_size * 8, (unsigned char *)xof_ctx->ctx);'
chk "$I/common/symmetric.c" '    pseudoXOF(outlen * 8, aux, sizeof(aux) * 8, (unsigned char *)h);'
chk "$I/common/symmetric.c" '    pseudohash((SHARED_SECRET_BYTES + SEED_BYTES) * 8, msg, sizeof(msg) * 8, output);'
chk "$I/ref/PKE_HEP_QC.c" '    pseudohash(SEED_BYTES * 2 * 8, seed, SEED_BYTES * 8, keypair_seed);'
chk "$I/ref/KEM_HEP_QC.c" '    uint8_t seed_kem[SEED_BYTES] = {0};'
chk "$I/ref/KEM_HEP_QC.c" '    shake256_xof_ctx ctx_kem = {0};'
chk "$I/ref/KEM_HEP_QC.c" '    uint8_t m[PARAM_SECURITY_BYTES] = {0};'
chk api/auxfunc.c 'cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);'
chk api/auxfunc.c 'cascade_0200_msg = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 2);'
echo "source: symmetric.c and hep_qc_pke_keygen discard pseudoXOF/pseudohash statuses; kem_keygen/kem_enc return 0"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
build() {
    d=$I/ref/hep-qc-$1
    gcc -std=c99 -O2 -w -DHEP_QC_ARCH_REF=1 -I"$I/common" -I"$I/common/hep-qc-$1" -I"$I/ref" -I"$d" -Iapi \
        "$drv" "$I/ref/KEM_HEP_QC.c" "$I/ref/PKE_HEP_QC.c" "$I/common/code.c" "$I/common/crypto_memset.c" \
        "$I/common/fft.c" "$I/common/gf.c" "$I/common/gf2x.c" "$I/common/parsing.c" "$I/common/reed_muller.c" \
        "$I/common/reed_solomon.c" "$I/common/symmetric.c" "$I/common/vector.c" api/auxfunc.c api/drng.c \
        -Wl,--wrap=malloc,--wrap=pseudoXOF,--wrap=pseudohash -o "$scratch/hep$1" >"$scratch/cc$1" 2>&1
}
build 1 & build 3 & build 5 & wait; build 7
run() { "$scratch/hep$1" >"$scratch/out$1" 2>/dev/null; echo $? >"$scratch/rc$1"; }
for L in 1 3 5 7; do [ -x "$scratch/hep$L" ] || { cat "$scratch/cc$L"; bad "HEP-QC-$L build failed"; }; done
run 7 & run 1 & run 3 & wait; run 5
for L in 1 3 5 7; do
    [ "$(cat "$scratch/rc$L")" = 0 ] || bad "HEP-QC-$L run failed"
    out=$(cat "$scratch/out$L")
    echo "$out" | sed "s/^/HEP-QC-$L: /"
    exp() { echo "$out" | grep -Fq -- "$1" || bad "HEP-QC-$L: expected '$1'"; }
    exp "keygen fault=none (control) size=0,0 rc=0,0 helper_rc=0,0 same_pk_two_calls=0 owner_dec_ok=1 attacker(seed_kem=0)=0 attacker(ctx_kem=0)=0 attacker(dk=0)=0"
    exp "keygen fault=pseudoXOF#1 seed_kem output size=212,212 rc=0,0 helper_rc=-2,-2 same_pk_two_calls=1 owner_dec_ok=1 attacker(seed_kem=0)=1 attacker(ctx_kem=0)=0 attacker(dk=0)=0"
    exp "keygen fault=pseudoXOF#3 xof_init(ctx_kem) size=36,36 rc=0,0 helper_rc=-2,-2 same_pk_two_calls=1 owner_dec_ok=1 attacker(seed_kem=0)=0 attacker(ctx_kem=0)=1 attacker(dk=0)=0"
    exp "keygen fault=pseudohash#1 I(seed_pke) size=34,34 rc=0,0 helper_rc=-2,-2 same_pk_two_calls=1 owner_dec_ok=1 attacker(seed_kem=0)=0 attacker(ctx_kem=0)=0 attacker(dk=0)=1"
    exp "enc fault=none (control) size=0 rc=0 helper_rc=0 K_all_zero=0 receiver_rc=0 receiver_same_K=1 public_K(m=0)=0 public_K(m=salt)=0"
    exp "enc fault=pseudoXOF#1 m output size=212 rc=0 helper_rc=-2 K_all_zero=0 receiver_rc=0 receiver_same_K=1 public_K(m=0)=1 public_K(m=salt)=0"
    [ $L = 1 ] && exp "enc fault=pseudoXOF#2 PRNG state after m size=212 rc=0 helper_rc=-2 K_all_zero=0 receiver_rc=0 receiver_same_K=1 public_K(m=0)=0 public_K(m=salt)=1"
    echo "$out" | grep -Eq "enc fault=pseudohash#1 G size=[0-9]+ rc=0 helper_rc=-2 K_all_zero=1 receiver_rc=0 receiver_same_K=0 " || bad "HEP-QC-$L: G fault"
    echo "ATTACK $id HEP-QC-$L CONFIRMED: one failed helper allocation makes kem_keygen return 0 with a fixed key pair that a public-data key decapsulates, and kem_enc return 0 with K = G(H(pk) || 0 || salt) or K = 0"
done
exit 0
