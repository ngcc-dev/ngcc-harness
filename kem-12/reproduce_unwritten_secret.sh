#!/bin/sh
# kem-12-5: CTL's EXPAND (api.c:56-68) allocates 16 + seed_len bytes and
# returns from a void function without writing dst if that malloc fails.
# make_secret (api.c:172-178) is the last step of encapsulate_explicit_seed
# (api.c:708-710) and decapsulate (api.c:789-790), which return 0 after it,
# so kem_enc and kem_dec return 0 with the shared-secret buffer unwritten.
# For CTL-257-512, -769-1024 and -3329-2048 (reference, the candidate
# Makefile's flags, GCC), the driver fails exactly that allocation and checks
# that the call returns 0 and that the caller's buffer (pre-filled with 0x5A
# or 0x00) is unchanged, for encapsulation, decapsulation of an honest
# ciphertext and decapsulation of a tampered one. Controls: unfaulted round
# trip; failing the wrapper's own first malloc returns -1.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-12-5
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_unwritten_secret.c
[ -f "$drv" ] || bad "driver $drv missing"
R="kem-12/Implementations and Test_Vectors/KEM-CTL-x86-Reference_Implementation/crypto_kem/Implementations"
for s in 257-512 769-1024 3329-2048; do
    A="$R/CTL-$s/api.c"
    [ -f "$A" ] || bad "$A not found"
    grep -Fq '	uint8_t *tmp = (uint8_t *)malloc(tmp_len);' "$A" || bad "$A EXPAND malloc differs"
    grep -Fq '	pseudoXOF(dst_len * 8, tmp, tmp_len * 8, dst);' "$A" || bad "$A EXPAND pseudoXOF differs"
    grep -Fq '	make_secret(secret, secret_len, m, LVLBYTES, 1);' "$A" || bad "$A encapsulate differs"
    grep -Fq '	make_secret(secret, secret_len, m, sizeof m, d + 1);' "$A" || bad "$A decapsulate differs"
    [ "$(sed -n '/^static inline void EXPAND/,/^}/p' "$A" | grep -Fc 'return;')" = 1 ] || bad "$A EXPAND early return differs"
done
echo "source: EXPAND returns without writing on a failed malloc; make_secret is void and encapsulate/decapsulate return 0 after it"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
printf '#include <gmp.h>\n#include <quadmath.h>\nint main(void){mpz_t a; mpz_init(a); return 0;}\n' >"$scratch/t.c"
gcc "$scratch/t.c" -o "$scratch/t" -lquadmath -lgmp >/dev/null 2>&1 || { echo "SKIP $id: GMP or libquadmath unavailable"; exit 77; }
build() { # set apisuffix
    d="$R/CTL-$1"
    (cd "$d" && gcc -D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I. -o "$scratch/ctl$1" "$drv" \
        api_$2.c codec.c fft.c fnr.c kem257.c kem769.c kem3329.c ntru_utils.c ng_fxp.c ng_mp31.c ng_ntru.c \
        ng_poly.c ng_zint31.c sha3.c modqp.c prng.c auxfunc.c drng.c ntru_solver.c keygen.c \
        KEM_AlgorithmInstance.c -Wl,--wrap=malloc -lquadmath -lgmp -lm) >"$scratch/cc$1" 2>&1
}
build 257-512 257_512 & build 769-1024 769_1024 & build 3329-2048 3329_2048 & wait
for s in 257-512 769-1024 3329-2048; do
    [ -x "$scratch/ctl$s" ] || { cat "$scratch/cc$s"; bad "CTL-$s build failed"; }
    out=$("$scratch/ctl$s" 2>/dev/null) || bad "CTL-$s run failed"
    echo "$out" | sed "s/^/CTL-$s: /"
    exp() { echo "$out" | grep -Eq -- "$1" || bad "CTL-$s: expected /$1/"; }
    sz=$(echo "$out" | sed -n 's/.*target_size=\([0-9]*\) .*/\1/p')
    exp ' clean: enc rc=0 mallocs=([0-9]+) target=#[0-9]+; dec rc=0 .* keys_agree=1; tampered dec rc=0 .* rejection_key_differs=1$'
    # make_secret's buffer is followed only by pseudoXOF's two buffers
    echo "$out" | head -1 | grep -Eq 'enc rc=0 mallocs=([0-9]+) target=#([0-9]+);' || bad "CTL-$s: clean line"
    ne=$(echo "$out" | head -1 | sed -n 's/.*enc rc=0 mallocs=\([0-9]*\) target=#\([0-9]*\);.*/\1 \2/p')
    set -- $ne; [ $(($1 - 3)) = "$2" ] || bad "CTL-$s: target is not the third-from-last allocation"
    for fill in 0x5A 0x00; do
        exp "^fault=enc, wrapper's own first malloc \(control\) #0/1 size=[0-9]+ fill=$fill: rc=-1 ss_unwritten=1$"
        exp "^fault=dec, wrapper's own first malloc \(control\) #0/[0-9]+ size=[0-9]+ fill=$fill: rc=-1 ss_unwritten=1$"
        for what in "enc, EXPAND" "dec, EXPAND" "dec tampered ct, EXPAND"; do
            exp "^fault=$what malloc in make_secret #[0-9]+/[0-9]+ size=$sz fill=$fill: rc=0 ss_unwritten=1$"
        done
    done
    echo "ATTACK $id CTL-$s CONFIRMED: when CTL's own ${sz}-byte EXPAND allocation in make_secret fails, kem_enc and kem_dec (honest or tampered ciphertext) return 0 and leave the caller's shared-secret buffer unwritten"
done
exit 0
