#!/bin/sh
# kem-25 (NEV-D3 Karatsuba wrap): poly_mont_mul for PARAM_N/NTT_DIM == 16 adds
# unreduced mont_mul8 blocks 3 and 11 in 16-bit arithmetic. In decapsulation both
# operands (the secret f and the ciphertext v) lie in [0, q), and in about one
# product in a million a sum leaves [-32768, 32767] and wraps. 2^16 is not a
# multiple of q = 3329, so decryption fails and kem_cca_dec rejects an honest
# ciphertext with status 1.
#
# Builds the reference and AVX2 NEV-D3 trees (PARAMS 9, USE_ICCS, Makefile flags)
# and copies in which owpke.c calls an exact product instead. Requires: exact and
# submitted products agree on small operands; one pinned honest round trip per
# tree is rejected by the submitted build while its neighbours pass and the exact
# copy, given the same keys and ciphertext, returns the encapsulated key; one
# pinned reference key generation yields a public key under which honest round
# trips fail, while the exact copy derives the same secret key and a working public
# key; products of a real secret key with uniform ciphertexts wrap, only in blocks
# 3 and 11. NGCC_LONG=1 repeats the full count: 6 keys x 5,000,000 products per tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-25-8
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl='kem-25/Implementations'
ref="$impl/Reference_Implementation/NEV-D3"
avx="$impl/Optimized_Implementation/avx2/NEV-D3"
[ -d "$ref" ] || bad 'reference NEV-D3 tree not found'
driver="$here/reproduce_d3_karatsuba_wrap.c"
[ -f "$driver" ] || bad 'driver not found'

has() { tr -d '\r' <"$1" | grep -Fq -- "$2" || bad "$1: expected line not found: $2"; }
has "$ref/poly.c" 'r[7 * NTT_DIM + i] = barrett_reduce(t1[3 * NTT_DIM + i] - r[3 * NTT_DIM + i] - r[11 * NTT_DIM + i]);'
has "$ref/poly.c" 'r[3 * NTT_DIM + i] = t[5];'
has "$ref/poly.c" 't0[8 * NTT_DIM + i] = (t0[8 * NTT_DIM + i] + t1[i]);'
has "$ref/poly.c" 't2[i] = (t1[8 * NTT_DIM + i] + t2[i]);'
has "$ref/owpke.c" 'poly_mont_mul(&t, &f, &v);'
has "$ref/cca.c" 'fail = verify(ct, cmp, PKE_OW_CT_BYTES);'
has "$avx/poly.c" '_mm256_store_si256((__m256i*) & r[3 * NTT_DIM + 16 * i], t[5]);'
has "$avx/poly.c" '_mm256_store_si256((__m256i*) & r->coeffs[(8 + i) * NTT_DIM + 16 * j], v[1]);'
has "$avx/owpke.c" '#if PARAM_Q == 1409 && PARAM_N / NTT_DIM == 32'
echo 'source: blocks 3 and 11 of mont_mul8 stay unreduced; poly_mont_mul(&t, &f, &v) in ow_pke_dec; explicit rejection in kem_cca_dec'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
src='ntt.c owpke.c verify.c sample.c pack.c cca.c cpa.c symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c kat_test/rng.c kat_test/drng.c'
build() { # name dir flags exact(0/1)
    o="$scratch/$1.o"; mkdir -p "$o"
    inc="-DPARAMS=9 -DUSE_ICCS -I$2 -I$2/symmetrics -I$2/kat_test -w"
    for f in $src; do
        gcc $3 $inc -c "$2/$f" -o "$o/$(echo "$f" | tr / _).o" || return 1
    done
    if [ "$4" = 1 ]; then
        gcc $3 $inc -Dpoly_mont_mul=cand_poly_mont_mul -c "$2/poly.c" -o "$o/poly.o" &&
            gcc $3 $inc -DEXACT_MUL -c "$driver" -o "$o/drv.o" || return 1
    else
        gcc $3 $inc -c "$2/poly.c" -o "$o/poly.o" && gcc $3 $inc -c "$driver" -o "$o/drv.o" || return 1
    fi
    gcc $3 -o "$scratch/$1" "$o"/*.o
}
rf='-O3 -march=native -fomit-frame-pointer -std=c99'
af='-Wno-incompatible-pointer-types -mavx2 -mpopcnt -mbmi2 -msse2 -march=native -mtune=native -O3 -fomit-frame-pointer -std=c99'
fams=ref
build ref "$ref" "$rf" 0 >"$scratch/ref.log" 2>&1 &
build refx "$ref" "$rf" 1 >"$scratch/refx.log" 2>&1 &
if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo 2>/dev/null; then
    fams='ref avx2'
    build avx2 "$avx" "$af" 0 >"$scratch/avx2.log" 2>&1 &
fi
wait
[ "$fams" = ref ] || build avx2x "$avx" "$af" 1 >"$scratch/avx2x.log" 2>&1
for f in $fams; do
    for b in $f ${f}x; do
        [ -x "$scratch/$b" ] || { cat "$scratch/$b.log"; bad "$b build failed"; }
        out=$("$scratch/$b" selftest) || bad "$b: $out"
    done
done
echo 'control: submitted and exact products agree on 1,000 small-operand products in every build'
[ "$fams" = ref ] && echo "SKIP $id avx2: no AVX2/BMI2 CPU; reference only"

pinned() { # family key enc
    f=$1; k=$2; t=$3; p=$((t - 1))
    "$scratch/$f" trip "$k" "$p" 3 >"$scratch/u" || bad "$f trip failed"
    "$scratch/${f}x" trip "$k" "$p" 3 >"$scratch/x" || bad "${f}x trip failed"
    sed -n 2p "$scratch/u" | grep -q "dec=1 same_key=0 fv_wrap=1 block=\(3\|11\) " ||
        bad "$f key $k enc $t not rejected through a block-3/11 wrap: $(sed -n 2p "$scratch/u")"
    for n in 1 3; do
        sed -n ${n}p "$scratch/u" | grep -q 'dec=0 same_key=1 fv_wrap=0$' || bad "$f neighbour failed: $(sed -n ${n}p "$scratch/u")"
    done
    for n in 1 2 3; do
        sed -n ${n}p "$scratch/x" | grep -q 'dec=0 same_key=1 ' || bad "${f}x did not round-trip: $(sed -n ${n}p "$scratch/x")"
        [ "$(sed -n ${n}p "$scratch/u" | cut -d' ' -f3-5)" = "$(sed -n ${n}p "$scratch/x" | cut -d' ' -f3-5)" ] ||
            bad "$f and ${f}x saw different keys or ciphertexts"
    done
    sed -n 2p "$scratch/u"
    echo "ATTACK $id $f CONFIRMED: honest ciphertext key=$k enc=$t rejected (dec=1); the exact-product copy returns the encapsulated key for the same pk and ct, and enc=$p, $((t + 1)) pass"
}
pinned ref 1 499476
[ "$fams" = ref ] || pinned avx2 2 1117410

# key generation: h = invf * g wraps for this seed in the reference, giving a public key
# that no honest ciphertext decapsulates under; the exact copy derives the same f
"$scratch/ref" trip 295969 0 3 >"$scratch/u" || bad 'ref keygen trip failed'
"$scratch/refx" trip 295969 0 3 >"$scratch/x" || bad 'refx keygen trip failed'
[ "$(grep -c 'dec=1 same_key=0' "$scratch/u")" = 3 ] || bad "ref key 295969 is not broken: $(cat "$scratch/u")"
[ "$(grep -c 'dec=0 same_key=1' "$scratch/x")" = 3 ] || bad "refx key 295969 does not round-trip: $(cat "$scratch/x")"
[ "$(head -n 1 "$scratch/u" | cut -d' ' -f4)" = "$(head -n 1 "$scratch/x" | cut -d' ' -f4)" ] || bad 'ref and refx secret keys differ'
[ "$(head -n 1 "$scratch/u" | cut -d' ' -f3)" != "$(head -n 1 "$scratch/x" | cut -d' ' -f3)" ] || bad 'ref and refx public keys agree'
echo "ATTACK $id ref-keygen CONFIRMED: key seed 295969 gives a public key under which 3 of 3 honest round trips fail; the exact-product copy derives the same secret key, a different public key, and 3 of 3 succeed"

rate() { # family key ncalls
    "$scratch/$1" mulrate "$2" 1 "$3" 12345 >"$scratch/r" || bad "$1 mulrate failed"
    tail -n 1 "$scratch/r"
    tail -n 1 "$scratch/r" | grep -q '^mulrate: [1-9][0-9]* of [0-9]* products wrap, 0 outside blocks 3 and 11$' ||
        bad "$1: expected wraps only in blocks 3 and 11"
}
rate ref 3 700000
[ "$fams" = ref ] || rate avx2 0 500000
echo "ATTACK $id NEV-D3 CONFIRMED: real secret keys times uniform ciphertexts wrap in blocks 3 and 11 of poly_mont_mul"

if [ "${NGCC_LONG:-0}" = 1 ]; then
    for f in $fams; do
        for k in 0 2 4; do "$scratch/$f" mulrate $k 2 5000000 12345 >"$scratch/long-$f-$k" & done
    done
    wait
    for f in $fams; do
        cat "$scratch"/long-$f-* | awk -v f="$f" '/^mulrate:/ { w += $2; n += $4; o += $7 }
            END { printf "long %s: %d of %d decapsulation products wrap (%.2e), %d outside blocks 3 and 11\n", f, w, n, w / n, o }'
    done
fi
exit 0
