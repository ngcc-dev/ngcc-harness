#!/bin/sh
# kem-25 (NEV-D3 Karatsuba wrap, key recovery): a rejected honest ciphertext tells the
# attacker that, in one of the 128 NTT slots, the unreduced block-3/11 sums of poly_mont_mul
# left int16 for the secret f and the public ciphertext v. Conditioned on that event, the
# Montgomery products montgomery_reduce(f_k v_k) of the slot are larger than usual, which
# ranks candidates for each secret coefficient. This witness simulates the decapsulation
# oracle white-box for one slot of a pinned key: honest ciphertexts are uniform in [0,q) in
# the slot, so v is drawn uniformly and kept when the slot's product wraps; every kept v is
# re-checked against the unmodified poly_mont_mul. From these rejections alone the driver
# recovers all 16 NTT-domain secret coefficients of the slot (slot known, as when the
# attacker has tagged rejections by slot); a control run on uniform non-wrapping v must
# fail. Reference and AVX2 trees, Makefile flags, PARAMS 9, USE_ICCS.
# NGCC_LONG=1 adds runs in which every genuine rejection is mixed with 15 uniform decoys
# (rejections caused by other slots), recovering the middle coefficients without knowing
# the slot and the outer ones after tagging by |C| >= 12000.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-25-8
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: the wrap generator needs an AVX2 CPU"; exit 77; }
echo 'int main(void){return 0;}' | gcc -fopenmp -x c -o /dev/null - 2>/dev/null || { echo "SKIP $id: gcc without OpenMP"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl='kem-25/Implementations'
ref="$impl/Reference_Implementation/NEV-D3"
avx="$impl/Optimized_Implementation/avx2/NEV-D3"
[ -d "$ref" ] || bad 'reference NEV-D3 tree not found'
driver="$here/reproduce_d3_wrap_recovery.c"
[ -f "$driver" ] || bad 'driver not found'

has() { tr -d '\r' <"$1" | grep -Fq -- "$2" || bad "$1: expected line not found: $2"; }
has "$ref/poly.c" 'r[3 * NTT_DIM + i] = t[5];'
has "$ref/poly.c" 't0[8 * NTT_DIM + i] = (t0[8 * NTT_DIM + i] + t1[i]);'
has "$ref/poly.c" 't2[i] = (t1[8 * NTT_DIM + i] + t2[i]);'
has "$ref/poly.c" 't2[i * NTT_DIM + j] = montgomery_reduce(t2[i * NTT_DIM + j] * NTT_Y[j]);'
has "$ref/owpke.c" 'poly_mont_mul(&t, &f, &v);'
has "$ref/cca.c" 'fail = verify(ct, cmp, PKE_OW_CT_BYTES);'
has "$avx/poly.c" '_mm256_store_si256((__m256i*) & r[3 * NTT_DIM + 16 * i], t[5]);'
has "$avx/poly.c" 'mont_mul8(t1, t0, t1);'
echo 'source: decapsulation multiplies f by v with unreduced 16-bit block-3/11 sums; kem_cca_dec returns 1 on rejection'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
src='poly.c ntt.c owpke.c verify.c sample.c pack.c cca.c cpa.c symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c kat_test/rng.c kat_test/drng.c'
build() { # name dir flags extra
    o="$scratch/$1.o"; mkdir -p "$o"
    inc="-DPARAMS=9 -DUSE_ICCS -I$2 -I$2/symmetrics -I$2/kat_test -w"
    for f in $src; do
        gcc $3 $inc -c "$2/$f" -o "$o/$(echo "$f" | tr / _).o" || return 1
    done
    gcc -O3 -mavx2 -fopenmp -std=gnu99 $4 $inc -c "$driver" -o "$o/drv.o" || return 1
    gcc -fopenmp -o "$scratch/$1" "$o"/*.o -lm
}
rf='-O3 -march=native -fomit-frame-pointer -std=c99'
af='-Wno-incompatible-pointer-types -mavx2 -mpopcnt -mbmi2 -msse2 -march=native -mtune=native -O3 -fomit-frame-pointer -std=c99'
build ref "$ref" "$rf" '' >"$scratch/ref.log" 2>&1 &
build avx2 "$avx" "$af" '-DIS_AVX2' >"$scratch/avx2.log" 2>&1 &
wait
for b in ref avx2; do [ -x "$scratch/$b" ] || { cat "$scratch/$b.log"; bad "$b build failed"; }; done

for b in ref avx2; do
    out=$("$scratch/$b" selftest $b) || bad "$b selftest: $out"
    echo "$b $out"
done
echo 'control: the block-3/11 wrap test agrees with the unmodified poly_mont_mul on every near-boundary product'

run() { # impl key slot nwraps D tag seed
    "$scratch/$1" recover "$@" >"$scratch/out" 2>&1; rc=$?
    cat "$scratch/out"
    [ $rc = 0 ] || bad "$1 key $2 slot $3: recovery incomplete"
}
run ref 1 0 150 1 0 11
echo "ATTACK $id ref CONFIRMED: 150 rejections of one slot give all 16 secret NTT coefficients of that slot"
run avx2 2 5 150 1 0 12
echo "ATTACK $id avx2 CONFIRMED: 150 rejections of one slot give all 16 secret NTT coefficients of that slot"
for b in ref avx2; do
    out=$("$scratch/$b" control $b 1 0 150 21) || bad "control recovered the slot: $out"
    echo "$out"
done
echo 'control: uniform samples that do not wrap recover fewer than 16 coefficients'

if [ "${NGCC_LONG:-0}" = 1 ]; then
    run ref 3 77 1000 16 12000 31
    echo "ATTACK $id ref-diluted CONFIRMED: 1,000 rejections of the slot among 16,000 give all 16 coefficients"
    run avx2 4 40 1000 16 12000 32
    echo "ATTACK $id avx2-diluted CONFIRMED: 1,000 rejections of the slot among 16,000 give all 16 coefficients"
fi
exit 0
