#!/bin/sh
# kex-07 (AVX2 NEV-AKE-R3): ow_kem_enc_internal and ow_kem_dec pass operands in
# [0, q) straight to poly_mont_mul (owkem.c:49-57, 73-75), whose 32-slot
# Karatsuba (poly.c:2393ff, via mont_mul16/8/4) adds the 32 coefficients of one
# NTT lane in int16_t.  With q = 1409 such a sum can exceed 32767 and wrap.
# owpke.c:146-148 and :172-175 reduce the operands first; owkem.c does not.
#
# Builds the AVX2 tree with the Makefile flags (-DPARAMS=6 -DUSE_ICCS, plus
# -fPIC -shared), the same tree with the owpke.c guards copied into owkem.c,
# and the reference tree.  Pinned honest AVX2 sessions with a lane sum above
# 32767 in pk~, ct~ or sk~ derive different keys; the guarded copy and the
# reference agree.  A 10,000-session sweep (5 processes) matches every AVX2
# failure to such a lane sum.  NGCC_LONG=1 adds 56,000 sessions on 14 processes.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-07-6
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks AVX2"; exit 77; }
base='kex-07/Implementations and Test_Vectors/Implementations'
o="$base/Optimized_Implementation/avx2/NEV-AKE-R3"
r="$base/Reference_Implementation/NEV-AKE-R3"
[ -d "$o" ] && [ -d "$r" ] || bad 'NEV-AKE-R3 trees not found'
driver="$here/reproduce_owkem_overflow.c"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

line() { sed -n "$2p" "$1" | tr -d '\r' | sed 's/^[[:space:]]*//'; }
[ "$(line "$o/owkem.c" 49)" = 'poly_frombytes(&h, pk);' ] && [ "$(line "$o/owkem.c" 55)" = 'poly_ntt(&m);' ] &&
    [ "$(line "$o/owkem.c" 57)" = 'poly_mont_mul(&v, &h, &r);' ] || bad "$o/owkem.c:49-57 changed"
[ "$(line "$o/owkem.c" 73)" = 'poly_frombytes(&f, sk);' ] && [ "$(line "$o/owkem.c" 74)" = 'poly_frombytes(&v, ct);' ] &&
    [ "$(line "$o/owkem.c" 75)" = 'poly_mont_mul(&t, &f, &v);' ] || bad "$o/owkem.c:73-75 changed"
[ "$(line "$o/owpke.c" 146)" = '#if PARAM_Q == 1409 && PARAM_N / NTT_DIM == 32' ] && [ "$(line "$o/owpke.c" 147)" = 'poly_reduce(&h);' ] &&
    [ "$(line "$o/owpke.c" 172)" = '#if PARAM_Q == 1409 && PARAM_N / NTT_DIM == 32' ] && [ "$(line "$o/owpke.c" 173)" = 'poly_reduce(&f);' ] &&
    [ "$(line "$o/owpke.c" 174)" = 'poly_reduce(&v);' ] || bad "$o/owpke.c guards changed"
[ "$(line "$o/poly.c" 2393)" = '#elif PARAM_N/NTT_DIM == 32' ] || bad "$o/poly.c:2393 changed"
sed -n '71,80p' "$o/params.h" | tr -d '\r' | grep -q '^#define PARAM_Q 1409' && sed -n '71,80p' "$o/params.h" | grep -q '^#define NTT_DIM 64' ||
    bad 'PARAMS 6 block changed'
[ ! -f "$o/Makefile" ] || grep -q -- '-DPARAMS=6 -DUSE_ICCS' "$o/Makefile" || bad 'Makefile no longer builds PARAMS=6'
echo 'source: owkem.c:57 and :75 multiply unreduced operands; owpke.c:146-148 and :172-175 reduce them for q = 1409, 32 slots per lane'

mkdir -p "$scratch/fix"
awk '{print} /^     poly_ntt\(&m\);/ {print "#if PARAM_Q == 1409 && PARAM_N / NTT_DIM == 32"; print "     poly_reduce(&h);"; print "#endif"}
     /^     poly_frombytes\(&v, ct\);/ {print "#if PARAM_Q == 1409 && PARAM_N / NTT_DIM == 32"; print "     poly_reduce(&f);"; print "     poly_reduce(&v);"; print "#endif"}' \
    "$o/owkem.c" >"$scratch/fix/owkem.c"
[ "$(grep -c 'PARAM_N / NTT_DIM == 32' "$scratch/fix/owkem.c")" = 2 ] && [ $(( $(grep -c '' "$scratch/fix/owkem.c") - $(grep -c '' "$o/owkem.c") )) = 7 ] || bad 'could not build the guarded copy'

of='-Wno-incompatible-pointer-types -mavx2 -mpopcnt -mbmi2 -msse2 -march=native -mtune=native -O3 -fomit-frame-pointer -std=c99 -DPARAMS=6 -DUSE_ICCS -w -fPIC -shared'
rf='-O3 -march=native -fomit-frame-pointer -std=c99 -DPARAMS=6 -DUSE_ICCS -w -fPIC -shared'
inc='-I. -Isymmetrics -Ispeed_test -Ikat_test'
common='poly.c ntt.c owpke.c verify.c sample.c pack.c cca.c cpa.c ake.c symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c kat_test/rng.c kat_test/drng.c kat_test/KEX_AlgorithmInstance.c'
(cd "$o" && gcc $of $inc -DNEV_SHIM -o "$scratch/avx2.so" $common owkem.c "$driver" &&
    gcc $of $inc -DNEV_SHIM -o "$scratch/fix.so" $common "$scratch/fix/owkem.c" "$driver") >"$scratch/b.log" 2>&1 || { cat "$scratch/b.log"; bad 'AVX2 build failed'; }
(cd "$r" && gcc $rf $inc -DNEV_SHIM -o "$scratch/ref.so" $common owkem.c "$driver") >"$scratch/b.log" 2>&1 || { cat "$scratch/b.log"; bad 'reference build failed'; }
gcc -O2 -w -o "$scratch/drv" "$driver" -ldl || bad 'driver build failed'
libs="$scratch/ref.so $scratch/fix.so $scratch/avx2.so"

"$scratch/drv" fixtures $libs 7449 8298 15802 >"$scratch/o" 2>&1 || { cat "$scratch/o"; bad 'fixture run failed'; }
cat "$scratch/o"
grep -q '^FIXTURES confirmed=3/3 bad_rc=0$' "$scratch/o" || bad 'pinned AVX2 session failures not reproduced'
echo "ATTACK $id NEV-AKE-R3 AVX2 CONFIRMED: 3 pinned honest sessions (lane sum above 32767 in sk~, ct~ and pk~) derive different keys with every call reporting success; the guarded copy and the reference agree"

# sweep FIRST COUNT NPROC: sessions FIRST.. split over NPROC processes, summed
sweep() {
    rm -f "$scratch"/sw*; per=$(( $2 / $3 )); i=0
    while [ $i -lt "$3" ]; do "$scratch/drv" sweep $libs $(( $1 + i * per )) $per >"$scratch/sw$i" 2>&1 & i=$((i + 1)); done
    wait
    grep -h '^session' "$scratch"/sw* | sort -n -k2
    grep -h '^SWEEP' "$scratch"/sw* | awk '{for (i = 2; i <= NF; i++) { split($i, a, "="); s[a[1]] += a[2] } }
         END { printf "SUM sessions=%d bad_rc=%d avx2>avx2=%d ref>avx2=%d avx2>ref=%d ref>ref=%d guarded>guarded=%d ref>guarded=%d guarded>ref=%d lane_overflow_sessions=%d failures_without_overflow=%d overflow_without_failure=%d\n",
               s["n"], s["bad_rc"], s["avx2>avx2"], s["ref>avx2"], s["avx2>ref"], s["ref>ref"], s["guarded>guarded"], s["ref>guarded"], s["guarded>ref"], s["lane_overflow_sessions"], s["failures_without_overflow"], s["overflow_without_failure"] }'
}
check() {
    s=$(grep '^SUM' "$1")
    num() { echo "$s" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
    [ "$(num bad_rc)" = 0 ] && [ "$(num 'ref>ref')" = 0 ] && [ "$(num 'guarded>guarded')" = 0 ] && [ "$(num 'ref>guarded')" = 0 ] && [ "$(num 'guarded>ref')" = 0 ] || bad 'control sessions failed'
    [ "$(num 'avx2>avx2')" -gt 0 ] || bad 'no AVX2 self-session failure in the sweep'
    [ "$(num failures_without_overflow)" = 0 ] || bad 'an AVX2 failure without a lane sum above 32767'
    echo "ATTACK $id NEV-AKE-R3 AVX2 CONFIRMED: $(num 'avx2>avx2') of $(num sessions) AVX2 self-sessions derive different keys, each with a lane sum above 32767 ($(num lane_overflow_sessions) sessions have one); ref>avx2=$(num 'ref>avx2') avx2>ref=$(num 'avx2>ref'); reference and guarded copy 0"
}
sweep 0 10000 5 | tee "$scratch/sum"
check "$scratch/sum"
if [ "${NGCC_LONG:-0}" = 1 ]; then
    sweep 100000 56000 14 | tee "$scratch/sum"
    check "$scratch/sum"
fi
exit 0
