#!/bin/sh
# kex-05-11: Loom optimized (AVX2) KEM stack accesses past small arrays.
#   LoomKEX-256: poly_compress_pack4x10 stores 16 bytes into uint16_t v[4]
#   (kem/avx2/poly_compress_avx.c:119-120) for every 4 coefficients of the
#   compressed ephemeral public key (polyvec.c:60, pass 1).
#   LoomKEX-128: cbd3_avx loads 32 bytes at buf[24*i] for i = 0..3
#   (kem/avx2/cbd_avx2.c:112) from the 96-byte buf of poly_getnoise_eta1
#   (kem/poly.c:123), reading 8 bytes past it.
# Build: the submitted CMake KAT libraries (kem*_kat, sig*_kat) and flags
# (-O3 -mavx2 -mbmi2 -mpopcnt -mfma, LOOM_AVX2, WEAVER_USE_AVX_NTT128/
# NTT7681/COMPRESS/CBD; sig with USE_AVX2_NTT), compiled directly. The signer
# is always built with GCC (its poly_ntt.c does not compile with Clang).
# Checks: (1) GCC + AddressSanitizer, one LoomKEX-128 and one LoomKEX-256
# session: stack-buffer-overflow READ in cbd3_avx and WRITE in
# poly_compress_pack4x10. (2) If an x86-64 Clang is present: the LoomKEX-256
# KEM and wrapper built by Clang -O3 must fail pass 3 (-3) in all 20 honest
# sessions, and the same build with only v[4] at line 119 widened to v[8]
# must agree in all 20.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kex-05-11: gcc unavailable'; exit 77; }
for f in avx2 bmi2 fma popcnt; do
    grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP kex-05-11: CPU lacks $f"; exit 77; }
done
bad() { echo "NOT CONFIRMED kex-05-11: $1"; exit 1; }
drv=$here/reproduce_avx2_stack_overflow.c
opt="$PWD/kex-05/Implementations and Test_Vectors/Implementations/Optimized_Implementation"
[ -d "$opt/LoomKEX-256/kem/avx2" ] || bad "optimized tree not found"
pc="$opt/LoomKEX-256/kem/avx2/poly_compress_avx.c"
[ "$(sed -n 119p "$pc")" = '  uint16_t v[4];' ] &&
    sed -n 120p "$pc" | grep -Fq '_mm_storeu_si128((__m128i *)v, _mm_and_si128(t, _mm_set1_epi16(1023)));' &&
    grep -Fq 'poly_compress10_avx(r + i * ((WEAVER_N * 10) / 8), &a->vec[i]);' "$opt/LoomKEX-256/kem/polyvec.c" &&
    sed -n 112p "$opt/LoomKEX-128/kem/avx2/cbd_avx2.c" | grep -Fq 'f0 = _mm256_loadu_si256((__m256i *)&buf[24 * i]);' &&
    sed -n 123p "$opt/LoomKEX-128/kem/poly.c" | grep -Fq 'uint8_t buf[WEAVER_ETA1*WEAVER_N/4];' ||
    bad "sources differ from the archive"
echo 'source: 16-byte store into uint16_t v[4] (LoomKEX-256 poly_compress_avx.c:119-120); 32-byte loads at buf[24*i] from a 96-byte buffer (LoomKEX-128 cbd_avx2.c:112)'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo 'SKIP kex-05-11: AddressSanitizer unavailable'; exit 77; }
cl=
for c in "${CLANG:-}" clang /usr/bin/clang clang-22 clang-21; do
    [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64' && { cl=$c; break; }
done
F='-O3 -mavx2 -mbmi2 -mpopcnt -mfma -w -Wno-implicit-function-declaration -Wno-incompatible-pointer-types -DLOOM_AVX2'
KD='-DWEAVER_USE_AVX_NTT128 -DWEAVER_USE_AVX_NTT7681 -DWEAVER_USE_AVX_COMPRESS -DWEAVER_USE_AVX_CBD'
KS='cbd.c indcpa.c kem_cpaf.c msgenc.c ntt.c poly.c poly_invq.c polyvec.c reduce.c verify.c avx2/ntt3329_avx128.c avx2/ntt7681_avx.c avx2/poly_compress_avx.c avx2/poly_compress9.c keccak4x/fips202x4.c keccak4x/KeccakP-1600-times4-SIMD256.c avx2/cbd_avx2.c'
SS='rounding.c sign.c polyvec.c sampler.c sampler_u.c irs.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c'
LS='KEX_LoomKEX-@.c loom.c prf_mac.c state_serialize.c drng.c auxfunc.c symmetric-iccs.c'
# objs <outdir> <L> <mode> <qset> <cc> <extra flags> <component: sig|kem|loom> [replacement for avx2/poly_compress_avx.c]
objs() {
    o=$1 L=$2 M=$3 Q=$4 cc=$5 x=$6 part=$7 rep=${8:-}
    I="$opt/LoomKEX-$L"; mkdir -p "$o"
    case $part in
    sig) for f in $SS ntt/$Q/ntt_ref.c $Q/ntt.S $Q/ntt_consts.c; do
             (cd "$I/sig" && gcc $F -DLOOM_MODE=$M -DUSE_AVX2_NTT -I. -I$Q -I"$I" -I"$I/loom" -c "$f" -o "$o/s_$(basename "$f").o") || return 1
         done ;;
    kem) for f in $KS; do [ $L = 128 ] || [ "$f" != avx2/rejsample.c ] || continue
             s=$f; [ -n "$rep" ] && [ "$f" = avx2/poly_compress_avx.c ] && s=$rep
             (cd "$I/kem" && $cc $F $x -DLOOM_MODE=$M $KD -I. -Iavx2 -Ikeccak4x -I"$I" -I"$I/loom" -I"$I/sig" -c "$s" -o "$o/k_$(basename "$f").o") || return 1
         done
         if [ $L = 128 ]; then (cd "$I/kem" && $cc $F $x -DLOOM_MODE=$M $KD -I. -Iavx2 -I"$I" -I"$I/loom" -c avx2/rejsample.c -o "$o/k_rejsample.o") || return 1; fi ;;
    loom) for f in $(echo "$LS" | sed "s/@/$L/"); do
             (cd "$I/loom" && $cc $F $x -DLOOM_MODE=$M -I. -I"$I" -I"$I/kem" -I"$I/sig" -c "$f" -o "$o/l_$f.o") || return 1
         done
         $cc $F $x -DLOOM_MODE=$M "-DLOOM_HDR=\"KEX_LoomKEX-$L.h\"" -I"$I/loom" -I"$I" -I"$I/kem" -I"$I/sig" -c "$drv" -o "$o/drv.o" || return 1 ;;
    esac
}
link() { $1 $2 -o "$3" "$4"/*.o "$5"/*.o -lm; }
A='-g -fsanitize=address -fno-omit-frame-pointer'
sed '119s/uint16_t v\[4\];/uint16_t v[8];/' "$pc" >"$scratch/poly_compress_avx_v8.c"
[ "$(sed -n 119p "$scratch/poly_compress_avx_v8.c")" = '  uint16_t v[8];' ] || bad "control copy not made"
( objs "$scratch/s128" 128 1 q15361n256 gcc '' sig ) >"$scratch/l1" 2>&1 &
( objs "$scratch/s256" 256 3 q61441n512 gcc '' sig ) >"$scratch/l2" 2>&1 &
( objs "$scratch/a128" 128 1 - gcc "$A" kem && objs "$scratch/a128" 128 1 - gcc "$A" loom ) >"$scratch/l3" 2>&1 &
( objs "$scratch/a256" 256 3 - gcc "$A" kem && objs "$scratch/a256" 256 3 - gcc "$A" loom ) >"$scratch/l4" 2>&1 &
if [ -n "$cl" ]; then
    ( objs "$scratch/c256" 256 3 - "$cl" '' kem && objs "$scratch/c256" 256 3 - "$cl" '' loom ) >"$scratch/l5" 2>&1 &
    ( objs "$scratch/v256" 256 3 - "$cl" '' kem "$scratch/poly_compress_avx_v8.c" && objs "$scratch/v256" 256 3 - "$cl" '' loom ) >"$scratch/l6" 2>&1 &
fi
wait
mkdir -p "$scratch/sa128" "$scratch/sa256"
for L in 128 256; do
    link gcc "$A" "$scratch/asan$L" "$scratch/a$L" "$scratch/s$L" >"$scratch/ll" 2>&1 || { cat "$scratch"/l? "$scratch/ll" | tail -20; bad "LoomKEX-$L ASan build failed"; }
done
ASAN_OPTIONS=detect_leaks=0 "$scratch/asan128" 1 >"$scratch/o1" 2>&1
grep -q 'stack-buffer-overflow\|unknown-crash' "$scratch/o1" && grep -q 'READ of size 32' "$scratch/o1" && grep -q 'in cbd3_avx' "$scratch/o1" &&
    grep -q "'buf'" "$scratch/o1" || { tail -30 "$scratch/o1"; bad "no ASan read in LoomKEX-128 cbd3_avx"; }
echo "LoomKEX-128 ASan: $(grep -m1 'READ of size' "$scratch/o1" | sed 's/ at 0x[0-9a-f]*//') in cbd3_avx, past the 96-byte 'buf' of poly_getnoise_eta1"
ASAN_OPTIONS=detect_leaks=0 "$scratch/asan256" 1 >"$scratch/o2" 2>&1
grep -q 'stack-buffer-overflow' "$scratch/o2" && grep -q 'WRITE of size 16' "$scratch/o2" && grep -q 'in poly_compress_pack4x10' "$scratch/o2" ||
    { tail -30 "$scratch/o2"; bad "no ASan write in LoomKEX-256 poly_compress_pack4x10"; }
echo "LoomKEX-256 ASan: $(grep -m1 'WRITE of size' "$scratch/o2" | sed 's/ at 0x[0-9a-f]*//') in poly_compress_pack4x10, $(grep -m1 "'v'" "$scratch/o2" | sed 's/^ *//')"
echo 'ATTACK kex-05-11 LoomKEX-128 CONFIRMED: cbd3_avx reads past its 96-byte stack buffer on an honest session'
echo 'ATTACK kex-05-11 LoomKEX-256 CONFIRMED: poly_compress_pack4x10 writes 16 bytes into the 8-byte stack array v on an honest session'
if [ -z "$cl" ]; then
    echo 'SKIP kex-05-11 Clang part: no x86-64 Clang found (set CLANG=...)'
    exit 0
fi
link "$cl" '' "$scratch/clang256" "$scratch/c256" "$scratch/s256" >"$scratch/ll" 2>&1 &&
    link "$cl" '' "$scratch/fix256" "$scratch/v256" "$scratch/s256" >>"$scratch/ll" 2>&1 || { cat "$scratch/l5" "$scratch/l6" "$scratch/ll" | tail -20; bad "Clang build failed"; }
c=$("$scratch/clang256" 20 2>/dev/null | tail -n 1)
f=$("$scratch/fix256" 20 2>/dev/null | tail -n 1)
echo "$cl -O3, unmodified: $c"
echo "$cl -O3, v[8] at line 119: $f"
[ "$c" = 'LoomKEX-256: 0/20 sessions agreed; failures init=0 pass1=0 pass2=0 pass3=20 pass4=0 ss=0' ] || bad "Clang build did not fail every session at pass 3"
[ "$f" = 'LoomKEX-256: 20/20 sessions agreed; failures init=0 pass1=0 pass2=0 pass3=0 pass4=0 ss=0' ] || bad "widened control did not agree"
echo 'ATTACK kex-05-11 LoomKEX-256 Clang CONFIRMED: every honest handshake fails in pass 3 (crypto_loom_auth_init -3); widening v removes all failures'
exit 0
