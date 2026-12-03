#!/bin/sh
# kex-03 (optimized ZEN primitives): ZEN-128's bit packer writes 32 bytes into
# 16-byte buffers, and the ZEN ciphertext codec uses aligned AVX2 loads and
# stores on protocol message buffers.
#
# 1. Source: Common/primitives/kem/ZEN_128 packs/unpacks ZEN_N4 = 128 bits
#    with a fixed 32-byte loop (poly.c:855,873,897); pke_dec packs the
#    16-byte message with it (pke.c:262); the S2S-eZEN128 initiator calls
#    pke_keygen_derand and pke_dec on stack arrays tsk[TSK_LEN] and
#    k_tilde[KEM_K_LEN] (KEX_AlgorithmInstance.c:185-195); the ciphertext
#    codec uses _mm256_store_si256/_mm256_load_si256 on pa in all three sets.
# 2. AddressSanitizer: a CreTAKE-S2S-BiT128-eZEN128 exchange writes 32 bytes
#    (poly.c:873) past tsk from pke_keygen_derand and past k_tilde from
#    pke_dec in kex_derive_ss_a; a CreTAKE-K2K-ZEN128 exchange writes past m
#    in twokem_dec.
# 3. Clang: CreTAKE-K2K-ZEN128 built with x86 clang at -O3 must disagree in
#    every one of 5 sessions; the same build with only the ZEN-128 bit loops
#    bounded to 16 bytes must agree in all 5, as must the gcc build.
# 4. Alignment (gcc -O3 -march=x86-64 -mavx2): CreTAKE-K2K-ZEN256 agrees with
#    message buffers 32-byte aligned and dies of SIGSEGV at 16 mod 32; a copy
#    with loadu/storeu in the ciphertext codec agrees at 16 mod 32.
# NGCC_LONG=1 adds clang CreTAKE-K2S-ZEN128-BiT128 (20 sessions) and the
# alignment test of all 12 ZEN-backed instances.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-03-13
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw fma /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks AVX2/FMA"; exit 77; }
opt="$(pwd)/kex-03/Implementations/Optimized_Implementation"
[ -d "$opt" ] || bad 'optimized tree not found'
driver="$here/reproduce_zen_avx2.c"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0:suppress_equal_pcs=0
export ASAN_OPTIONS

line() { sed -n "$2p" "$1" | tr -d '\r' | sed 's/^[[:space:]]*//'; }
z128="$opt/Common/primitives/kem/ZEN_128"
[ "$(line "$z128/poly.c" 855)" = 'for(j = 0; j < 8; j++)' ] || bad 'ZEN_128 poly.c:855 changed'
[ "$(line "$z128/poly.c" 873)" = '_mm256_storeu_si256((__m256i *)(pa + i),' ] || bad 'ZEN_128 poly.c:873 changed'
[ "$(line "$z128/poly.c" 897)" = 'for(j = 0; j < 8; j++)' ] || bad 'ZEN_128 poly.c:897 changed'
[ "$(line "$z128/pke.c" 262)" = 'poly_bit2byte_pack(m, mp1, ZEN_N4);' ] || bad 'ZEN_128 pke.c:262 changed'
s2s="$opt/CreTAKE128/CreTAKE-S2S-BiT128-eZEN128/KEX_AlgorithmInstance.c"
[ "$(line "$s2s" 185)" = 'unsigned char k_tilde[KEM_K_LEN];' ] && [ "$(line "$s2s" 186)" = 'unsigned char tpk[TPK_LEN], tsk[TSK_LEN];' ] &&
    [ "$(line "$s2s" 194)" = 'pke_keygen_derand(tpk, tsk, seed_kg);' ] && [ "$(line "$s2s" 195)" = 'pke_dec(tsk, ct_tilde, k_tilde);' ] || bad 'S2S-eZEN128 kex_derive_ss_a changed'
for p in 128:1163:1174 256:2214:2225 512:2091:2102; do
    f="$opt/Common/primitives/kem/ZEN_${p%%:*}/poly.c"; s=${p#*:}; s=${s%%:*}; u=${p##*:}
    [ "$(line "$f" $s)" = '_mm256_store_si256((__m256i *)(pa + i), y);' ] && [ "$(line "$f" $u)" = 'x = _mm256_load_si256((const __m256i *)(pa + i));' ] || bad "$f codec changed"
done
echo 'source: ZEN-128 bit packer fixed at 32 bytes; S2S-eZEN128 passes 656- and 16-byte stack arrays; aligned ciphertext codec in all three ZEN sets'

# build <protocol dir> <out> <cc> <asan|opt> [zen dir override]
build() {
    P=$1; out=$2; cc=$3; mode=$4
    if [ -f "$P/Makefile" ]; then
        Z=$(sed -n 's/^KEM_DIR *:= *//p' "$P/Makefile" | tr -d '\r '); B=$(sed -n 's/^SIG_DIR *:= *//p' "$P/Makefile" | tr -d '\r ')
    else # the harness copy omits the optimized Makefiles; same values as the submitted ones
        n=$(basename "$P"); Z=../../Common/primitives/kem/ZEN_$(echo "$n" | sed -n 's/.*ZEN\([0-9]*\).*/\1/p')
        b=$(echo "$n" | sed -n 's/.*BiT\([0-9]*\).*/\1/p'); B=${b:+../../Common/primitives/sig/BiT-$b}
    fi
    ZD=${5:-$P/$Z}; o="$out.d"; mkdir -p "$o"
    if [ $mode = asan ]; then A='-O1 -g -fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer'; else A='-O3'; fi
    F='-march=x86-64 -mavx2 -std=gnu99 -w'
    for f in sample.c ntt.S poly.c symmetric.c pke.c KEM_AlgorithmInstance.c auxfunc.c drng.c; do
        $cc $A $F -I"$P/$Z" -c "$ZD/$f" -o "$o/z_${f%.*}.o" || return 1
    done
    ar rcs "$o/libzen.a" "$o"/z_*.o; L="$o/libzen.a"; I="-I$P -I$P/$Z"
    if [ -n "$B" ]; then
        for f in $(cd "$P/$B" && ls *.c | grep -v KAT_SIG.c); do
            $cc -O2 -mavx2 -mfma -march=native -DASM_ALIASES -w -I"$P/$B" -c "$P/$B/$f" -o "$o/b_${f%.c}.o" || return 1
        done
        for f in f1600x4.S ntt.S intt.S pointwise.S; do
            $cc -O2 -mavx2 -mfma -march=native -DASM_ALIASES -I"$P/$B" -x assembler-with-cpp -c "$P/$B/$f" -o "$o/b_${f%.S}_s.o" || return 1
        done
        ar rcs "$o/libbit.a" "$o"/b_*.o; L="$L $o/libbit.a"; I="$I -I$P/$B"
    fi
    for f in $(cd "$P" && ls *.c | grep -v '^test_' | grep -v '^KAT_KEX.c'); do $cc $A $F $I -c "$P/$f" -o "$o/p_${f%.c}.o" || return 1; done
    $cc $A $F $I -c "$driver" -o "$o/p_driver.o" && $cc $A "$o"/p_*.o $L -o "$out"
}
mkdir -p "$scratch/zen128b" "$scratch/zen256u"
cp "$z128"/* "$scratch/zen128b/" && sed -i -e '855s/for(j = 0; j < 8; j++)/for(j = 0; j < 8 \&\& i + 4 * j < nbytes; j++)/' \
    -e '897s/for(j = 0; j < 8; j++)/for(j = 0; j < 8 \&\& i + 4 * j < nbytes; j++)/' \
    -e '873s/_mm256_storeu_si256((__m256i \*)(pa + i),/if (nbytes - i < 32) { __builtin_memcpy(pa + i, m, nbytes - i); continue; } _mm256_storeu_si256((__m256i *)(pa + i),/' "$scratch/zen128b/poly.c"
cp "$opt/Common/primitives/kem/ZEN_256"/* "$scratch/zen256u/" && sed -i -e 's/_mm256_store_si256((__m256i \*)(pa + i), y);/_mm256_storeu_si256((__m256i *)(pa + i), y);/' \
    -e 's/x = _mm256_load_si256((const __m256i \*)(pa + i));/x = _mm256_loadu_si256((const __m256i *)(pa + i));/' "$scratch/zen256u/poly.c"
cl=
for c in ${CLANG:-} clang clang-22 clang-21 clang-20 clang-19 clang-18; do
    command -v "$c" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' >"$scratch/t.c"
    "$c" -mavx2 -march=x86-64 -o "$scratch/t" "$scratch/t.c" >/dev/null 2>&1 && "$scratch/t" && { cl=$c; break; }
done
S2S="$opt/CreTAKE128/CreTAKE-S2S-BiT128-eZEN128"; K2K="$opt/CreTAKE128/CreTAKE-K2K-ZEN128"; K256="$opt/CreTAKE256/CreTAKE-K2K-ZEN256"
build "$S2S" "$scratch/s2s-asan" gcc asan >"$scratch/b1.log" 2>&1 &
build "$K2K" "$scratch/k2k-asan" gcc asan >"$scratch/b2.log" 2>&1 &
build "$K2K" "$scratch/k2k-gcc" gcc opt >"$scratch/b3.log" 2>&1 &
build "$K256" "$scratch/k256-gcc" gcc opt >"$scratch/b4.log" 2>&1 &
build "$K256" "$scratch/k256-u" gcc opt "$scratch/zen256u" >"$scratch/b5.log" 2>&1 &
if [ -n "$cl" ]; then
    build "$K2K" "$scratch/k2k-cl" "$cl" opt >"$scratch/b6.log" 2>&1 &
    build "$K2K" "$scratch/k2k-clb" "$cl" opt "$scratch/zen128b" >"$scratch/b7.log" 2>&1 &
fi
wait
for b in s2s-asan k2k-asan k2k-gcc k256-gcc k256-u; do [ -x "$scratch/$b" ] || { cat "$scratch"/b*.log; bad "$b build failed"; }; done

"$scratch/s2s-asan" 0 >"$scratch/o" 2>&1
grep -q 'agree=1' "$scratch/o" || bad 'S2S-eZEN128 ASan exchange did not agree'
for v in tsk k_tilde; do
    awk '/^WRITE of size 32/{w=1} w&&/overflows this variable/{print; w=0}' "$scratch/o" | grep -q "'$v' (line" || { cat "$scratch/o"; bad "S2S-eZEN128: no 32-byte write past $v"; }
done
grep -Eq 'in pke_dec .*ZEN_128/pke.c:262' "$scratch/o" && grep -Eq 'in kex_derive_ss_a .*KEX_AlgorithmInstance.c:19[45]' "$scratch/o" || bad 'S2S-eZEN128: write sites not in kex_derive_ss_a'
echo "ATTACK $id S2S-BiT128-eZEN128 CONFIRMED: kex_derive_ss_a writes 32 bytes (poly.c:873) into 16-byte tails of tsk and k_tilde"
"$scratch/k2k-asan" 0 >"$scratch/o" 2>&1
awk '/^WRITE of size 32/{w=1} w&&/overflows this variable/{print; w=0}' "$scratch/o" | grep -q "'m' (line" &&
    grep -Eq 'in twokem_dec ' "$scratch/o" || { cat "$scratch/o"; bad 'K2K-ZEN128: no 32-byte write past m'; }
echo "ATTACK $id K2K-ZEN128 CONFIRMED: twokem_dec writes 32 bytes into the 16-byte message array m"

n=0; for s in 1 2 3 4 5; do "$scratch/k2k-gcc" 0 $s 2>/dev/null | grep -q 'agree=1' && n=$((n + 1)); done
[ $n = 5 ] || bad "K2K-ZEN128 gcc control agreed in $n/5"
if [ -n "$cl" ] && [ -x "$scratch/k2k-cl" ] && [ -x "$scratch/k2k-clb" ]; then
    u=0; f=0
    for s in 1 2 3 4 5; do
        "$scratch/k2k-cl" 0 $s 2>/dev/null | grep -q 'agree=1' && u=$((u + 1))
        "$scratch/k2k-clb" 0 $s 2>/dev/null | grep -q 'agree=1' && f=$((f + 1))
    done
    [ $u = 0 ] && [ $f = 5 ] || bad "K2K-ZEN128 $cl: submitted agreed $u/5, bounded copy $f/5"
    echo "ATTACK $id K2K-ZEN128 CONFIRMED: $cl -O3 build derives different keys in 5/5 sessions; bounded bit loops 5/5 and gcc 5/5 agree"
else
    echo "SKIP $id clang part: no x86 clang found (set CLANG)"
fi

"$scratch/k256-gcc" 0 >"$scratch/o" 2>&1 && grep -q 'm%32=0 .*agree=1' "$scratch/o" || bad "K2K-ZEN256 aligned control: $(cat "$scratch/o")"
"$scratch/k256-u" 16 >"$scratch/o" 2>&1 && grep -q 'm%32=16 .*agree=1' "$scratch/o" || bad "K2K-ZEN256 loadu/storeu control: $(cat "$scratch/o")"
"$scratch/k256-gcc" 16 >"$scratch/o" 2>/dev/null; rc=$?
{ [ $rc = 139 ] || [ $rc = 11 ]; } || bad "K2K-ZEN256 at 16 mod 32 exit $rc: $(cat "$scratch/o")"
echo "ATTACK $id K2K-ZEN256 CONFIRMED: message buffers at 16 mod 32 kill the exchange (SIGSEGV); aligned buffers and a loadu/storeu codec agree"

if [ "${NGCC_LONG:-0}" = 1 ]; then
    if [ -n "$cl" ]; then
        P="$opt/CreTAKE128/CreTAKE-K2S-ZEN128-BiT128"
        build "$P" "$scratch/k2s-cl" "$cl" opt >"$scratch/b8.log" 2>&1 && build "$P" "$scratch/k2s-clb" "$cl" opt "$scratch/zen128b" >>"$scratch/b8.log" 2>&1 || { cat "$scratch/b8.log"; bad 'K2S clang build failed'; }
        u=0; f=0
        for s in $(seq 1 20); do
            "$scratch/k2s-cl" 0 $s 2>/dev/null | grep -q 'agree=1' && u=$((u + 1))
            "$scratch/k2s-clb" 0 $s 2>/dev/null | grep -q 'agree=1' && f=$((f + 1))
        done
        [ $u = 0 ] && [ $f = 20 ] || bad "K2S-ZEN128-BiT128 $cl: submitted $u/20, bounded $f/20"
        echo "ATTACK $id K2S-ZEN128-BiT128 CONFIRMED: $cl build disagrees in 20/20 sessions; bounded bit loops agree in 20/20"
    fi
    k=0
    for P in "$opt"/CreTAKE*/CreTAKE-*ZEN*; do
        n=$(basename "$P"); build "$P" "$scratch/all-$n" gcc opt >"$scratch/ball-$n.log" 2>&1 &
    done
    wait
    for P in "$opt"/CreTAKE*/CreTAKE-*ZEN*; do
        n=$(basename "$P"); [ -x "$scratch/all-$n" ] || bad "$n build failed"
        "$scratch/all-$n" 0 2>/dev/null | grep -q 'agree=1' || bad "$n aligned control failed"
        "$scratch/all-$n" 16 >/dev/null 2>&1; rc=$?
        if [ $rc = 139 ] || [ $rc = 11 ]; then k=$((k + 1)); echo "$n: SIGSEGV with messages at 16 mod 32"; else echo "$n: exit $rc with messages at 16 mod 32"; fi
    done
    echo "ATTACK $id alignment-all CONFIRMED: $k of 12 ZEN-backed instances crash with messages at 16 mod 32"
fi
exit 0
