#!/bin/sh
# sign-01-13: Aigis-Sig+ AVX2 key generation writes past exactly sized keys, and
# the AVX2 NTT tables lack 32-byte alignment.
#   polyt1_pack (poly.c:1504, sets I/II) and polyt0_pack (poly.c:1724 at set
#   III, :1811 at I/II) store 32 bytes per step while advancing 28, 26 or 30
#   bytes; the last t1 and t0 polynomials end pk and sk, so key generation
#   writes 4 bytes past pk (I/II) and 2 (I/II) or 6 (III) bytes past sk.
#   zetas_avx/zetas_inv_avx (ntt.c:9,11) have no ALIGN(32) but are read with
#   _mm256_load_si256 (ntt.c:24 onward).
# Checks: (1) GCC with the candidate's AVX2 flags, 64 bytes of slack: count
# changed slack bytes; sign+verify control. (2) AddressSanitizer with exactly
# sized keys: heap-buffer-overflow WRITE in polyt1_pack/polyt0_pack.
# (3) If an x86-64 Clang is present: -O2 -mavx2 build; where zetas_avx lands
# at 16 mod 32 key generation must die with SIGSEGV, and a copy of ntt.c with
# the two tables aligned must not.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-01-13: gcc unavailable'; exit 77; }
for f in avx2 bmi2 popcnt; do
    grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP sign-01-13: CPU lacks $f"; exit 77; }
done
bad() { echo "NOT CONFIRMED sign-01-13: $1"; exit 1; }
drv=$here/reproduce_avx2_keygen_overflow.c
avx=sign-01/Implementations/Implementations/Optimized_Implementation/avx2
for n in I II III; do
    d=$avx/Aigis-Sig+-$n
    [ -f "$d/poly.c" ] || bad "$d not found"
    grep -Fq '_mm256_storeu_si256((__m256i *)&r[28 * i], d0);' "$d/poly.c" &&
        grep -Fq '_mm256_storeu_si256((__m256i *)&r[26 * i], d0);' "$d/poly.c" &&
        grep -Fq '_mm256_storeu_si256((__m256i *)&r[30 * i], d0);' "$d/poly.c" &&
        grep -Fq 'static const int64_t zetas_avx[1020] = {' "$d/ntt.c" &&
        grep -Fq 'static const int64_t zetas_inv_avx[1020] = {' "$d/ntt.c" &&
        grep -Fq 'pzeta4x[0] = _mm256_load_si256(p256z);' "$d/ntt.c" ||
        bad "$d differs from the archive"
done
echo 'source: 32-byte tail stores in polyt1_pack/polyt0_pack; zetas_avx and zetas_inv_avx declared without ALIGN(32) and read with _mm256_load_si256'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
src='sign.c polyvec.c packing.c poly.c ntt.c fips202.c hashkdf.c pspm.c fips202x4.c keccak4x/KeccakP-1600-times4-SIMD256.c auxfunc.c SIG_AlgorithmInstance.c drng.c sample.c rng.c'
nsrc=$(echo "$src" | sed 's/ntt\.c //')
cl=
for c in "${CLANG:-}" clang /usr/bin/clang clang-22 clang-21; do
    [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64' && { cl=$c; break; }
done
asan=yes
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" || asan=
misaligned=0
# build everything in parallel first
for s in 1:I 2:II 3:III; do
    p=${s%%:*}; n=${s#*:}; d=$avx/Aigis-Sig+-$n
    (cd "$d" && gcc -O3 -march=native -mtune=native -fomit-frame-pointer -mpopcnt -w -Wno-incompatible-pointer-types \
        -DPARAMS=$p -DUSE_ICCS -I. -o "$scratch/g$n" "$drv" $src) >"$scratch/cg$n" 2>&1 &
    [ -n "$asan" ] && (cd "$d" && gcc -O1 -g -march=native -mpopcnt -fsanitize=address -fno-omit-frame-pointer -w \
        -Wno-incompatible-pointer-types -DPARAMS=$p -DUSE_ICCS -I. -o "$scratch/a$n" "$drv" $src) >"$scratch/ca$n" 2>&1 &
    if [ -n "$cl" ]; then
        sed 's/^static const int64_t zetas_avx\[1020\]/static const int64_t __attribute__((aligned(32))) zetas_avx[1020]/; s/^static const int64_t zetas_inv_avx\[1020\]/static const int64_t __attribute__((aligned(32))) zetas_inv_avx[1020]/' \
            "$d/ntt.c" >"$scratch/ntt$n.c"
        grep -q 'aligned(32))) zetas_inv_avx' "$scratch/ntt$n.c" || bad "set $n: aligned copy not made"
        (cd "$d" && "$cl" -O2 -mavx2 -mbmi2 -mpopcnt -w -Wno-incompatible-pointer-types -DPARAMS=$p -DUSE_ICCS -I. \
            -o "$scratch/c$n" "$drv" $src) >"$scratch/cc$n" 2>&1 &
        (cd "$d" && "$cl" -O2 -mavx2 -mbmi2 -mpopcnt -w -Wno-incompatible-pointer-types -DPARAMS=$p -DUSE_ICCS -I. \
            -o "$scratch/f$n" "$drv" "$scratch/ntt$n.c" $nsrc) >"$scratch/cf$n" 2>&1 &
    fi
done
wait
for s in I:4:2 II:4:2 III:0:6; do
    n=${s%%:*}; r=${s#*:}; epk=${r%%:*}; esk=${r#*:}
    [ -x "$scratch/g$n" ] || { cat "$scratch/cg$n"; bad "set $n build failed"; }
    out=$("$scratch/g$n" slack) || bad "set $n slack run failed"
    echo "Aigis-Sig+-$n GCC -O3: $out"
    [ "$out" = "slack: keygen rc=0 past_pk=$epk past_sk=$esk sign=0 verify=0" ] || bad "set $n slack result differs"
    if [ -n "$asan" ]; then
        [ -x "$scratch/a$n" ] || { cat "$scratch/ca$n"; bad "set $n ASan build failed"; }
        ASAN_OPTIONS=detect_leaks=0 "$scratch/a$n" exact >"$scratch/o" 2>&1
        fn=polyt1_pack; [ $n = III ] && fn=polyt0_pack
        grep -q 'heap-buffer-overflow\|unknown-crash' "$scratch/o" && grep -q 'WRITE of size 32' "$scratch/o" &&
            grep -q "in $fn" "$scratch/o" || { cat "$scratch/o"; bad "set $n: no ASan write in $fn"; }
        echo "Aigis-Sig+-$n ASan, exact-size keys: 32-byte WRITE past the key buffer in $fn"
    fi
    if [ -n "$cl" ]; then
        [ -x "$scratch/c$n" ] && [ -x "$scratch/f$n" ] || { cat "$scratch/cc$n" "$scratch/cf$n"; bad "set $n clang build failed"; }
        addr=$(nm "$scratch/c$n" | awk '$3 == "zetas_avx" {print $1}')
        [ -n "$addr" ] || bad "set $n: zetas_avx not found"
        mod=$(( 0x$addr % 32 ))
        "$scratch/f$n" slack >/dev/null 2>&1 || bad "set $n aligned clang copy failed"
        "$scratch/c$n" slack >/dev/null 2>&1; rc=$?
        if [ $mod -ne 0 ]; then
            [ $rc -ge 128 ] || bad "set $n: zetas_avx at $mod mod 32 but no fault (rc=$rc)"
            misaligned=$((misaligned + 1))
            echo "Aigis-Sig+-$n $cl -O2: zetas_avx at $mod mod 32, key generation killed by signal $((rc - 128)); aligned copy runs"
        else
            echo "Aigis-Sig+-$n $cl -O2: zetas_avx happens to be 32-byte aligned in this build (rc=$rc)"
        fi
    fi
done
echo 'ATTACK sign-01-13 AVX2 Aigis-Sig+-I/II/III CONFIRMED: key generation writes 4 bytes past pk (I, II) and 2 or 6 bytes past sk (I/II, III)'
if [ -z "$cl" ]; then
    echo 'SKIP sign-01-13 alignment part: no x86-64 Clang found (set CLANG=...)'
elif [ $misaligned -gt 0 ]; then
    echo "ATTACK sign-01-13 AVX2 Clang CONFIRMED: misaligned zetas_avx crashes key generation in $misaligned of 3 sets"
else
    echo 'NOTE sign-01: this Clang placed zetas_avx 32-byte aligned in all three sets; alignment crash not observed'
fi
exit 0
