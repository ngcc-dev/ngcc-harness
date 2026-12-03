#!/bin/sh
# kem-41 (x86AVX2): aligned AVX2 loads and stores on the caller's ciphertext
# buffer, and a 256-coefficient bit packer applied to ZEN-128's 128-coefficient f2.
#
# 1. Source: poly_ciphertext_pack/unpack use _mm256_store_si256 and
#    _mm256_load_si256 on pa (ZEN_128 poly.c:1163,1174; ZEN_256 :2214,2225;
#    ZEN_512 :2091,2102); ZEN_128 pke.c:88 packs f2[ZEN_N4] = 128
#    coefficients with poly_bit2byte_pack, whose loop reads 256 (poly.c:860-861).
# 2. Builds with the Makefile flags (gcc -O3 -march=x86-64 -mavx2 -flto): a
#    ciphertext buffer at offset 0 from a 32-byte boundary round-trips; at
#    offset 16 kem_enc dies of SIGSEGV, and a ciphertext decapsulated from
#    offset 16 kills kem_dec; a copy with only those two intrinsics made
#    unaligned (loadu/storeu) round-trips at offset 16.
# 3. AddressSanitizer: ZEN_128 kem_keygen reports a 32-byte READ past 'f2' at
#    poly.c:860; ZEN_256 round-trips cleanly.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-41-7
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks AVX2"; exit 77; }
z='kem-41/Implementations/Optimized_Implementation/x86AVX2'
[ -d "$z" ] || bad 'x86AVX2 tree not found'
driver="$here/reproduce_avx2_alignment.c"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ASAN_OPTIONS=detect_leaks=0
export ASAN_OPTIONS

line() { sed -n "$2p" "$1" | tr -d '\r' | sed 's/^[[:space:]]*//'; }
for pl in 128:1163:1174 256:2214:2225 512:2091:2102; do
    p=${pl%%:*}; s=${pl#*:}; s=${s%%:*}; u=${pl##*:}; f="$z/ZEN_$p/poly.c"
    [ "$(line "$f" $s)" = '_mm256_store_si256((__m256i *)(pa + i), y);' ] || bad "$f:$s changed"
    [ "$(line "$f" $u)" = 'x = _mm256_load_si256((const __m256i *)(pa + i));' ] || bad "$f:$u changed"
done
[ "$(line "$z/ZEN_128/pke.c" 24)" = 'ALIGN32 int16_t f[ZEN_N], g[ZEN_N], f2[ZEN_N4];' ] || bad 'ZEN_128 pke.c:24 changed'
[ "$(line "$z/ZEN_128/pke.c" 88)" = 'poly_bit2byte_pack(sk+ZEN_F_NTT_PACK, f2, ZEN_N4);' ] || bad 'ZEN_128 pke.c:88 changed'
[ "$(line "$z/ZEN_128/poly.c" 860)" = 'x0 = _mm256_loadu_si256((const __m256i *)(src +  0));' ] || bad 'ZEN_128 poly.c:860 changed'
grep -q '^#define ZEN_N 512' "$z/ZEN_128/params.h" || bad 'ZEN_128 params changed'
echo 'source: aligned AVX2 load/store on the caller ciphertext in all three sets; ZEN_128 packs a 128-coefficient f2 with a 256-coefficient loop'

src='auxfunc.c drng.c sample.c ntt.S poly.c symmetric.c pke.c KEM_AlgorithmInstance.c'
mf='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -w'
for p in 128 256 512; do
    d="$z/ZEN_$p"; mkdir -p "$scratch/fix$p"
    sed -e 's/_mm256_store_si256((__m256i \*)(pa + i), y);/_mm256_storeu_si256((__m256i *)(pa + i), y);/' \
        -e 's/x = _mm256_load_si256((const __m256i \*)(pa + i));/x = _mm256_loadu_si256((const __m256i *)(pa + i));/' "$d/poly.c" >"$scratch/fix$p/poly.c"
    (cd "$d" && gcc $mf -I. -o "$scratch/z$p" "$driver" $src &&
        gcc $mf -I. -o "$scratch/zfix$p" "$driver" $(echo "$src" | sed 's/ poly.c / /') "$scratch/fix$p/poly.c" &&
        gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer -mavx2 -std=gnu99 -w -I. -o "$scratch/zasan$p" "$driver" $src) >"$scratch/b$p.log" 2>&1 &
done
wait
for p in 128 256 512; do
    for b in z zfix zasan; do [ -x "$scratch/$b$p" ] || { cat "$scratch/b$p.log"; bad "ZEN_$p build failed"; }; done
    "$scratch/z$p" 0 >"$scratch/o" 2>&1 && grep -q 'ct%32=0 keygen=0 enc=0 dec=0 agree=1' "$scratch/o" || bad "ZEN_$p aligned control: $(cat "$scratch/o")"
    "$scratch/zfix$p" 16 >"$scratch/o" 2>&1 && grep -q 'ct%32=16 keygen=0 enc=0 dec=0 agree=1' "$scratch/o" || bad "ZEN_$p unaligned-intrinsic control: $(cat "$scratch/o")"
    "$scratch/z$p" 16 >"$scratch/o" 2>/dev/null; rc=$?
    { [ $rc = 139 ] || [ $rc = 11 ]; } && grep -q 'keygen=0 $' "$scratch/o" || bad "ZEN_$p: kem_enc at offset 16 exit $rc: $(cat "$scratch/o")"
    "$scratch/z$p" 16 dec >"$scratch/o" 2>/dev/null; rc=$?
    { [ $rc = 139 ] || [ $rc = 11 ]; } && grep -q 'enc=0 $' "$scratch/o" || bad "ZEN_$p: kem_dec at offset 16 exit $rc: $(cat "$scratch/o")"
    echo "ATTACK $id ZEN_$p CONFIRMED: kem_enc and kem_dec die of SIGSEGV on a ciphertext buffer at 16 mod 32; aligned buffer and loadu/storeu copy round-trip"
done
"$scratch/zasan128" 0 >"$scratch/o" 2>&1
grep -q 'ERROR: AddressSanitizer: stack-buffer-overflow' "$scratch/o" && grep -q '^READ of size 32' "$scratch/o" &&
    grep -Eq 'in poly_bit2byte_pack .*ZEN_128/poly.c:860' "$scratch/o" && grep -Eq 'in pke_keygen_derand .*pke.c:88' "$scratch/o" &&
    grep -q "'f2' (line 24) <== Memory access at offset" "$scratch/o" || { cat "$scratch/o"; bad 'ZEN_128: no f2 over-read'; }
"$scratch/zasan256" 0 >"$scratch/o" 2>&1 && grep -q 'agree=1' "$scratch/o" || { cat "$scratch/o"; bad 'ZEN_256 ASan control not clean'; }
echo "ATTACK $id ZEN_128 CONFIRMED: kem_keygen reads 32 bytes past the 256-byte stack array f2 (poly.c:860); ZEN_256 control clean"
exit 0
