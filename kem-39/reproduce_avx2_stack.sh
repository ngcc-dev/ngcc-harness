#!/bin/sh
# kem-39-10: optimized (AVX2) WeaverKEM kernels access past stack arrays.
#
# (1) WeaverKEM-256 poly_compress_pack4x10 stores 16 bytes into uint16_t v[4]
#     (poly_compress_avx.c:98-99) on every key generation, encapsulation and
#     re-encryption. gcc ASan reports a stack WRITE of size 16. Built with an
#     x86 clang at the tree's CMake flags (-O3 -mavx2 -mbmi2 -mpopcnt), every
#     honest round trip derives mismatched keys; the same tree built by gcc,
#     and a clang build of a copy with v[8], agree in every round trip.
# (2) WeaverKEM-128 cbd3_avx loads 32 bytes at buf[24*i] for i = 0..3
#     (cbd_avx2.c:111-112) from the 96-byte stack buffer of
#     poly_getnoise_eta1 (poly.c:120): ASan reports a READ of size 32 past it
#     on key generation; a copy with an 8-byte larger buffer is clean.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-39-10
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo ||
    { echo "SKIP $id: AVX2/BMI2 CPU required"; exit 77; }
opt=kem-39/Implementations/Optimized_Implementation
[ -d "$opt/WeaverKEM-256" ] || bad "optimized tree not found"
grep -qF 'uint16_t v[4];' "$opt/WeaverKEM-256/poly_compress_avx.c" &&
grep -qF '_mm_storeu_si128((__m128i *)v, _mm_and_si128(t, _mm_set1_epi16(1023)));' "$opt/WeaverKEM-256/poly_compress_avx.c" &&
grep -qF 'f0 = _mm256_loadu_si256((__m256i *)&buf[24 * i]);' "$opt/WeaverKEM-128/cbd_avx2.c" &&
grep -qF 'uint8_t buf[WEAVER_ETA1*WEAVER_N/4];' "$opt/WeaverKEM-128/poly.c" || bad "cited source lines differ"

s=$(mktemp -d) || exit 2
trap 'rm -rf -- "$s"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$s/p0.c"
gcc -fsanitize=address -o "$s/p0" "$s/p0.c" 2>/dev/null && "$s/p0" || { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
cat >"$s/drv.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include KEM_HDR
#include "drng.h"
DRNG_ctx drng_algorithm;
int main(int argc, char **argv) {
  int n = argc > 1 ? atoi(argv[1]) : 1, keygen_only = argc > 2, bad = 0, rc = 0;
  unsigned char seed[48]; for (int i = 0; i < 48; i++) seed[i] = (unsigned char)i;
  init_random_number(&drng_algorithm, seed, sizeof seed);
  unsigned char *pk = malloc(kem_get_pk_len_bytes()), *sk = malloc(kem_get_sk_len_bytes());
  unsigned char *ct = malloc(kem_get_ct_len_bytes());
  unsigned char *a = malloc(kem_get_ss_len_bytes()), *b = malloc(kem_get_ss_len_bytes());
  for (int t = 0; t < n; t++) {
    unsigned long long l1, l2, l3, l4, l5;
    rc |= kem_keygen(pk, &l1, sk, &l2);
    if (keygen_only) continue;
    rc |= kem_enc(pk, kem_get_pk_len_bytes(), a, &l3, ct, &l4);
    rc |= kem_dec(sk, kem_get_sk_len_bytes(), ct, kem_get_ct_len_bytes(), b, &l5);
    bad += memcmp(a, b, kem_get_ss_len_bytes()) != 0;
  }
  printf("runs=%d mismatches=%d rc=%d\n", n, bad, rc);
  return rc != 0;
}
C
core='drng.c auxfunc.c symmetric-iccs.c indcpa.c kem_cca.c msgenc.c bch_high.c bch_low.c polyvec.c poly.c ntt.c cbd.c reduce.c verify.c poly_invq.c cbd_avx2.c rejsample.c poly_compress_avx.c'
isa='-mavx2 -mbmi2 -mpopcnt'
build() { # dir set output cc flags...
    d=$1 n=$2 o=$3 cc=$4; shift 4
    if [ "$n" = 128 ]; then x='ntt3329_avx128.c poly_compress9.c'; m='-DWEAVER_MODE=1 -DWEAVER_USE_AVX_NTT128=1'
    else x='ntt7681_avx.c'; m='-DWEAVER_MODE=3 -DWEAVER_USE_AVX_NTT7681=1'; fi
    # shellcheck disable=SC2086
    (cd "$d" && $cc "$@" $isa -w $m -DWEAVER_USE_AVX_CBD=1 -DWEAVER_USE_AVX_COMPRESS=1 \
        "-DKEM_HDR=\"KEM_WeaverKEM-$n.h\"" -I. -o "$o" "$s/drv.c" $core $x KEM_WeaverKEM-$n.c -lm) \
        >"$s/cc.log" 2>&1 || { cat "$s/cc.log"; bad "build $o failed"; }
}
cp -R "$opt/WeaverKEM-256" "$s/w256fix" && cp -R "$opt/WeaverKEM-128" "$s/w128fix" || exit 2
sed -i 's/^  uint16_t v\[4\];$/  uint16_t v[8];/' "$s/w256fix/poly_compress_avx.c"
sed -i -e 's/^  uint8_t buf\[WEAVER_ETA1\*WEAVER_N\/4\];$/  uint8_t buf[WEAVER_ETA1*WEAVER_N\/4 + 8];/' \
       -e '/buf\[WEAVER_ETA1\*WEAVER_N\/4 + 8\]/{n;s/prf(buf, sizeof(buf), seed, nonce);/prf(buf, WEAVER_ETA1*WEAVER_N\/4, seed, nonce);/}' \
    "$s/w128fix/poly.c"
grep -qF 'uint16_t v[8];' "$s/w256fix/poly_compress_avx.c" &&
grep -qF 'prf(buf, WEAVER_ETA1*WEAVER_N/4, seed, nonce);' "$s/w128fix/poly.c" || bad "control copies not patched"

asan='-O1 -g -fsanitize=address -fno-omit-frame-pointer'
build "$PWD/$opt/WeaverKEM-256" 256 "$s/a256" gcc $asan
build "$s/w256fix" 256 "$s/a256f" gcc $asan
build "$PWD/$opt/WeaverKEM-128" 128 "$s/a128" gcc $asan
build "$s/w128fix" 128 "$s/a128f" gcc $asan
ASAN_OPTIONS=detect_leaks=0 "$s/a256" 1 k >/dev/null 2>"$s/e256"
grep -q '^WRITE of size 16' "$s/e256" && grep -q 'in poly_compress_pack4x10 .*poly_compress_avx.c:99' "$s/e256" ||
    { cat "$s/e256"; bad "no 16-byte write in poly_compress_pack4x10"; }
ASAN_OPTIONS=detect_leaks=0 "$s/a256f" 3 k >/dev/null 2>"$s/f256" || { cat "$s/f256"; bad "v[8] ASan control failed"; }
echo "WeaverKEM-256 gcc ASan key generation: $(grep -o 'stack-buffer-overflow' "$s/e256" | head -n 1) WRITE of size 16 at poly_compress_avx.c:99; v[8] copy clean"
ASAN_OPTIONS=detect_leaks=0 "$s/a128" 1 k >/dev/null 2>"$s/e128"
grep -q '^READ of size 32' "$s/e128" && grep -q 'in cbd3_avx .*cbd_avx2.c:112' "$s/e128" ||
    { cat "$s/e128"; bad "no 32-byte read in cbd3_avx"; }
grep -q "'buf' (line 120) <== Memory access at offset" "$s/e128" || { cat "$s/e128"; bad "read not attributed to buf"; }
ASAN_OPTIONS=detect_leaks=0 "$s/a128f" 3 k >/dev/null 2>"$s/f128" || { cat "$s/f128"; bad "padded-buffer ASan control failed"; }
echo "WeaverKEM-128 gcc ASan key generation: READ of size 32 at cbd_avx2.c:112 past 'buf' (poly.c:120); padded copy clean"
echo "ATTACK $id WeaverKEM-128 CONFIRMED: cbd3_avx reads 8 bytes past the 96-byte noise buffer"

N=${NGCC_RUNS:-50}
build "$PWD/$opt/WeaverKEM-256" 256 "$s/g256" gcc -O3 -fomit-frame-pointer
g=$("$s/g256" "$N") || bad "gcc -O3 build failed to run"
echo "WeaverKEM-256 gcc -O3: $g"
echo "$g" | grep -q "^runs=$N mismatches=0 rc=0" || bad "gcc control round trips failed"
cl=
for c in clang clang-22 clang-21 clang-20 clang-19 clang-18 clang-17 clang-16 /usr/bin/clang; do
    command -v "$c" >/dev/null 2>&1 || continue
    printf '#include <immintrin.h>\nint main(void){return _mm256_extract_epi16(_mm256_set1_epi16(0),0);}\n' >"$s/p.c"
    "$c" $isa -o "$s/p" "$s/p.c" 2>/dev/null && "$s/p" && { cl=$c; break; }
done
if [ -n "$cl" ]; then
    build "$PWD/$opt/WeaverKEM-256" 256 "$s/c256" "$cl" -O3 -fomit-frame-pointer
    build "$s/w256fix" 256 "$s/c256f" "$cl" -O3 -fomit-frame-pointer
    a=$("$s/c256" "$N"); b=$("$s/c256f" "$N")
    echo "WeaverKEM-256 $cl -O3 shipped: $a"
    echo "WeaverKEM-256 $cl -O3 v[8]:    $b"
    echo "$a" | grep -q "^runs=$N mismatches=$N rc=0" && echo "$b" | grep -q "^runs=$N mismatches=0 rc=0" ||
        bad "clang round trips do not show the failure"
    note="; $cl -O3 build fails $N/$N honest round trips, 0/$N with v[8]"
else
    note="; x86 clang unavailable, round-trip check skipped"
fi
echo "ATTACK $id WeaverKEM-256 CONFIRMED: poly_compress_pack4x10 writes 8 bytes past v[4]$note"
exit 0
