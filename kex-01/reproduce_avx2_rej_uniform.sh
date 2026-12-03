#!/bin/sh
# kex-01-5: the shared AVX2 rej_uniform (avx2/rejsample_avx2.c) used by the
# optimized ADKEX-128 and -256 trees reads 4 bytes past the 504-byte stack
# buffer of DKE_gen_matrix. Its 12-byte loop tests pos + 12 <= buflen but
# loads 16 bytes (:241-242); at pos = 492 the load covers buf[492..507].
#
# For each set the DKE core is built with gcc AddressSanitizer from the
# submitted optimized tree (the build.sh flags without -flto, plus
# -fpermissive: GCC 14+ rejects the -256 poly.c, which calls memcpy
# without <string.h>) and
# DKE_CPA_keygen_derand, which every key generation calls, runs 400 times
# with counter-derived coins. The unmodified tree must report a READ of
# size 16 at rejsample_avx2.c:242 into 'buf' (random_sampling.c:1411); a
# copy whose buf has 16 spare bytes must be clean and give the same public
# keys, so the extra bytes do not change the output.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-01-5
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 CPU required"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: x86-64 only"; exit 77 ;; esac
opt=kex-01/Implementations/Optimized_Implementation
s=$(mktemp -d) || exit 2
trap 'rm -rf -- "$s"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$s/p.c"
gcc -fsanitize=address -o "$s/p" "$s/p.c" 2>/dev/null && "$s/p" || { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
cat >"$s/drv.c" <<'C'
#include <stdio.h>
#include <stdint.h>
#include "parameters.h"
#include "dkecpa.h"
int main(void) {
  static uint8_t pk[DKE_PKBYTES], sk[DKE_CPA_SKABYTES];
  uint8_t coins[DKE_SEEDBYTES];
  uint64_t h = 1469598103934665603ULL;
  for (unsigned t = 0; t < 400; t++) {
    for (unsigned i = 0; i < DKE_SEEDBYTES; i++) coins[i] = (uint8_t)(t * 131u + i * 7u + (t >> 8));
    DKE_CPA_keygen_derand(pk, sk, coins);
    for (unsigned i = 0; i < DKE_PKBYTES; i++) { h ^= pk[i]; h *= 1099511628211ULL; }
  }
  printf("keygens=400 pk-digest=%016llx\n", (unsigned long long)h);
  return 0;
}
C
core='sm3.c dke_sm3.c dke_hash.c reduce.c ntt.c poly.c polyvec.c random_sampling.c dke_utils.c packing.c verify.c dkecpa.c drng.c auxfunc.c avx2/ntt_avx2.c avx2/poly_avx2.c avx2/consts_avx2.c avx2/consts512_avx2.c avx2/verify_avx2.c avx2/rejsample_avx2.c avx2-512p/consts.c avx2-dkek/consts.c'
asm='avx2-linux/ntt256_avx2.S avx2-linux/ntt_dkek_avx2.S avx2-linux/ntt_tobytes_avx2.S avx2-linux/invntt256_avx2.S avx2-linux/invntt_dkek_avx2.S avx2-linux/ntt512_avx2.S avx2-linux/invntt512_avx2.S avx2-linux/basemul_avx2.S avx2-linux/basemul_dkek_avx2.S avx2-linux/basemul512_avx2.S avx2-512/ntt512.S avx2-512p/ntt.S avx2-512p/invntt.S avx2-512p/basemul.S avx2-512p/shuffle.S avx2-512p/fq.S avx2-linux/poly_ops_avx2.S avx2-linux/ntt_large_avx2.S avx2-linux/ntt_large512_avx2.S avx2-linux/ntt_unrolled_avx2.S avx2-dkek/ntt.S avx2-dkek/invntt.S avx2-dkek/basemul.S avx2-dkek/shuffle.S avx2-dkek/fq.S'
build() { # tree mode out
    o=$s/obj.$$; rm -rf "$o"; mkdir "$o"; n=0
    cf="-std=gnu99 -O1 -g -fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer -fcommon -I. -mavx2 -DDKM_LINUX -DDKE_AVX2_NTT256_ASM -DDKE_NTT512_PACKED -DDKE_MODE=$2 -DDKE_HASH=0 -DDKE_RANDOM=0 -w -fpermissive"
    for f in $core "$s/drv.c"; do
        (cd "$1" && gcc $cf -c "$f" -o "$o/c$n.o") >"$s/cc.log" 2>&1 || { cat "$s/cc.log"; bad "compile $f failed"; }; n=$((n+1))
    done
    for f in $asm; do
        (cd "$1" && gcc $cf -Iavx2-linux -Iavx2 -Iavx2-dkek -Iavx2-512p -DDKEK_K=3 -c "$f" -o "$o/a$n.o") >"$s/cc.log" 2>&1 || { cat "$s/cc.log"; bad "assemble $f failed"; }; n=$((n+1))
    done
    gcc -fsanitize=address -o "$3" "$o"/*.o -lm >"$s/cc.log" 2>&1 || { cat "$s/cc.log"; bad "link $3 failed"; }
}
for set in 128 256; do
    d=$opt/ADKEX-$set
    [ -d "$d" ] || bad "$d not found"
    grep -qF 'while (ctr <= len - 8 && pos + 12 <= buflen) {' "$d/avx2/rejsample_avx2.c" &&
    grep -qF 'f = _mm_loadu_si128((__m128i *)&buf[pos]);' "$d/avx2/rejsample_avx2.c" &&
    grep -qF 'uint8_t buf[DKE_GEN_MATRIX_NBLOCKS * DKE_XOF_BLOCKBYTES];' "$d/random_sampling.c" ||
        bad "cited source lines differ in $d"
    cp -R "$d" "$s/pad$set" || exit 2
    sed -i 's/^    uint8_t buf\[DKE_GEN_MATRIX_NBLOCKS \* DKE_XOF_BLOCKBYTES\];$/    uint8_t buf[DKE_GEN_MATRIX_NBLOCKS * DKE_XOF_BLOCKBYTES + 16];/' "$s/pad$set/random_sampling.c"
    grep -qF 'DKE_XOF_BLOCKBYTES + 16];' "$s/pad$set/random_sampling.c" || bad "control copy not patched"
    build "$PWD/$d" $set "$s/a$set"
    build "$s/pad$set" $set "$s/b$set"
    A=$(ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 "$s/a$set" 2>"$s/e$set") || bad "ADKEX-$set run failed"
    B=$(ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 "$s/b$set" 2>"$s/f$set") || bad "ADKEX-$set padded run failed"
    grep -q '^READ of size 16' "$s/e$set" && grep -q 'in rej_uniform .*rejsample_avx2.c:242' "$s/e$set" &&
        grep -q "'buf' (line 1411) <== Memory access at offset" "$s/e$set" ||
        { cat "$s/e$set"; bad "no 16-byte read past buf in ADKEX-$set"; }
    grep -q 'ERROR: AddressSanitizer' "$s/f$set" && { cat "$s/f$set"; bad "padded ADKEX-$set copy not clean"; }
    [ "$A" = "$B" ] || bad "ADKEX-$set public keys differ from the padded copy ($A / $B)"
    echo "ADKEX-$set: $(grep -o "Memory access at offset [0-9]* partially overflows" "$s/e$set" | head -n 1) 'buf' [504 bytes]; padded copy clean; $A in both"
    echo "ATTACK $id ADKEX-$set CONFIRMED: rej_uniform reads 4 bytes past DKE_gen_matrix's 504-byte stack buffer"
done
exit 0
