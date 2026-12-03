#!/bin/sh
# kem-09-6: the additional (AVX2) CheetahKEM trees overrun Cheetah128
# stack arrays and use 32-byte-aligned loads on unaligned buffers.
#
# (1) Cheetah128 (N = 640) packs and unpacks the secret in blocks of 256
#     coefficients (poly.c:607 and :668), so the third block covers
#     s[512..767]. gcc ASan, honest round trip: key generation must report a
#     READ past 's' (KEM_Cheetah.c:62) at poly.c:611 and decapsulation WRITEs
#     past 's' (KEM_Cheetah.c:179) at poly.c:719; additional Cheetah384,
#     which uses scalar 13-bit packing, is the clean control.
# (2) Cheetah128, -256 and -512 load caller and stack data with
#     _mm256_load_si256 (vmovdqa). Built with the makefile flags (-O3 -mavx2
#     -march=native -fomit-frame-pointer), gcc must survive 20 of 20
#     processes, each doing one round trip. With an x86 clang and the same
#     flags each set must die with SIGSEGV in at least one of 20 (stack
#     placement varies with ASLR; about half crash), and a copy using
#     _mm256_loadu_si256 must survive 20 of 20.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-09-6
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 CPU required"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: x86-64 only"; exit 77 ;; esac
add=kem-09/Implementations/Additional_Implementation
grep -qF '#define N 640' "$add/Cheetah128/params.h" &&
grep -qF '    for (size_t i = 0; i < datalen; i += 256) {' "$add/Cheetah128/poly.c" &&
grep -qF '    for (size_t i = 0; i < outlen; i += 256) {' "$add/Cheetah128/poly.c" &&
grep -qF 'encode_13bit_lsb(s, CHEETAH_K*N, sk);' "$add/Cheetah128/KEM_Cheetah.c" &&
grep -qF 'decode_13bit_lsb(sk, CHEETAH_K*N, s);' "$add/Cheetah128/KEM_Cheetah.c" || bad "cited Cheetah128 source lines differ"
for n in 128 256 512; do grep -q '_mm256_load_si256' "$add/Cheetah$n/poly.c" || bad "Cheetah$n has no aligned loads"; done
s=$(mktemp -d) || exit 2
trap 'rm -rf -- "$s"' EXIT HUP INT TERM
cat >"$s/drv.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEM_Cheetah.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
int main(void) {
  unsigned char seed[48]; for (int i = 0; i < 48; i++) seed[i] = (unsigned char)i;
  init_random_number(&drng_algorithm, seed, sizeof seed);
  size_t PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes(), CT = kem_get_ct_len_bytes(), SS = kem_get_ss_len_bytes();
  unsigned char *pk = aligned_alloc(64, (PK + 63) & ~(size_t)63), *sk = aligned_alloc(64, (SK + 63) & ~(size_t)63);
  unsigned char *ct = aligned_alloc(64, (CT + 63) & ~(size_t)63), *a = malloc(SS), *b = malloc(SS);
  unsigned long long l1, l2, l3, l4, l5;
  int r = kem_keygen(pk, &l1, sk, &l2) | kem_enc(pk, PK, a, &l3, ct, &l4) | kem_dec(sk, SK, ct, CT, b, &l5);
  printf("rc=%d ss_equal=%d\n", r, !memcmp(a, b, SS));
  return r || memcmp(a, b, SS);
}
C
build() { # dir out cc flags...
    d=$1 o=$2 cc=$3; shift 3
    (cd "$d" && $cc "$@" -w -I. "$s/drv.c" auxfunc.c drng.c mod.c ntt.c poly.c KEM_Cheetah.c -o "$o") >"$s/cc.log" 2>&1 ||
        { cat "$s/cc.log"; bad "build $o failed"; }
}
runs() { # binary -> number of SIGSEGV deaths in 20 processes; any other failure aborts
    k=0; c=0
    while [ $k -lt 20 ]; do
        "$1" >"$s/run.log" 2>&1; rc=$?
        if [ $rc -eq 139 ] || [ $rc -eq 11 ]; then c=$((c + 1)); elif [ $rc -ne 0 ]; then cat "$s/run.log"; bad "$1 failed with rc=$rc"; fi
        k=$((k + 1))
    done
    echo $c
}
echo 'int main(void){return 0;}' >"$s/p.c"
if gcc -fsanitize=address -o "$s/p" "$s/p.c" 2>/dev/null && "$s/p"; then
    asan='-O1 -g -mavx2 -fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer'
    build "$PWD/$add/Cheetah128" "$s/a128" gcc $asan
    build "$PWD/$add/Cheetah384" "$s/a384" gcc $asan
    ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 "$s/a128" >/dev/null 2>"$s/e128"
    grep -q "in encode_13bit_lsb .*Cheetah128/poly.c:611" "$s/e128" && grep -q "'s' (line 62) <== Memory access at offset [0-9]* overflows" "$s/e128" &&
    grep -A1 '^WRITE of size 2' "$s/e128" | grep -q 'in decode_13bit_lsb .*Cheetah128/poly.c:719' &&
    grep -q "'s' (line 179) <== Memory access at offset [0-9]* overflows" "$s/e128" || { cat "$s/e128"; bad "Cheetah128 stack overrun not reported"; }
    o=$(ASAN_OPTIONS=detect_leaks=0 "$s/a384" 2>"$s/e384") && ! grep -q 'ERROR: AddressSanitizer' "$s/e384" || { cat "$s/e384"; bad "Cheetah384 ASan control failed"; }
    echo "Cheetah128 gcc ASan: key generation READ past 's' at poly.c:611, decapsulation $(grep -c '^WRITE of size 2' "$s/e128") WRITE sites past 's' in decode_13bit_lsb; Cheetah384 control clean ($o)"
    echo "ATTACK $id Cheetah128 CONFIRMED: secret packing reads 256 bytes and unpacking writes 256 bytes past 640-entry stack arrays"
else
    echo 'SKIP ASan part: AddressSanitizer unavailable'
fi
cl=
for c in clang clang-22 clang-21 clang-20 clang-19 clang-18 clang-17 clang-16 /usr/bin/clang; do
    command -v "$c" >/dev/null 2>&1 || continue
    printf '#include <immintrin.h>\nint main(void){return _mm256_extract_epi16(_mm256_set1_epi16(0),0);}\n' >"$s/q.c"
    "$c" -mavx2 -o "$s/q" "$s/q.c" 2>/dev/null && "$s/q" && { cl=$c; break; }
done
[ -n "$cl" ] || { echo "SKIP $id alignment part: x86 clang unavailable"; exit 77; }
mk='-O3 -mavx2 -march=native -fomit-frame-pointer'
for n in 128 256 512; do
    cp -R "$add/Cheetah$n" "$s/u$n" && sed -i 's/_mm256_load_si256(/_mm256_loadu_si256(/g' "$s/u$n/poly.c" || exit 2
    build "$PWD/$add/Cheetah$n" "$s/g$n" gcc $mk
    build "$PWD/$add/Cheetah$n" "$s/c$n" "$cl" $mk
    build "$s/u$n" "$s/cu$n" "$cl" $mk
    g=$(runs "$s/g$n"); c=$(runs "$s/c$n"); u=$(runs "$s/cu$n")
    echo "Cheetah$n makefile flags: gcc SIGSEGV $g/20, $cl SIGSEGV $c/20, $cl with loadu $u/20"
    [ "$g" -eq 0 ] && [ "$u" -eq 0 ] && [ "$c" -ge 1 ] || bad "Cheetah$n alignment pattern not reproduced"
    echo "ATTACK $id Cheetah$n CONFIRMED: aligned AVX2 loads crash $cl builds with the makefile flags"
done
exit 0
