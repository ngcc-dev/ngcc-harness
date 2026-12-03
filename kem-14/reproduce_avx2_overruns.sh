#!/bin/sh
# kem-14-6: performance-optimized DTRU AVX2 code accesses memory out of
# bounds on honest calls.
#
# (1) poly_add_avx2 loops to DTRU_N/8/8 with 128 coefficients per iteration
#     (DTRU-2048 and DTRU-1536 poly.c:103), twice the polynomial. DTRU-2048
#     is built through the NGCC API (KEM_AlgorithmInstance.c) with gcc ASan:
#     kem_enc must report 32-byte WRITEs past 'sigma' and READs past 'hr'
#     and 'e' in pke_enc_avx2. A copy with the bound DTRU_N/8/16 must be
#     clean. With the Makefile flags the shipped and corrected trees must
#     give identical keys, ciphertexts and shared secrets over 20 round
#     trips. DTRU-1536 reaches the same loop only through the tree's kem.c
#     API: its own test_kem.c, built with ASan, must report it.
# (2) unpack_pk_avx (DTRU-Light pack.c:238) loads 16 bytes at a+630 of the
#     640-byte public key. With the Makefile flags, kem_enc on an exactly
#     sized key that ends at an inaccessible page must fault, and must
#     succeed with 6 bytes of slack.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-14-6
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 CPU required"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: x86-64 only"; exit 77 ;; esac
impl="kem-14/Implementations and Test_Vectors/Implementations"
perf="$impl/Optimized_Implementation/performance-optimized"
[ -d "$perf/DTRU-2048" ] || bad "performance-optimized tree not found"
for st in DTRU-2048 DTRU-1536; do
    grep -qF '  for (int i = 0; i < DTRU_N / 8 / 8; ++i) {' "$perf/$st/poly.c" || bad "$st poly.c:103 differs"
done
grep -qF 'poly_add_avx2(&sigma, &hr, &e);' "$perf/DTRU-2048/dtru.c" &&
grep -qF '__m128i hi = _mm_loadu_si128((__m128i const *)(a + 20 * i + 10));' "$perf/DTRU-Light/pack.c" || bad "cited source lines differ"
s=$(mktemp -d) || exit 2
trap 'rm -rf -- "$s"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$s/p.c"
gcc -fsanitize=address -o "$s/p" "$s/p.c" 2>/dev/null && "$s/p" || { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
cat >"$s/drv.c" <<'C'
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
/* argv[1] = round trips (digest mode) or "g"; argv[2] = slack before a PROT_NONE page */
int main(int argc, char **argv) {
  unsigned char seed[48]; for (int i = 0; i < 48; i++) seed[i] = (unsigned char)i;
  init_random_number(&drng_algorithm, seed, sizeof seed);
  size_t PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes(), CT = kem_get_ct_len_bytes(), SS = kem_get_ss_len_bytes();
  unsigned char *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), *a = malloc(SS), *b = malloc(SS);
  unsigned long long l1, l2, l3, l4, l5; uint64_t h = 1469598103934665603ULL; int bad = 0;
  if (argc > 2) {
    size_t sl = (size_t)atol(argv[2]), pg = (size_t)sysconf(_SC_PAGESIZE), span = ((PK + sl + pg - 1) / pg) * pg;
    unsigned char *m = mmap(NULL, span + pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED || mprotect(m + span, pg, PROT_NONE) || kem_keygen(pk, &l1, sk, &l2)) return 2;
    memcpy(m + span - sl - PK, pk, PK);
    int r = kem_enc(m + span - sl - PK, PK, a, &l3, ct, &l4) | kem_dec(sk, SK, ct, CT, b, &l5);
    printf("rc=%d ss_equal=%d\n", r, !memcmp(a, b, SS));
    return r;
  }
  int n = atoi(argv[1]);
  for (int t = 0; t < n; t++) {
    if (kem_keygen(pk, &l1, sk, &l2) || kem_enc(pk, PK, a, &l3, ct, &l4) || kem_dec(sk, SK, ct, CT, b, &l5)) return 2;
    bad += memcmp(a, b, SS) != 0;
    for (size_t i = 0; i < PK; i++) { h ^= pk[i]; h *= 1099511628211ULL; }
    for (size_t i = 0; i < CT; i++) { h ^= ct[i]; h *= 1099511628211ULL; }
    for (size_t i = 0; i < SS; i++) { h ^= a[i]; h *= 1099511628211ULL; }
  }
  printf("runs=%d mismatches=%d digest=%016llx\n", n, bad, (unsigned long long)h);
  return 0;
}
C
mk='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99'
asan='-O1 -g -mavx2 -fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer -std=c99'
mkvar() { # <tree dir> <variable> <fallback>: a source list from the submitted Makefile (absent in the harness copy)
    if [ -f "$1/Makefile" ]; then sed -n "/^$2 *=/,/[^\\\\]\$/p" "$1/Makefile" | sed "s/^$2 *=//; s/\\\\//g" | tr '\n' ' '; else printf ' %s ' "$3"; fi
}
mk_2048='dtru.c poly.c reduce.c coding.c randombytes.c cbd.c ntt.c ntt_avx2.c invntt_avx2.c shuffle.c inverse.c cpucycles.c speed.c pack.c pack_avx2.c kem.c fips202.c inverse_avx2.c'
mk_1536='dtru.c poly.c reduce.c coding.c randombytes.c cbd.c ntt.c ntt_avx2.c invntt_avx2.c inverse.c inverse_avx2.c cpucycles.c speed.c pack.c kem.c fips202.c'
mk_light='dtru.c poly.c reduce.c coding.c cbd.c ntt.c ntt_avx2.c invntt_avx2.c inverse.c inverse_avx2.c pack.c consts.c'
build() { # set tree out flags... (NGCC API, Makefile source lists)
    st=$1 d=$2 out=$3; shift 3; r="$PWD/$impl/Reference_Implementation/$st"
    if [ "$st" = DTRU-Light ]; then
        src="KEM_AlgorithmInstance.c auxfunc.c drng.c $(mkvar "$d" KAT_PKE_SOURCES "$mk_light")"
        (cd "$d" && gcc "$@" -w -DPK_PACK_OPT=1 -I. "$s/drv.c" $src -o "$out" -lm) >"$s/cc.log" 2>&1
    else
        src="KEM_AlgorithmInstance.c $(mkvar "$d" SOURCES "$mk_2048" | sed 's/ kem\.c / /')"
        (cd "$d" && gcc "$@" -w -DPK_PACK_OPT=1 -I. -I"$r" "$s/drv.c" $src "$r/auxfunc.c" "$r/drng.c" -o "$out" -lm) >"$s/cc.log" 2>&1
    fi || { cat "$s/cc.log"; bad "build $out failed"; }
}
cp -R "$perf/DTRU-2048" "$s/fix2048" || exit 2
sed -i 's|^  for (int i = 0; i < DTRU_N / 8 / 8; ++i) {$|  for (int i = 0; i < DTRU_N / 8 / 16; ++i) {|' "$s/fix2048/poly.c"
grep -qF 'DTRU_N / 8 / 8;' "$s/fix2048/poly.c" && bad "control copy not patched"
build DTRU-2048 "$PWD/$perf/DTRU-2048" "$s/a2048" $asan
build DTRU-2048 "$s/fix2048" "$s/a2048f" $asan
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 "$s/a2048" 1 >/dev/null 2>"$s/e2048"
grep -A2 '^WRITE of size 32' "$s/e2048" | grep -q 'in poly_add_avx2 ' && grep -q "'sigma' (line 82) <== Memory access at offset [0-9]* overflows" "$s/e2048" &&
grep -q "'hr' (line 82) <== Memory access at offset [0-9]* overflows" "$s/e2048" && grep -q 'in pke_enc_avx2 .*dtru.c:92' "$s/e2048" ||
    { cat "$s/e2048"; bad "no poly_add_avx2 overrun in DTRU-2048"; }
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 "$s/a2048f" 3 >/dev/null 2>"$s/f2048"
grep -q 'ERROR: AddressSanitizer' "$s/f2048" && { cat "$s/f2048"; bad "corrected DTRU-2048 copy not clean"; }
echo "DTRU-2048 gcc ASan kem_enc: $(grep -c '^WRITE of size 32' "$s/e2048") 32-byte WRITE sites past 'sigma'/into the next object, $(grep -c '^READ of size 32' "$s/e2048") READ sites past 'hr' and 'e' in poly_add_avx2; DTRU_N/8/16 copy clean"
build DTRU-2048 "$PWD/$perf/DTRU-2048" "$s/g2048" $mk
build DTRU-2048 "$s/fix2048" "$s/g2048f" $mk
x=$("$s/g2048" 20) && y=$("$s/g2048f" 20) || bad "DTRU-2048 Makefile-flag runs failed"
echo "DTRU-2048 Makefile flags, shipped:   $x"
echo "DTRU-2048 Makefile flags, corrected: $y"
[ "$x" = "$y" ] && echo "$x" | grep -q 'mismatches=0' || bad "DTRU-2048 outputs differ from the corrected copy"
echo "ATTACK $id DTRU-2048 CONFIRMED: every encapsulation and decapsulation writes 4096 bytes past a stack polynomial; outputs unchanged in this build"

d="$PWD/$perf/DTRU-1536"
t=$(mkvar "$d" SOURCES "$mk_1536")
(cd "$d" && gcc $asan -w -DPK_PACK_OPT=1 -I. test_kem.c $t -o "$s/t1536" -lm) >"$s/cc.log" 2>&1 || { cat "$s/cc.log"; bad "DTRU-1536 test_kem build failed"; }
(cd "$s" && ASAN_OPTIONS=detect_leaks=0 "$s/t1536" >/dev/null 2>"$s/e1536")
grep -q 'stack-buffer-overflow' "$s/e1536" && grep -A2 '^READ of size 32' "$s/e1536" | grep -q 'in poly_add_avx2 ' &&
    grep -q 'in kem_enc_avx2 .*kem.c:199' "$s/e1536" || { cat "$s/e1536"; bad "no DTRU-1536 overrun through kem.c"; }
grep -qF 'pke_enc(ct, pk, m, buf + DTRU_SHAREDKEYBYTES);' "$d/KEM_AlgorithmInstance.c" || bad "DTRU-1536 NGCC wrapper differs"
echo "ATTACK $id DTRU-1536 CONFIRMED: kem_enc_avx2 (kem.c) overruns in poly_add_avx2; the NGCC wrapper calls the scalar pke_enc"

build DTRU-Light "$PWD/$perf/DTRU-Light" "$s/gl" $mk
"$s/gl" g 6 >"$s/o6" 2>&1 || { cat "$s/o6"; bad "DTRU-Light with 6 bytes of slack failed"; }
"$s/gl" g 0 >"$s/o0" 2>&1; rc=$?
[ $rc -ge 128 ] || { cat "$s/o0"; bad "DTRU-Light exact key at a page end did not fault (rc=$rc)"; }
echo "DTRU-Light Makefile flags: exact 640-byte key ending at an inaccessible page: kem_enc dies with signal $((rc - 128)); 6 bytes of slack: $(cat "$s/o6")"
echo "ATTACK $id DTRU-Light CONFIRMED: unpack_pk_avx reads 6 bytes past an exactly sized public key"
exit 0
