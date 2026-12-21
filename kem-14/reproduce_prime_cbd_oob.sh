#!/bin/sh
# kem-14-9 (GH #330): DTRU-Prime AVX2 cbd1_avx2_fast (avx2_cbd.c:63) and
# cbd2_avx2_fast (avx2_cbd.c:136) write 1088 int16_t (2176 bytes) into a poly
# struct of DTRU_N=1087 int16_t (sizeof(poly)=2174, alignof(poly)=2),
# overflowing 2 bytes past r->coeffs[1086].
#
# Reached via performance-optimized/DTRU-Prime's kem_*_avx2 / pke_*_avx2 API
# (not via NGCC KEM_AlgorithmInstance.c, which calls scalar pke_*, nor via
# resource-optimized/DTRU-Prime's kem_*_avx2, which forward to scalar).
#
# Checks:
# 1. Unit canary test across all 256 values of the final input byte: 256/256
#    overwrites past sizeof(poly) in cbd1_avx2_fast and cbd2_avx2_fast vs 0/256
#    in scalar cbd1/cbd2 and cbd1_avx2_intrinsic/cbd2_avx2_intrinsic.
# 2. GCC AddressSanitizer on performance-optimized/DTRU-Prime: stack overflow
#    on 'fp' in kem_keygen_avx2 and on 'e' in kem_enc_avx2 and kem_dec_avx2;
#    15-coeff bounded tail control is ASan-clean; NGCC KEM_AlgorithmInstance.c
#    path is ASan-clean.
# 3. If x86-64 Clang is present: under Clang -O3 (where poly has alignof=2 and
#    zero stack padding), kem_keygen_avx2 overwrites saved %rbx (sk_byts) and
#    triggers stack-smashing SIGABRT under -fstack-protector-all, while
#    kem_enc_avx2 overwrites r.coeffs[0] with e.coeffs[1087], causing ~64/100
#    silent decapsulation failures against a scalar kem_dec peer (0/100 on the
#    bounded-tail control).
set -eu
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-14-9
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 CPU required"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: x86-64 only"; exit 77 ;; esac

P="$PWD/kem-14/Implementations and Test_Vectors/Implementations/Optimized_Implementation/performance-optimized/DTRU-Prime"
R="$PWD/kem-14/Implementations and Test_Vectors/Implementations/Reference_Implementation/DTRU-Prime"
[ -d "$P" ] && [ -d "$R" ] || bad "DTRU-Prime trees not found"
grep -qF '_mm256_storeu_si256((__m256i *)(out + i * 64 + 3 * 16), out3);' "$P/avx2_cbd.c" &&
grep -qF '_mm256_storeu_si256((__m256i *)(out + i * 32 + 16), out1);' "$P/avx2_cbd.c" &&
grep -qF 'poly_sample_keygen_f_avx2(&fp, coins);' "$P/dtru.c" &&
grep -qF 'poly_sample_enc_e_avx2(&e, coins + DTRU_CBD2_BYTES);' "$P/dtru.c" ||
    bad "cited DTRU-Prime source lines differ"

s=$(mktemp -d) || exit 2
trap 'rm -rf -- "$s"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null || true
echo 'int main(void){return 0;}' >"$s/p.c"
gcc -fsanitize=address -o "$s/p" "$s/p.c" 2>/dev/null && "$s/p" || { echo "SKIP $id: ASan unavailable"; exit 77; }

SRCS='dtru.c poly.c reduce.c coding.c cbd.c pack.c kem.c fips202.c inverse.c avx2_ntt.c avx2_cbd.c avx2_poly.c inv_dtru_prime1087_avx2.c radix_ntt_n1087.c'

# 1. Unit canary check
cat >"$s/canary.c" <<'C'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "cbd.h"
#include "avx2_cbd.h"
struct guarded { poly p; uint16_t canary; };
int main(void) {
    printf("sizeof(poly)=%zu alignof(poly)=%zu offsetof(canary)=%zu\n",
           sizeof(poly), _Alignof(poly), __builtin_offsetof(struct guarded, canary));
    uint8_t b1[DTRU_CBD1_BYTES], b2[DTRU_CBD2_BYTES];
    memset(b1, 0, sizeof b1); memset(b2, 0, sizeof b2);
    int h_c1 = 0, h_c2 = 0, h_ctrl = 0;
    for (int v = 0; v < 256; v++) {
        struct guarded g;
        b1[DTRU_CBD1_BYTES - 1] = (uint8_t)v;
        b2[DTRU_CBD2_BYTES - 1] = (uint8_t)v;
        g.canary = 0xA55A; cbd1(&g.p, b1); if (g.canary != 0xA55A) h_ctrl++;
        g.canary = 0xA55A; cbd1_avx2_intrinsic(&g.p, b1); if (g.canary != 0xA55A) h_ctrl++;
        g.canary = 0xA55A; cbd2(&g.p, b2); if (g.canary != 0xA55A) h_ctrl++;
        g.canary = 0xA55A; cbd2_avx2_intrinsic(&g.p, b2); if (g.canary != 0xA55A) h_ctrl++;
        g.canary = 0xA55A; cbd1_avx2_fast(&g.p, b1); if (g.canary != 0xA55A) h_c1++;
        g.canary = 0xA55A; cbd2_avx2_fast(&g.p, b2); if (g.canary != 0xA55A) h_c2++;
    }
    printf("canary_hits: controls=%d/1024 cbd1_avx2_fast=%d/256 cbd2_avx2_fast=%d/256\n", h_ctrl, h_c1, h_c2);
    return (sizeof(poly) == 2174 && _Alignof(poly) == 2 && h_ctrl == 0 && h_c1 == 256 && h_c2 == 256) ? 0 : 1;
}
C
gcc -O2 -mavx2 -DPK_PACK_OPT=1 -I"$P" -I"$R" -w "$s/canary.c" "$P/cbd.c" "$P/avx2_cbd.c" -o "$s/canary"
"$s/canary" || bad "unit canary check failed"

# 2. Full KEM ASan driver (unmodified vs bounded-tail patched control)
cat >"$s/asan_drv.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "api.h"
static uint64_t rng_st = 0x123456789abcdef0ULL;
void randombytes(unsigned char *x, unsigned long long xlen) {
    for (unsigned long long i = 0; i < xlen; i++) {
        rng_st = rng_st * 6364136223846793005ULL + 1442695040888963407ULL;
        x[i] = (unsigned char)(rng_st >> 56);
    }
}
int main(int argc, char **argv) {
    const char *m = argc > 1 ? argv[1] : "all";
    unsigned long long pkl = kem_get_pk_byts(), skl = kem_get_sk_byts(), ctl = kem_get_ct_byts(), ssl = kem_get_ss_byts(), ssl2 = ssl;
    unsigned char *pk = calloc(1, pkl), *sk = calloc(1, skl), *ct = calloc(1, ctl), *s1 = calloc(1, ssl), *s2 = calloc(1, ssl);
    if (!strcmp(m, "kg")) kem_keygen_avx2(pk, &pkl, sk, &skl);
    else if (!strcmp(m, "enc")) { kem_keygen(pk, &pkl, sk, &skl); kem_enc_avx2(pk, pkl, s1, &ssl, ct, &ctl); }
    else if (!strcmp(m, "dec")) { kem_keygen(pk, &pkl, sk, &skl); kem_enc(pk, pkl, s1, &ssl, ct, &ctl); kem_dec_avx2(sk, skl, ct, ctl, s2, &ssl2); }
    else {
        kem_keygen_avx2(pk, &pkl, sk, &skl);
        kem_enc_avx2(pk, pkl, s1, &ssl, ct, &ctl);
        kem_dec_avx2(sk, skl, ct, ctl, s2, &ssl2);
        printf("patched-all: eq=%d\n", memcmp(s1, s2, ssl) == 0);
    }
    free(pk); free(sk); free(ct); free(s1); free(s2);
    return 0;
}
C

build_dtru() {
    cc=$1 flags=$2 dir=$3 drv=$4 out=$5
    o="$s/o_$(basename "$out")"; mkdir -p "$o"; i=0
    for f in $SRCS; do $cc $flags -DPK_PACK_OPT=1 -I"$dir" -I"$R" -w -c "$dir/$f" -o "$o/f$i.o"; i=$((i+1)); done
    $cc $flags -DPK_PACK_OPT=1 -I"$dir" -I"$R" -w -c "$drv" -o "$o/drv.o"
    $cc $flags "$o"/*.o -o "$out" -lm
}

cp -R "$P" "$s/pat"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$s/pat/avx2_cbd.c" <<'PY'
import sys
p = sys.argv[1]; src = open(p).read()
o1 = "_mm256_storeu_si256((__m256i *)(out + i * 64 + 3 * 16), out3);"
n1 = "if (i == 16) { int16_t t[16]; _mm256_storeu_si256((__m256i *)t, out3); for (int k=0;k<15;k++) out[i*64+48+k]=t[k]; } else { " + o1 + " }"
o2 = "_mm256_storeu_si256((__m256i *)(out + i * 32 + 16), out1);"
n2 = "if (i == 33) { int16_t t[16]; _mm256_storeu_si256((__m256i *)t, out1); for (int k=0;k<15;k++) out[i*32+16+k]=t[k]; } else { " + o2 + " }"
open(p, "w").write(src.replace(o1, n1, 1).replace(o2, n2, 1))
PY

build_dtru gcc "-O2 -g -mavx2 -fsanitize=address -fno-omit-frame-pointer" "$P" "$s/asan_drv.c" "$s/asan_u"
build_dtru gcc "-O2 -g -mavx2 -fsanitize=address -fno-omit-frame-pointer" "$s/pat" "$s/asan_drv.c" "$s/asan_p"

for pair in "kg:fp" "enc:e" "dec:e"; do
    m=${pair%%:*}; var=${pair##*:}
    set +e
    ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 "$s/asan_u" "$m" >"$s/a_$m.log" 2>&1
    rc=$?
    set -e
    [ $rc -ne 0 ] && grep -q 'WRITE of size 32' "$s/a_$m.log" && grep -q 'avx2_cbd.c:63' "$s/a_$m.log" && grep -q "'$var'" "$s/a_$m.log" ||
        { cat "$s/a_$m.log"; bad "expected ASan WRITE of size 32 past '$var' in $m"; }
    echo "ASan $m: WRITE of size 32 at avx2_cbd.c:63 overflows '$var' (2174 bytes)"
done
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 "$s/asan_p" all || bad "patched ASan run failed"

# 3. Clang stack-corruption check (if x86-64 Clang is installed)
cl=
for c in "${CLANG:-}" /usr/bin/clang clang clang-22 clang-21; do
    [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64' && { cl=$c; break; }
done
if [ -n "$cl" ]; then
    cat >"$s/cl_drv.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "api.h"
static uint64_t rng_st = 1;
void randombytes(unsigned char *x, unsigned long long xlen) {
    for (unsigned long long i = 0; i < xlen; i++) {
        rng_st = rng_st * 6364136223846793005ULL + 1442695040888963407ULL;
        x[i] = (unsigned char)(rng_st >> 56);
    }
}
int main(int argc, char **argv) {
    unsigned long long pkl = kem_get_pk_byts(), skl = kem_get_sk_byts(), ctl = kem_get_ct_byts(), ssl = kem_get_ss_byts();
    unsigned char *pk = malloc(pkl), *sk = malloc(skl);
    if (argc > 1 && !strcmp(argv[1], "kg")) {
        rng_st = 0x9e3779b97f4a7c15ULL;
        kem_keygen_avx2(pk, &pkl, sk, &skl);
        puts("kg-ok");
        return 0;
    }
    unsigned char *ct = malloc(ctl), *ss_av = malloc(ssl), *ss_sc = malloc(ssl);
    int fails = 0;
    rng_st = 0x123456789abcdef0ULL;
    kem_keygen(pk, &pkl, sk, &skl);
    for (int t = 0; t < 100; t++) {
        unsigned long long c = ctl, l1 = ssl, l2 = ssl;
        rng_st = 0x517cc1b727220a95ULL * (uint64_t)(t + 1);
        kem_enc_avx2(pk, pkl, ss_av, &l1, ct, &c);
        kem_dec(sk, skl, ct, c, ss_sc, &l2);
        if (memcmp(ss_av, ss_sc, ssl) != 0) fails++;
    }
    printf("enc_avx2_to_scalar_dec_fails=%d/100\n", fails);
    return 0;
}
C
    build_dtru "$cl" "-O3 -mavx2" "$P" "$s/cl_drv.c" "$s/cl_u"
    build_dtru "$cl" "-O3 -mavx2" "$s/pat" "$s/cl_drv.c" "$s/cl_p"
    build_dtru "$cl" "-O3 -mavx2 -fstack-protector-all" "$P" "$s/cl_drv.c" "$s/cl_sp"
    build_dtru "$cl" "-O3 -mavx2 -fstack-protector-all" "$s/pat" "$s/cl_drv.c" "$s/cl_spp"
    CU=$("$s/cl_u"); CP=$("$s/cl_p")
    echo "$cl -O3 unmodified: $CU | patched: $CP"
    [ "$CP" = "enc_avx2_to_scalar_dec_fails=0/100" ] || bad "patched Clang interop failed"
    [ "$CU" != "enc_avx2_to_scalar_dec_fails=0/100" ] || bad "expected Clang enc_avx2->scalar_dec interop failures"
    set +e; "$s/cl_sp" kg >/dev/null 2>"$s/sp.log"; rc_u=$?; set -e
    "$s/cl_spp" kg >/dev/null || bad "patched Clang stack-protector failed"
    [ $rc_u -ne 0 ] || bad "expected stack-protector abort on unmodified Clang kem_keygen_avx2"
    echo "$cl -O3 -fstack-protector-all kem_keygen_avx2: unmodified crashed (rc=$rc_u, stack smashing); patched exited 0"
fi

echo "ATTACK $id CONFIRMED: DTRU-Prime cbd1_avx2_fast/cbd2_avx2_fast write 2 bytes past poly (2174 bytes), overflowing 'fp'/'e' on the stack under ASan and causing stack-smashing crashes and silent enc_avx2->scalar_dec failures under x86-64 Clang"
exit 0
