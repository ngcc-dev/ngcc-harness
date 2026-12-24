#!/bin/sh
# sign-27-14 (GitHub #385) and sign-27-15 (GitHub #387): SQIsignTriangle
# optimized broadwell field backend drops five end-of-row carries in Level 5
# gf27500_square and reuses a stale carry-in in Level 1 gf5248_mul_small and
# Level 5 gf27500_mul_small.
#
# Checks Optimized_Implementation / Reference_Implementation build configs
# (when CMakeLists.txt files are present) and exact buggy header lines, then
# compiles standalone C drivers directly with gcc -O3 -std=c11 -funroll-loops
# -DNDEBUG (no CMake or GMP required) to verify:
#   1. Level 5 fp_sqrt & fp2_sqrt: shipped broadwell fails on 9, -7,
#      35/49943 small positive squares < 100000, 483/483 negative squares
#      -1..-1000, and 33/1000 fp2_sqrt(0+ki) (including 0+3i and 0-3i);
#      Reference lvl5 and a 5-carry-patched broadwell copy return 0 wrong roots.
#   2. Level 1 gf5248_mul_small (canonical fp_decode inputs: x=50 clean,
#      x=51 clean on reduced < p1 input L1_CANON_x52 and triggers +R1^-1 on
#      partially reduced gf5248_decode input L1_CANON_x51, x=52 and x=127
#      yield +R1^-1; Reference and fold-from-0 patched controls exact) and
#      Level 5 gf27500_mul_small (x=151 clean; x=152 and x=0x7fffffff yield
#      +R5^-1; Reference and fold-from-0 patched controls exact).
#   3. Level 1 internal helper ec_curve_to_basis_2f_from_hint (basis.c)
#      divergence on handpicked canonical decoded curves (L1_CANON_x52, 1) with
#      hint_P=52, (L1_CANON_x127, 2) with hint_P=127, and (L1_CANON_x51, 9) with
#      hint_P=51: shipped broadwell diverges from Reference while fold-from-0
#      patched broadwell matches Reference bit-for-bit (and controls hint_P=50,
#      64 match across all three; does not establish a generated hint or
#      end-to-end signature failure).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-27-14
CC=${CC:-gcc}

arch=$(uname -m 2>/dev/null || echo unknown)
if [ "$arch" != "x86_64" ] && [ "$arch" != "amd64" ]; then
    echo "SKIP $ID: broadwell fp_asm.S requires x86_64 (got $arch)"
    exit 77
fi
if [ -r /proc/cpuinfo ]; then
    flags=$(grep -m1 '^flags' /proc/cpuinfo 2>/dev/null || true)
    if [ -n "$flags" ]; then
        case " $flags " in
            *" bmi2 "*" adx "*|*" adx "*" bmi2 "*) ;;
            *) echo "SKIP $ID: broadwell fp_asm.S requires x86_64 BMI2 and ADX"; exit 77 ;;
        esac
    fi
fi
for t in "$CC" grep sed cmp xargs mktemp; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done

fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }

check_line() { # $1 file, $2 line_no, $3 expected fixed substring
    got=$(sed -n "${2}p" "$1")
    printf '%s\n' "$got" | grep -qF "$3" || fail "$1:$2 expected '$3', got '$got'"
}

I=sign-27/Implementations
OPT1="$I/Optimized_Implementation/SQIsignTriangle_lvl1"
OPT2="$I/Optimized_Implementation/SQIsignTriangle_lvl2"
OPT5="$I/Optimized_Implementation/SQIsignTriangle_lvl5"
OPT6="$I/Optimized_Implementation/SQIsignTriangle_lvl6"
REF1="$I/Reference_Implementation/SQIsignTriangle_lvl1"
REF5="$I/Reference_Implementation/SQIsignTriangle_lvl5"

# 1. Build configuration (when CMakeLists.txt files are present) & static source checks
cmake_checked=0
for l in 1 2 5 6; do
    od="$I/Optimized_Implementation/SQIsignTriangle_lvl$l"
    rd="$I/Reference_Implementation/SQIsignTriangle_lvl$l"
    [ -d "$od/sqisigntriangle/src" ] || fail "$od/sqisigntriangle/src not found"
    [ -d "$rd/sqisigntriangle/src" ] || fail "$rd/sqisigntriangle/src not found"
    if [ -f "$od/CMakeLists.txt" ]; then
        grep -qF 'set(SQISIGN_BUILD_TYPE broadwell' "$od/CMakeLists.txt" \
            || fail "$od/CMakeLists.txt does not select broadwell"
        cmake_checked=$((cmake_checked + 1))
    fi
    if [ -f "$od/sqisigntriangle/CMakeLists.txt" ]; then
        grep -qF 'elseif (${SQISIGN_BUILD_TYPE} MATCHES "broadwell")' "$od/sqisigntriangle/CMakeLists.txt" \
            || fail "$od/sqisigntriangle/CMakeLists.txt missing broadwell branch"
        grep -qF 'SQISIGN_GF_IMPL_BROADWELL' "$od/sqisigntriangle/CMakeLists.txt" \
            || fail "$od/sqisigntriangle/CMakeLists.txt missing SQISIGN_GF_IMPL_BROADWELL"
    fi
    if [ -f "$rd/CMakeLists.txt" ]; then
        grep -qF 'set(SQISIGN_BUILD_TYPE ref' "$rd/CMakeLists.txt" \
            || fail "$rd/CMakeLists.txt does not select ref"
    fi
done
if [ "$cmake_checked" -gt 0 ]; then
    echo "  config: all $cmake_checked Optimized_Implementation wrapper CMakeLists.txt select SQISIGN_BUILD_TYPE broadwell (Reference trees select ref)"
else
    echo "  config: wrapper CMakeLists.txt absent in this checkout; checking shipped broadwell sources directly"
fi

H5="$OPT5/sqisigntriangle/src/gf/broadwell/lvl5/include/gf27500.h"
H1="$OPT1/sqisigntriangle/src/gf/broadwell/lvl1/include/gf5248.h"
H3="$OPT5/sqisigntriangle/src/gf/broadwell/lvl3/include/gf65376.h"
H2="$OPT2/sqisigntriangle/src/gf/broadwell/lvl2/include/gf9309.h"
H6="$OPT6/sqisigntriangle/src/gf/broadwell/lvl6/include/gf1131016.h"

check_line "$H5" 1123 '(void)inner_gf27500_adc(cc, e13, 0, &e13);'
check_line "$H5" 1138 '(void)inner_gf27500_adc(cc, e12, 0, &e12);'
check_line "$H5" 1150 '(void)inner_gf27500_adc(cc, e11, 0, &e11);'
check_line "$H5" 1159 '(void)inner_gf27500_adc(cc, e10, 0, &e10);'
check_line "$H5" 1165 '(void)inner_gf27500_adc(cc, e9, 0, &e9);'
check_line "$H5" 557  'cc = inner_gf27500_adc(cc, d0, quo, &d0);'
check_line "$H1" 475  'cc = inner_gf5248_adc(cc, d0, quo, &d0);'
check_line "$H3" 896  '(void)inner_gf65376_adc(cc, e9, 0, &e9);'
check_line "$H3" 904  '(void)inner_gf65376_adc(cc, e8, 0, &e8);'
check_line "$H3" 909  '(void)inner_gf65376_adc(cc, e7, 0, &e7);'
check_line "$H3" 501  'cc = inner_gf65376_adc(cc, d0, quo, &d0);'
check_line "$H2" 224  'cc = inner_gf9309_adc(0, d0, quo, &d0);'
check_line "$H6" 477  'cc = inner_gf1131016_adc(0, d0, quo, &d0);'
check_line "$OPT5/sqisigntriangle/src/gf/broadwell/lvl5/fp.c" 13 '(void)gf27500_sqrt(x, &tmp);'
check_line "$OPT5/sqisigntriangle/src/gf/broadwell/lvlx/fp2.c" 93 'fp_sqrt(&x0);'
check_line "$OPT1/sqisigntriangle/src/ec/ref/lvlx/basis.c" 372 'fp2_mul_small(&P.x, &curve->A, hint_P);'
echo "  source: exact buggy lines confirmed in gf27500.h, gf5248.h, unsubmitted gf65376.h, and basis.c; gf9309.h & gf1131016.h fold from 0"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

# 2. Write standalone drivers:
#    (a) Level 5 fp_sqrt & fp2_sqrt + gf27500_mul_small driver
cat > "$tmp/drv_l5.c" <<'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "fp.h"
#include "fp2.h"

/* R_5^{-1} mod (27*2^500 - 1) = 729 * 2^488 = 0x2d9 * 2^488 */
static const uint8_t R5_INV_BYTES[64] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0xd9,0x02,0x00
};

/* Canonical L5 input with Montgomery form a_mont = p5 - 1 (max reduced < p5) */
static const uint8_t L5_CANON_x151[64] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff, 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff, 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff, 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff, 0xff,0xff,0xff,0xff,0xff,0x26,0xad,0x01
};

/* Canonical L5 inputs with a_mont = (0,...,UINT64_MAX, floor((2^64-1)/x)) * R5^-1 mod p5 */
static const uint8_t L5_CANON_x152[64] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x50,0xfe,
    0xff,0xff,0xff,0xff,0xff,0xff,0xcf,0x43, 0x79,0x0d,0xe5,0x35,0x94,0xd7,0x02,0x00
};

static const uint8_t L5_CANON_x7fffffff[64] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x50,0xfe,
    0xff,0xff,0xff,0xff,0xff,0xff,0x6f,0x08, 0x00,0x00,0x60,0x03,0x00,0x00,0x00,0x00
};

static int check_fp_sqrt(const fp_t *a) {
    fp_t r, sq;
    fp_copy(&r, a);
    fp_sqrt(&r);
    fp_sqr(&sq, &r);
    return fp_is_equal(&sq, a) != 0;
}

static int test_mul_small_case(const uint8_t bytes[64], uint32_t x, int *diff_is_rinv) {
    fp_t a, got, fx, want, diff;
    uint32_t dec_ok = fp_decode(&a, bytes);
    if (!dec_ok) return -1;
    fp_mul_small(&got, &a, x);
    fp_set_small(&fx, x);
    fp_mul(&want, &a, &fx);
    if (fp_is_equal(&got, &want)) {
        *diff_is_rinv = 0;
        return 1;
    }
    fp_sub(&diff, &got, &want);
    uint8_t dbuf[64];
    fp_encode(dbuf, &diff);
    *diff_is_rinv = (memcmp(dbuf, R5_INV_BYTES, 64) == 0);
    return 0;
}

int main(int argc, char **argv) {
    int mode = (argc > 1 && strcmp(argv[1], "mul") == 0) ? 1 : 0;
    if (mode == 0) {
        fp_t a, neg;
        fp_set_small(&a, 9);
        int ok9 = check_fp_sqrt(&a);
        fp_set_small(&a, 7);
        fp_neg(&neg, &a);
        int okm7 = check_fp_sqrt(&neg);

        int pos_sq = 0, pos_bad = 0;
        for (uint32_t k = 1; k < 100000; k++) {
            fp_set_small(&a, k);
            if (fp_is_square(&a)) {
                pos_sq++;
                if (!check_fp_sqrt(&a)) pos_bad++;
            }
        }

        int neg_sq = 0, neg_bad = 0;
        for (uint32_t k = 1; k <= 1000; k++) {
            fp_set_small(&a, k);
            fp_neg(&neg, &a);
            if (fp_is_square(&neg)) {
                neg_sq++;
                if (!check_fp_sqrt(&neg)) neg_bad++;
            }
        }

        int fp2_bad = 0;
        for (uint32_t k = 1; k <= 1000; k++) {
            fp2_t z, r, sq;
            fp_set_zero(&z.re);
            fp_set_small(&z.im, k);
            fp2_copy(&r, &z);
            fp2_sqrt(&r);
            fp2_sqr(&sq, &r);
            if (!fp2_is_equal(&sq, &z)) fp2_bad++;
        }

        fp2_t z3, r3, sq3;
        fp_set_zero(&z3.re); fp_set_small(&z3.im, 3);
        fp2_copy(&r3, &z3); fp2_sqrt(&r3); fp2_sqr(&sq3, &r3);
        int ok_p3i = fp2_is_equal(&sq3, &z3) != 0;
        fp_neg(&z3.im, &z3.im);
        fp2_copy(&r3, &z3); fp2_sqrt(&r3); fp2_sqr(&sq3, &r3);
        int ok_m3i = fp2_is_equal(&sq3, &z3) != 0;

        printf("sqrt9=%d sqrtm7=%d pos=%d/%d neg=%d/%d fp2=%d/1000 p3i=%d m3i=%d\n",
               ok9, okm7, pos_bad, pos_sq, neg_bad, neg_sq, fp2_bad, ok_p3i, ok_m3i);
    } else {
        int r151 = 0, r152 = 0, rmax = 0;
        int ok151 = test_mul_small_case(L5_CANON_x151, 151, &r151);
        int ok152 = test_mul_small_case(L5_CANON_x152, 152, &r152);
        int okmax = test_mul_small_case(L5_CANON_x7fffffff, 0x7fffffffu, &rmax);
        printf("x151_ok=%d x152_ok=%d x152_rinv=%d xmax_ok=%d xmax_rinv=%d\n",
               ok151, ok152, r152, okmax, rmax);
    }
    return 0;
}
EOF

#    (b) Level 1 gf5248_mul_small + ec_curve_to_basis_2f_from_hint (basis.c) driver
cat > "$tmp/drv_l1.c" <<'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "ec.h"
#include "fp2.h"
#include "ec_params.h"

/* R_1^{-1} mod (5*2^248 - 1) = 25 * 2^240 = 0x19 * 2^240 */
static const uint8_t R1_INV_BYTES[32] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x19,0x00
};

/* Canonical L1 input with Montgomery form p1 - 1 (max reduced < p1) */
static const uint8_t L1_CANON_P1M1[32] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff, 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff, 0xff,0xff,0xff,0xff,0xff,0xff,0xe6,0x04
};

/* Canonical L1 input (< p1) whose gf5248_decode output is partially reduced (> p1)
 * with v3 = 0x0505050505050505, v2 = UINT64_MAX, triggering x = 51 */
static const uint8_t L1_CANON_x51[32] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xfb,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x1d, 0x19,0x19,0x19,0x19,0x19,0x19,0xa9,0x01
};

/* Canonical L1 inputs with reduced (< p1) Montgomery form (0, 0, UINT64_MAX, floor((2^64-1)/x)) */
static const uint8_t L1_CANON_x52[32] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xfb,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xa0, 0xd8,0x89,0x9d,0xd8,0x89,0x9d,0x18,0x00
};

static const uint8_t L1_CANON_x127[32] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xfb,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0e, 0x85,0x42,0xa1,0x50,0x28,0x14,0x0a,0x00
};

static int test_mul_small_case(const uint8_t bytes[32], uint32_t x, int *diff_is_rinv) {
    fp_t a, got, fx, want, diff;
    uint32_t dec_ok = fp_decode(&a, bytes);
    if (!dec_ok) return -1;
    fp_mul_small(&got, &a, x);
    fp_set_small(&fx, x);
    fp_mul(&want, &a, &fx);
    if (fp_is_equal(&got, &want)) {
        *diff_is_rinv = 0;
        return 1;
    }
    fp_sub(&diff, &got, &want);
    uint8_t dbuf[32];
    fp_encode(dbuf, &diff);
    *diff_is_rinv = (memcmp(dbuf, R1_INV_BYTES, 32) == 0);
    return 0;
}

static void print_hex(const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
}

static void run_basis_case(const char *tag, const uint8_t re_bytes[32], uint32_t im_val, uint8_t hint_P) {
    ec_curve_t E;
    ec_basis_t B;
    ec_curve_init(&E);
    uint32_t dec_ok = fp_decode(&E.A.re, re_bytes);
    fp_set_small(&E.A.im, im_val);
    fp2_set_one(&E.C);
    E.is_A24_computed_and_normalized = false;
    uint8_t hint = (uint8_t)(hint_P << 1); /* hint_A = 0 (NQR) */
    int ret = ec_curve_to_basis_2f_from_hint(&B, &E, TORSION_EVEN_POWER, hint);

    fp2_t inv[3], px, qx, pqx;
    fp2_copy(&inv[0], &B.P.z);
    fp2_copy(&inv[1], &B.Q.z);
    fp2_copy(&inv[2], &B.PmQ.z);
    fp2_batched_inv(inv, 3);
    fp2_mul(&px, &B.P.x, &inv[0]);
    fp2_mul(&qx, &B.Q.x, &inv[1]);
    fp2_mul(&pqx, &B.PmQ.x, &inv[2]);

    uint8_t bp[64], bq[64], bpq[64];
    fp2_encode(bp, &px);
    fp2_encode(bq, &qx);
    fp2_encode(bpq, &pqx);

    printf("BASIS %s dec=%u ret=%d P=", tag, dec_ok != 0, ret);
    print_hex(bp, 64);
    printf(" Q=");
    print_hex(bq, 64);
    printf(" PmQ=");
    print_hex(bpq, 64);
    printf("\n");
}

int main(void) {
    int r50 = 0, r51red = 0, r51par = 0, r52 = 0, r127 = 0;
    int ok50 = test_mul_small_case(L1_CANON_x51, 50, &r50);
    int ok51red = test_mul_small_case(L1_CANON_P1M1, 51, &r51red);
    int ok51par = test_mul_small_case(L1_CANON_x51, 51, &r51par);
    int ok52 = test_mul_small_case(L1_CANON_x52, 52, &r52);
    int ok127 = test_mul_small_case(L1_CANON_x127, 127, &r127);
    printf("MUL x50_ok=%d x51red_ok=%d x51par_ok=%d x51par_rinv=%d x52_ok=%d x52_rinv=%d x127_ok=%d x127_rinv=%d\n",
           ok50, ok51red, ok51par, r51par, ok52, r52, ok127, r127);

    run_basis_case("x52", L1_CANON_x52, 1, 52);
    run_basis_case("x127", L1_CANON_x127, 2, 127);
    run_basis_case("x51par", L1_CANON_x51, 9, 51);
    run_basis_case("ctrl_x50", L1_CANON_x52, 1, 50);
    run_basis_case("ctrl_x64", L1_CANON_x52, 1, 64);
    return 0;
}
EOF

# 3. Prepare minimal patched header copies in $tmp
#    (a) Level 5: 5-carry-propagated gf27500_square control
mkdir -p "$tmp/p_l5_sq" "$tmp/p_l5_ms" "$tmp/p_l1_ms"
cp "$OPT5/sqisigntriangle/src/gf/broadwell/lvl5/include/"* "$tmp/p_l5_sq/"
sed -i \
  -e 's|(void)inner_gf27500_adc(cc, e13, 0, &e13);|cc = inner_gf27500_adc(cc, e13, 0, \&e13); (void)inner_gf27500_adc(cc, e14, 0, \&e14);|' \
  -e 's|(void)inner_gf27500_adc(cc, e12, 0, &e12);|cc = inner_gf27500_adc(cc, e12, 0, \&e12); cc = inner_gf27500_adc(cc, e13, 0, \&e13); (void)inner_gf27500_adc(cc, e14, 0, \&e14);|' \
  -e 's|(void)inner_gf27500_adc(cc, e11, 0, &e11);|cc = inner_gf27500_adc(cc, e11, 0, \&e11); cc = inner_gf27500_adc(cc, e12, 0, \&e12); cc = inner_gf27500_adc(cc, e13, 0, \&e13); (void)inner_gf27500_adc(cc, e14, 0, \&e14);|' \
  -e 's|(void)inner_gf27500_adc(cc, e10, 0, &e10);|cc = inner_gf27500_adc(cc, e10, 0, \&e10); cc = inner_gf27500_adc(cc, e11, 0, \&e11); cc = inner_gf27500_adc(cc, e12, 0, \&e12); cc = inner_gf27500_adc(cc, e13, 0, \&e13); (void)inner_gf27500_adc(cc, e14, 0, \&e14);|' \
  -e 's|(void)inner_gf27500_adc(cc, e9, 0, &e9);|cc = inner_gf27500_adc(cc, e9, 0, \&e9); cc = inner_gf27500_adc(cc, e10, 0, \&e10); cc = inner_gf27500_adc(cc, e11, 0, \&e11); cc = inner_gf27500_adc(cc, e12, 0, \&e12); cc = inner_gf27500_adc(cc, e13, 0, \&e13); (void)inner_gf27500_adc(cc, e14, 0, \&e14);|' \
  "$tmp/p_l5_sq/gf27500.h"

#    (b) Level 5: fold-from-0 gf27500_mul_small control
cp "$OPT5/sqisigntriangle/src/gf/broadwell/lvl5/include/"* "$tmp/p_l5_ms/"
sed -i 's|cc = inner_gf27500_adc(cc, d0, quo, &d0);|cc = inner_gf27500_adc(0, d0, quo, \&d0);|' "$tmp/p_l5_ms/gf27500.h"

#    (c) Level 1: fold-from-0 gf5248_mul_small control
cp "$OPT1/sqisigntriangle/src/gf/broadwell/lvl1/include/"* "$tmp/p_l1_ms/"
sed -i 's|cc = inner_gf5248_adc(cc, d0, quo, &d0);|cc = inner_gf5248_adc(0, d0, quo, \&d0);|' "$tmp/p_l1_ms/gf5248.h"

# 4. Build all 7 binaries in parallel directly with gcc (no CMake)
CF="-O3 -std=c11 -funroll-loops -DNDEBUG -fno-strict-aliasing -w"
S5O="$OPT5/sqisigntriangle"
S5R="$REF5/sqisigntriangle"
S1O="$OPT1/sqisigntriangle"
S1R="$REF1/sqisigntriangle"

DEFS_BW5="-DSQISIGN_BUILD_TYPE_BROADWELL -DSQISIGN_GF_IMPL_BROADWELL -DTARGET_AMD64 -DRADIX_64 -DHAVE_UINT128 -DTARGET_OS_UNIX -DSQISIGN_VARIANT=lvl5"
DEFS_REF5="-DSQISIGN_BUILD_TYPE_REF -DSQISIGN_GF_IMPL_REF -DTARGET_AMD64 -DRADIX_64 -DHAVE_UINT128 -DTARGET_OS_UNIX -DSQISIGN_VARIANT=lvl5"
DEFS_BW1="-DSQISIGN_BUILD_TYPE_BROADWELL -DSQISIGN_GF_IMPL_BROADWELL -DTARGET_AMD64 -DRADIX_64 -DHAVE_UINT128 -DTARGET_OS_UNIX -DSQISIGN_VARIANT=lvl1"
DEFS_REF1="-DSQISIGN_BUILD_TYPE_REF -DSQISIGN_GF_IMPL_REF -DTARGET_AMD64 -DRADIX_64 -DHAVE_UINT128 -DTARGET_OS_UNIX -DSQISIGN_VARIANT=lvl1"

GF5_BW="$S5O/src/gf/broadwell/lvl5/gf27500.c $S5O/src/gf/broadwell/lvl5/fp.c $S5O/src/gf/broadwell/lvl5/fp_asm.S $S5O/src/gf/broadwell/lvlx/fp2.c"
GF5_REF="$S5R/src/gf/ref/lvl5/fp_p27500_64.c $S5R/src/gf/ref/lvlx/fp.c $S5R/src/gf/ref/lvlx/fp2.c"

EC1_OPT="$S1O/src/mp/ref/generic/mp.c $S1O/src/ec/ref/lvlx/basis.c $S1O/src/ec/ref/lvlx/ec.c $S1O/src/ec/ref/lvlx/ec_jac.c $S1O/src/precomp/ref/lvl1/e0_basis.c $S1O/src/precomp/ref/lvl1/ec_params.c"
EC1_REF="$S1R/src/mp/ref/generic/mp.c $S1R/src/ec/ref/lvlx/basis.c $S1R/src/ec/ref/lvlx/ec.c $S1R/src/ec/ref/lvlx/ec_jac.c $S1R/src/precomp/ref/lvl1/e0_basis.c $S1R/src/precomp/ref/lvl1/ec_params.c"
GF1_BW="$S1O/src/gf/broadwell/lvl1/gf5248.c $S1O/src/gf/broadwell/lvl1/fp.c $S1O/src/gf/broadwell/lvl1/fp_asm.S $S1O/src/gf/broadwell/lvlx/fp2.c"
GF1_REF="$S1R/src/gf/ref/lvl1/fp_p5248_64.c $S1R/src/gf/ref/lvlx/fp.c $S1R/src/gf/ref/lvlx/fp2.c"

INC5_BASE="-I$S5O/include -I$S5O/src/common/generic/include -I$S5O/src/precomp/ref/lvl5/include -I$S5O/src/gf/broadwell/include"
INC5_REF="-I$S5R/include -I$S5R/src/common/generic/include -I$S5R/src/precomp/ref/lvl5/include -I$S5R/src/gf/ref/include"
INC1_BASE="-I$S1O/include -I$S1O/src/common/generic/include -I$S1O/src/mp/ref/generic/include -I$S1O/src/ec/ref/include -I$S1O/src/precomp/ref/lvl1/include -I$S1O/src/gf/broadwell/include"
INC1_REF="-I$S1R/include -I$S1R/src/common/generic/include -I$S1R/src/mp/ref/generic/include -I$S1R/src/ec/ref/include -I$S1R/src/precomp/ref/lvl1/include -I$S1R/src/gf/ref/include"

cat > "$tmp/cmds" <<EOF
$CC $CF $DEFS_BW5 $INC5_BASE -I$S5O/src/gf/broadwell/lvl5/include "$tmp/drv_l5.c" $GF5_BW -o "$tmp/l5_bw"
$CC $CF $DEFS_REF5 $INC5_REF "$tmp/drv_l5.c" $GF5_REF -o "$tmp/l5_ref"
$CC $CF $DEFS_BW5 $INC5_BASE -I"$tmp/p_l5_sq" "$tmp/drv_l5.c" $GF5_BW -o "$tmp/l5_fix_sq"
$CC $CF $DEFS_BW5 $INC5_BASE -I"$tmp/p_l5_ms" "$tmp/drv_l5.c" $GF5_BW -o "$tmp/l5_fix_ms"
$CC $CF $DEFS_BW1 $INC1_BASE -I$S1O/src/gf/broadwell/lvl1/include "$tmp/drv_l1.c" $EC1_OPT $GF1_BW -o "$tmp/l1_bw"
$CC $CF $DEFS_REF1 $INC1_REF "$tmp/drv_l1.c" $EC1_REF $GF1_REF -o "$tmp/l1_ref"
$CC $CF $DEFS_BW1 $INC1_BASE -I"$tmp/p_l1_ms" "$tmp/drv_l1.c" $EC1_OPT $GF1_BW -o "$tmp/l1_fix_ms"
EOF

JOBS=${NGCC_JOBS:-$(nproc 2>/dev/null || echo 4)}
xargs -d '\n' -n1 -P"$JOBS" sh -c < "$tmp/cmds" >"$tmp/build.log" 2>&1 \
    || { tail -20 "$tmp/build.log"; fail "standalone gcc build failed"; }

# 5. Run all tests (Level 5 sqrt sweeps run in parallel across the 3 backends)
"$tmp/l5_bw" sqrt > "$tmp/l5_bw.sqrt" & p1=$!
"$tmp/l5_ref" sqrt > "$tmp/l5_ref.sqrt" & p2=$!
"$tmp/l5_fix_sq" sqrt > "$tmp/l5_fix_sq.sqrt" & p3=$!
"$tmp/l5_bw" mul > "$tmp/l5_bw.mul" & p4=$!
"$tmp/l5_ref" mul > "$tmp/l5_ref.mul" & p5=$!
"$tmp/l5_fix_ms" mul > "$tmp/l5_fix_ms.mul" & p6=$!
"$tmp/l1_bw" > "$tmp/l1_bw.out" & p7=$!
"$tmp/l1_ref" > "$tmp/l1_ref.out" & p8=$!
"$tmp/l1_fix_ms" > "$tmp/l1_fix_ms.out" & p9=$!

for p in $p1 $p2 $p3 $p4 $p5 $p6 $p7 $p8 $p9; do
    wait "$p" || fail "driver execution failed"
done

# 6. Verify Test (1): Level 5 fp_sqrt & fp2_sqrt
s_bw=$(cat "$tmp/l5_bw.sqrt")
s_ref=$(cat "$tmp/l5_ref.sqrt")
s_fix=$(cat "$tmp/l5_fix_sq.sqrt")
echo "  lvl5 sqrt shipped broadwell: $s_bw"
echo "  lvl5 sqrt Reference control: $s_ref"
echo "  lvl5 sqrt 5-carry patched:   $s_fix"
[ "$s_bw"  = "sqrt9=0 sqrtm7=0 pos=35/49943 neg=483/483 fp2=33/1000 p3i=0 m3i=0" ] \
    || fail "unexpected lvl5 shipped broadwell sqrt result: $s_bw"
[ "$s_ref" = "sqrt9=1 sqrtm7=1 pos=0/49943 neg=0/483 fp2=0/1000 p3i=1 m3i=1" ] \
    || fail "unexpected lvl5 Reference sqrt control: $s_ref"
[ "$s_fix" = "sqrt9=1 sqrtm7=1 pos=0/49943 neg=0/483 fp2=0/1000 p3i=1 m3i=1" ] \
    || fail "unexpected lvl5 5-carry patched sqrt control: $s_fix"

# 7. Verify Test (2): Level 1 gf5248_mul_small & Level 5 gf27500_mul_small
m5_bw=$(cat "$tmp/l5_bw.mul")
m5_ref=$(cat "$tmp/l5_ref.mul")
m5_fix=$(cat "$tmp/l5_fix_ms.mul")
echo "  lvl5 mul_small shipped broadwell: $m5_bw"
echo "  lvl5 mul_small Reference control: $m5_ref"
echo "  lvl5 mul_small fold-from-0 patch: $m5_fix"
[ "$m5_bw"  = "x151_ok=1 x152_ok=0 x152_rinv=1 xmax_ok=0 xmax_rinv=1" ] \
    || fail "unexpected lvl5 shipped broadwell mul_small result: $m5_bw"
[ "$m5_ref" = "x151_ok=1 x152_ok=1 x152_rinv=0 xmax_ok=1 xmax_rinv=0" ] \
    || fail "unexpected lvl5 Reference mul_small control: $m5_ref"
[ "$m5_fix" = "x151_ok=1 x152_ok=1 x152_rinv=0 xmax_ok=1 xmax_rinv=0" ] \
    || fail "unexpected lvl5 fold-from-0 patched mul_small control: $m5_fix"

m1_bw=$(grep '^MUL ' "$tmp/l1_bw.out")
m1_ref=$(grep '^MUL ' "$tmp/l1_ref.out")
m1_fix=$(grep '^MUL ' "$tmp/l1_fix_ms.out")
echo "  lvl1 mul_small shipped broadwell: ${m1_bw#MUL }"
echo "  lvl1 mul_small Reference control: ${m1_ref#MUL }"
echo "  lvl1 mul_small fold-from-0 patch: ${m1_fix#MUL }"
[ "$m1_bw"  = "MUL x50_ok=1 x51red_ok=1 x51par_ok=0 x51par_rinv=1 x52_ok=0 x52_rinv=1 x127_ok=0 x127_rinv=1" ] \
    || fail "unexpected lvl1 shipped broadwell mul_small result: $m1_bw"
[ "$m1_ref" = "MUL x50_ok=1 x51red_ok=1 x51par_ok=1 x51par_rinv=0 x52_ok=1 x52_rinv=0 x127_ok=1 x127_rinv=0" ] \
    || fail "unexpected lvl1 Reference mul_small control: $m1_ref"
[ "$m1_fix" = "MUL x50_ok=1 x51red_ok=1 x51par_ok=1 x51par_rinv=0 x52_ok=1 x52_rinv=0 x127_ok=1 x127_rinv=0" ] \
    || fail "unexpected lvl1 fold-from-0 patched mul_small control: $m1_fix"

# 8. Verify Test (3): Level 1 ec_curve_to_basis_2f_from_hint (basis.c) divergence
grep '^BASIS ' "$tmp/l1_bw.out" > "$tmp/b_bw"
grep '^BASIS ' "$tmp/l1_ref.out" > "$tmp/b_ref"
grep '^BASIS ' "$tmp/l1_fix_ms.out" > "$tmp/b_fix"

cmp -s "$tmp/b_ref" "$tmp/b_fix" \
    || fail "lvl1 fold-from-0 patched broadwell basis.c did not match Reference bit-for-bit"

for tag in x52 x127 x51par; do
    rb=$(grep "^BASIS $tag " "$tmp/b_bw")
    rr=$(grep "^BASIS $tag " "$tmp/b_ref")
    case "$rb" in *" dec=1 ret=1 "*) ;; *) fail "lvl1 broadwell basis $tag invalid status: $rb" ;; esac
    case "$rr" in *" dec=1 ret=1 "*) ;; *) fail "lvl1 Reference basis $tag invalid status: $rr" ;; esac
    [ "$rb" != "$rr" ] || fail "lvl1 broadwell basis $tag unexpectedly matched Reference"
done

for tag in ctrl_x50 ctrl_x64; do
    rb=$(grep "^BASIS $tag " "$tmp/b_bw")
    rr=$(grep "^BASIS $tag " "$tmp/b_ref")
    [ "$rb" = "$rr" ] || fail "lvl1 control basis $tag diverged between broadwell and Reference"
done
echo "  lvl1 basis.c: ec_curve_to_basis_2f_from_hint diverges on x52, x127, x51par (shipped broadwell != Reference); controls x50 & x64 match; fold-from-0 patched broadwell == Reference bit-for-bit"

echo "ATTACK sign-27-14 SQIsignTriangle broadwell gf27500_square CONFIRMED: Level 5 drops 5 end-of-row carries (fp_sqrt wrong on 9, -7, 35/49943 pos, 483/483 neg; fp2_sqrt wrong on 33/1000 incl. 0+-3i; Ref & 5-carry patch 0 wrong)"
echo "ATTACK sign-27-15 SQIsignTriangle broadwell mul_small CONFIRMED: Level 1 gf5248_mul_small (+R1^-1 at x=51,52,127) and Level 5 gf27500_mul_small (+R5^-1 at x=152,0x7fffffff) reuse stale carry-in; internal Level 1 basis.c ec_curve_to_basis_2f_from_hint diverges from Reference on handpicked canonical decoded curves (hint_P=51,52,127) and matches bit-for-bit once patched"
exit 0
