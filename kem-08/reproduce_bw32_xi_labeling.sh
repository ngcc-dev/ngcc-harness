#!/usr/bin/env sh
# kem-08-6: Algorithm-1/shared-codec labeling mismatch; Limited confirmation scope.
# Source-pattern audit covers 12 C256/C512 trees, including four assembly files;
# assembly is not executed and representative greps are not an equivalence proof.
# Sampled C comparisons cover 10,032 inputs, not all inputs or every SIMD tree.
# Exact counts apply to the normalized F_2-linear composition
#   pi(m) = decode_bw32(alg1_encode_bw32(m)),
# not to each integer encoder individually. Nullities 32/26/10/12 give exact
# agreement counts 2^32/2^26/2^10/2^12 (NGCC_LONG=1 sweeps all 2^32 inputs).
# End-to-end tests execute ONLY Reference C256 and C512, 20 trials each; C128
# and universal optimized/assembly/KAT interoperability are not assessed.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -d "$HERE/Implementations" ]; then
    ROOT="$(cd "$HERE/.." && pwd)"
else
    ROOT="$(pwd)"
fi
ID=kem-08-6
CC="${CC:-gcc}"

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }

K08="$ROOT/kem-08/Implementations"
[ -d "$K08" ] || bad "missing $K08"

REF256="$K08/Reference_Implementation/BW_KEM_C256"
REF512="$K08/Reference_Implementation/BW_KEM_C512"
PERF_DIR="$K08/Optimized_Implementation/performance-optimized/BW_KEM_C256_AVX2"
RES_DIR="$K08/Optimized_Implementation/resource-optimized/BW_KEM_C256_AVX2"
ARM_REF256="$(find "$K08/Additional_Implementation" -type f -path '*/bw-kem-256/ref/BWcoding.c' | head -n1)"
ARM_REF512="$(find "$K08/Additional_Implementation" -type f -path '*/bw-kem-512/ref/BWcoding.c' | head -n1)"

[ -f "$REF256/BWcoding.c" ] && [ -f "$REF512/BWcoding.c" ] || bad "missing Reference BWcoding.c"
[ -f "$PERF_DIR/BWcoding.c" ] || bad "missing performance-optimized BWcoding.c"
[ -f "$RES_DIR/BWcoding.c" ] || bad "missing resource-optimized BWcoding.c"
[ -n "$ARM_REF256" ] && [ -n "$ARM_REF512" ] || bad "missing ARM reference BWcoding.c"

cmp -s "$REF256/BWcoding.c" "$REF512/BWcoding.c" || bad "Reference C256/C512 BWcoding.c differ"
cmp -s "$REF256/BWcoding.c" "$ARM_REF512" || bad "ARM-Ref C512 BWcoding.c differs from Reference"
cmp -s "$PERF_DIR/BWcoding.c" "$(dirname "$PERF_DIR")/BW_KEM_C512_AVX2/BWcoding.c" || bad "Perf C256/C512 BWcoding.c differ"
cmp -s "$RES_DIR/BWcoding.c" "$(dirname "$RES_DIR")/BW_KEM_C512_AVX2/BWcoding.c" || bad "Res C256/C512 BWcoding.c differ"

asm_count=0
for asm in $(find "$K08/Additional_Implementation" -type f -name 'bwcoding_asm.s' | sort); do
    grep -Fq 'orr     r0, r0, r1, lsl #30' "$asm" || bad "$asm missing big-endian mvec[0] << 30 shift"
    grep -Fq '0x00000000000000aa' "$asm" || bad "$asm missing bw32_rows generator table"
    asm_count=$((asm_count + 1))
done
[ "$asm_count" -eq 4 ] || bad "expected 4 Cortex-M4 bwcoding_asm.s files, found $asm_count"

# Optional specification & kex-02 check when present
if [ -f "$ROOT/kem-08/kem-08-spec.md" ]; then
    grep -Fq '\omega_j \cdot 2^j' "$ROOT/kem-08/kem-08-spec.md" || bad "kem-08-spec.md missing printed xi_l formula"
fi
kex02_note=""
if [ -d "$ROOT/kex-02" ]; then
    kex_bw_count="$(find "$ROOT/kex-02" -type f -name 'BWcoding.c' | grep -E 'C256|C512|256|512' | wc -l)"
    kex02_note="; kex-02 C256/C512 BWcoding.c copies present=$kex_bw_count"
fi
printf '[1] Source-pattern audit: 12/12 BW-KEM C256/C512 trees covered (Ref, Perf-AVX2, Res-AVX2, ARM-Ref, 4x Cortex-M4 bwcoding_asm.s%s); assembly not executed\n' "$kex02_note"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/kem08-bw32-xi.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

cat <<'EOF' >"$WORK/check_codec.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint64_t ref_encode_bw32(uint32_t m);
uint32_t ref_decode_bw32(int16_t *y);
uint64_t res_encode_bw32(uint32_t m);
uint32_t res_decode_bw32(int16_t *y);
uint64_t arm_encode_bw32(uint32_t m);
uint32_t arm_decode_bw32(int16_t *y);
#ifdef HAVE_BMI2
uint64_t perf_encode_bw32(uint32_t m);
uint32_t perf_decode_bw32(int16_t *y);
#endif

typedef struct { int re, im; } gi_t;
static gi_t gi_mul(gi_t x, gi_t y) {
    gi_t r = { x.re * y.re - x.im * y.im, x.re * y.im + x.im * y.re };
    return r;
}
static gi_t W32[16][16];

static void init_W32(void) {
    gi_t B[2][2] = { { {1, 0}, {1, 0} }, { {0, 0}, {1, 1} } };
    for (int r = 0; r < 16; r++) {
        for (int c = 0; c < 16; c++) {
            gi_t p = {1, 0};
            for (int bit = 0; bit < 4; bit++) {
                p = gi_mul(p, B[(r >> bit) & 1][(c >> bit) & 1]);
            }
            W32[r][c] = p;
        }
    }
}

/* word_mode: 0=MSB_WORD, 1=LSB_WORD, 2=MSB_BYTE; xi_be: 0=printed LSB-first, 1=code big-endian */
static uint64_t alg1_encode_bw32(uint32_t m, int word_mode, int xi_be) {
    uint8_t mbar[32];
    for (int t = 0; t < 32; t++) {
        if (word_mode == 0) {
            mbar[t] = (uint8_t)((m >> (31 - t)) & 1u);
        } else if (word_mode == 1) {
            mbar[t] = (uint8_t)((m >> t) & 1u);
        } else {
            int byte_idx = t / 8, bit_in_byte = 7 - (t % 8);
            uint8_t b = (uint8_t)((m >> (8 * byte_idx)) & 0xffu);
            mbar[t] = (uint8_t)((b >> bit_in_byte) & 1u);
        }
    }
    gi_t v[16];
    int pos = 0;
    for (int j = 0; j < 16; j++) {
        int l = 4 - __builtin_popcount((unsigned)j);
        int l_re = (l + 1) / 2, l_im = l / 2;
        int a = 0, b = 0;
        if (!xi_be) {
            for (int r = 0; r < l_re; r++) a += mbar[pos + r] << r;
            for (int r = 0; r < l_im; r++) b += mbar[pos + l_re + r] << r;
        } else {
            for (int r = 0; r < l_re; r++) a = (a << 1) | mbar[pos + r];
            for (int r = 0; r < l_im; r++) b = (b << 1) | mbar[pos + l_re + r];
        }
        pos += l;
        v[j].re = a;
        v[j].im = b;
    }
    uint64_t mh = 0;
    for (int c = 0; c < 16; c++) {
        int re = 0, im = 0;
        for (int j = 0; j < 16; j++) {
            gi_t p = gi_mul(v[j], W32[j][c]);
            re += p.re;
            im += p.im;
        }
        /* Coordinate k is stored at bits 2*(31 - k)..2*(31 - k)+1, matching poly_frommsg/poly_tomsg. */
        mh |= ((uint64_t)(re & 3)) << (2 * (31 - 2 * c));
        mh |= ((uint64_t)(im & 3)) << (2 * (31 - (2 * c + 1)));
    }
    return mh;
}

static uint32_t shipped_decode_mh(uint64_t mh) {
    int16_t vec[32];
    for (int j = 0; j < 32; j++) {
        int16_t c = (int16_t)((mh >> (2 * j)) & 3u);
        /* QHAT=4096, tau=2 -> scale = 4096 / 4 = 1024, reversed index 31 - j as in poly_tomsg */
        vec[31 - j] = (int16_t)(c * 1024);
    }
    return ref_decode_bw32(vec);
}

static int gf2_nullity_32(uint32_t rows[32]) {
    uint32_t a[32];
    memcpy(a, rows, sizeof(a));
    int rank = 0;
    for (int col = 0; col < 32; col++) {
        int piv = -1;
        for (int r = rank; r < 32; r++) {
            if ((a[r] >> col) & 1u) { piv = r; break; }
        }
        if (piv < 0) continue;
        uint32_t tmp = a[rank]; a[rank] = a[piv]; a[piv] = tmp;
        for (int r = 0; r < 32; r++) {
            if (r != rank && ((a[r] >> col) & 1u)) a[r] ^= a[rank];
        }
        rank++;
    }
    return 32 - rank;
}

static uint32_t xorshift32(uint32_t *st) {
    uint32_t x = *st;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *st = x;
    return x;
}

int main(int argc, char **argv) {
    int do_full = (argc > 1 && strcmp(argv[1], "full") == 0);
    init_W32();

    /* 1. Cross-tree identity on 32 unit vectors + 10,000 random words */
    uint32_t rng = 0x13579BDFu;
    for (int t = 0; t < 10032; t++) {
        uint32_t m = (t < 32) ? (1u << t) : xorshift32(&rng);
        uint64_t mh = ref_encode_bw32(m);
        if (arm_encode_bw32(m) != mh) return 2;
#ifdef HAVE_RES_AVX2
        if (res_encode_bw32(m) != mh) return 2;
#endif
#ifdef HAVE_BMI2
        if (perf_encode_bw32(m) != mh) return 3;
#endif
        int16_t vec[32], vcopy[32];
        for (int j = 0; j < 32; j++) {
            int32_t c = (int32_t)((mh >> (2 * j)) & 3u) * 1024 + ((t & 1) ? 80 : -80);
            vec[31 - j] = (int16_t)(c & 0xfff);
        }
        memcpy(vcopy, vec, sizeof(vec));
        if (ref_decode_bw32(vcopy) != m) return 4;
        memcpy(vcopy, vec, sizeof(vec));
        if (arm_decode_bw32(vcopy) != m) return 4;
#ifdef HAVE_RES_AVX2
        memcpy(vcopy, vec, sizeof(vec));
        if (res_decode_bw32(vcopy) != m) return 4;
#endif
#ifdef HAVE_BMI2
        memcpy(vcopy, vec, sizeof(vec));
        if (perf_decode_bw32(vcopy) != m) return 5;
#endif
    }

    /* 2. Check all 4 conventions: unit vectors, linearity over GF(2)^32, exact fixed-point subspace, empirical sample */
    struct { const char *name; int wm; int xibe; int exp_unit; int exp_nullity; uint32_t exp_m1; } modes[4] = {
        { "MSB_WORD+XI_CODE_BE", 0, 1, 32, 32, 0x00000001u },
        { "MSB_WORD+XI_SPEC_LE", 0, 0, 20, 26, 0x00000001u },
        { "LSB_WORD+XI_SPEC_LE", 1, 0,  0, 10, 0x40000000u },
        { "MSB_BYTE+XI_SPEC_LE", 2, 0,  0, 12, 0x00800000u },
    };

    for (int k = 0; k < 4; k++) {
        int unit_ok = 0;
        uint32_t basis_img[32];
        uint32_t diff_rows[32];
        for (int b = 0; b < 32; b++) {
            uint32_t u = 1u << b;
            uint64_t mh_alg = alg1_encode_bw32(u, modes[k].wm, modes[k].xibe);
            uint32_t dec = shipped_decode_mh(mh_alg);
            basis_img[b] = dec;
            if (mh_alg == ref_encode_bw32(u) && dec == u) unit_ok++;
            diff_rows[b] = dec ^ u;
        }
        uint32_t m1_dec = basis_img[0];
        int nullity = gf2_nullity_32(diff_rows);

        /* Verify decode_bw32(alg1_encode_bw32(m)) is an exact GF(2)-linear bit permutation on 100,000 random words */
        uint32_t st = 0x2468ACE1u;
        int emp_hits = 0;
        for (int i = 0; i < 100000; i++) {
            uint32_t m = xorshift32(&st);
            uint32_t dec = shipped_decode_mh(alg1_encode_bw32(m, modes[k].wm, modes[k].xibe));
            uint32_t lin = 0;
            for (int b = 0; b < 32; b++) if ((m >> b) & 1u) lin ^= basis_img[b];
            if (dec != lin) return 10 + k;
            if (dec == m) emp_hits++;
        }
        printf("mode %-19s: unit_matches=%2d/32 decode(Alg1(1))=0x%08x exact_fixed_points=2^%d/2^32 random_100k=%d/100000\n",
               modes[k].name, unit_ok, m1_dec, nullity, emp_hits);
        if (unit_ok != modes[k].exp_unit || nullity != modes[k].exp_nullity || m1_dec != modes[k].exp_m1) {
            return 20 + k;
        }
    }

    if (do_full) {
        uint64_t cnt_msb = 0, cnt_lsb = 0;
        uint32_t img_msb[32], img_lsb[32];
        for (int b = 0; b < 32; b++) {
            img_msb[b] = shipped_decode_mh(alg1_encode_bw32(1u << b, 0, 0));
            img_lsb[b] = shipped_decode_mh(alg1_encode_bw32(1u << b, 1, 0));
        }
        uint64_t cur_msb = 0, cur_lsb = 0, prev_g = 0;
        for (uint64_t step = 0; step < (1ULL << 32); step++) {
            uint64_t g = step ^ (step >> 1);
            if (step > 0) {
                int bit = __builtin_ctzll(g ^ prev_g);
                cur_msb ^= img_msb[bit];
                cur_lsb ^= img_lsb[bit];
            }
            if ((uint32_t)cur_msb == (uint32_t)g) cnt_msb++;
            if ((uint32_t)cur_lsb == (uint32_t)g) cnt_lsb++;
            prev_g = g;
        }
        printf("exhaustive_2^32: MSB_WORD+XI_SPEC_LE=%llu LSB_WORD+XI_SPEC_LE=%llu\n",
               (unsigned long long)cnt_msb, (unsigned long long)cnt_lsb);
        if (cnt_msb != (1ULL << 26) || cnt_lsb != (1ULL << 10)) return 30;
    }
    return 0;
}
EOF

"$CC" -O2 -std=c99 -I"$REF256" \
    -Dencode_bw32=ref_encode_bw32 -Ddecode_bw32=ref_decode_bw32 -c "$REF256/BWcoding.c" -o "$WORK/ref_bw.o"
"$CC" -O2 -std=c99 -I"$(dirname "$ARM_REF256")" \
    -Dencode_bw32=arm_encode_bw32 -Ddecode_bw32=arm_decode_bw32 -c "$ARM_REF256" -o "$WORK/arm_bw.o"

EXTRA_OBJS="$WORK/ref_bw.o $WORK/arm_bw.o"
SIMD_DEFS=""
if grep -q '\bavx2\b' /proc/cpuinfo 2>/dev/null &&
   "$CC" -O2 -std=c99 -mavx2 -I"$RES_DIR" \
       -Dencode_bw32=res_encode_bw32 -Ddecode_bw32=res_decode_bw32 -c "$RES_DIR/BWcoding.c" -o "$WORK/res_bw.o" 2>/dev/null; then
    EXTRA_OBJS="$EXTRA_OBJS $WORK/res_bw.o"
    SIMD_DEFS="$SIMD_DEFS -DHAVE_RES_AVX2"
fi
if grep -q '\bbmi2\b' /proc/cpuinfo 2>/dev/null &&
   "$CC" -O2 -std=c99 -mbmi2 -mavx2 -I"$PERF_DIR" \
       -Dencode_bw32=perf_encode_bw32 -Ddecode_bw32=perf_decode_bw32 -c "$PERF_DIR/BWcoding.c" -o "$WORK/perf_bw.o" 2>/dev/null; then
    EXTRA_OBJS="$EXTRA_OBJS $WORK/perf_bw.o"
    SIMD_DEFS="$SIMD_DEFS -DHAVE_BMI2"
fi

# shellcheck disable=SC2086
"$CC" -O2 -std=c99 $SIMD_DEFS "$WORK/check_codec.c" $EXTRA_OBJS -o "$WORK/check_codec"
printf '[2] Codec cross-tree & GF(2)^32 fixed-point verification:\n'
if [ "${NGCC_LONG:-0}" = "1" ]; then
    "$WORK/check_codec" full
else
    "$WORK/check_codec"
fi

# 3. End-to-end kem_enc -> shipped kem_dec interop check on BW_KEM_C256 and BW_KEM_C512
cat <<'EOF' >"$WORK/kem_interop.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
uint64_t __real_encode_bw32(uint32_t m);
static int g_enc_mode = 0;

typedef struct { int re, im; } gi_t;
static gi_t gi_mul(gi_t x, gi_t y) {
    gi_t r = { x.re * y.re - x.im * y.im, x.re * y.im + x.im * y.re };
    return r;
}
static gi_t W32[16][16];
static void init_W32(void) {
    gi_t B[2][2] = { { {1, 0}, {1, 0} }, { {0, 0}, {1, 1} } };
    for (int r = 0; r < 16; r++)
        for (int c = 0; c < 16; c++) {
            gi_t p = {1, 0};
            for (int bit = 0; bit < 4; bit++) p = gi_mul(p, B[(r >> bit) & 1][(c >> bit) & 1]);
            W32[r][c] = p;
        }
}

uint64_t __wrap_encode_bw32(uint32_t m) {
    if (g_enc_mode == 0) return __real_encode_bw32(m);
    int msb_word = (g_enc_mode != 2);
    int xi_be = (g_enc_mode == 3);
    uint8_t mbar[32];
    for (int t = 0; t < 32; t++) mbar[t] = (uint8_t)(msb_word ? ((m >> (31 - t)) & 1u) : ((m >> t) & 1u));
    gi_t v[16];
    int pos = 0;
    for (int j = 0; j < 16; j++) {
        int l = 4 - __builtin_popcount((unsigned)j), l_re = (l + 1) / 2, l_im = l / 2, a = 0, b = 0;
        if (!xi_be) {
            for (int r = 0; r < l_re; r++) a += mbar[pos + r] << r;
            for (int r = 0; r < l_im; r++) b += mbar[pos + l_re + r] << r;
        } else {
            for (int r = 0; r < l_re; r++) a = (a << 1) | mbar[pos + r];
            for (int r = 0; r < l_im; r++) b = (b << 1) | mbar[pos + l_re + r];
        }
        pos += l; v[j].re = a; v[j].im = b;
    }
    uint64_t mh = 0;
    for (int c = 0; c < 16; c++) {
        int re = 0, im = 0;
        for (int j = 0; j < 16; j++) { gi_t p = gi_mul(v[j], W32[j][c]); re += p.re; im += p.im; }
        mh |= ((uint64_t)(re & 3)) << (2 * (31 - 2 * c));
        mh |= ((uint64_t)(im & 3)) << (2 * (31 - (2 * c + 1)));
    }
    return mh;
}

int main(void) {
    init_W32();
    unsigned long long pk_cap = kem_get_pk_len_bytes(), sk_cap = kem_get_sk_len_bytes();
    unsigned long long ct_cap = kem_get_ct_len_bytes(), ss_cap = kem_get_ss_len_bytes();
    unsigned char *pk = malloc(pk_cap), *sk = malloc(sk_cap);
    unsigned char *ct = malloc(ct_cap), *ss_e = malloc(ss_cap), *ss_d = malloc(ss_cap);
    if (!pk || !sk || !ct || !ss_e || !ss_d) return 2;

    int ok_msb_le = 0, ok_lsb_le = 0, ok_msb_be = 0;
    for (int t = 0; t < 20; t++) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(17 * t + i + 1);
        unsigned long long pkl = 0, skl = 0, ctl = 0, ssel = 0, ssdl = 0;
        g_enc_mode = 0;
        init_random_number(&drng_algorithm, seed, 48);
        if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 3;

        /* Mode 1: Alg1 MSB_WORD + printed xi_l -> shipped kem_dec */
        g_enc_mode = 1;
        init_random_number(&drng_algorithm, seed, 48);
        if (kem_enc(pk, pkl, ss_e, &ssel, ct, &ctl) != 0) return 4;
        g_enc_mode = 0;
        if (kem_dec(sk, skl, ct, ctl, ss_d, &ssdl) == 0 && memcmp(ss_e, ss_d, ssel) == 0) ok_msb_le++;

        /* Mode 2: Alg1 LSB_WORD + printed xi_l -> shipped kem_dec */
        g_enc_mode = 2;
        init_random_number(&drng_algorithm, seed, 48);
        if (kem_enc(pk, pkl, ss_e, &ssel, ct, &ctl) != 0) return 5;
        g_enc_mode = 0;
        if (kem_dec(sk, skl, ct, ctl, ss_d, &ssdl) == 0 && memcmp(ss_e, ss_d, ssel) == 0) ok_lsb_le++;

        /* Mode 3: Alg1 MSB_WORD + big-endian xi_l -> shipped kem_dec */
        g_enc_mode = 3;
        init_random_number(&drng_algorithm, seed, 48);
        if (kem_enc(pk, pkl, ss_e, &ssel, ct, &ctl) != 0) return 6;
        g_enc_mode = 0;
        if (kem_dec(sk, skl, ct, ctl, ss_d, &ssdl) == 0 && memcmp(ss_e, ss_d, ssel) == 0) ok_msb_be++;
    }
    printf("msb_spec_le=%d/20 lsb_spec_le=%d/20 msb_code_be=%d/20\n", ok_msb_le, ok_lsb_le, ok_msb_be);
    return (ok_msb_le == 0 && ok_lsb_le == 0 && ok_msb_be == 20) ? 0 : 7;
}
EOF

printf '[3] End-to-end kem_enc -> shipped kem_dec interoperability:\n'
for setdir in "$REF256" "$REF512"; do
    lbl="$(basename "$setdir")"
    srcs=""
    for f in BWcoding.c KEM_AlgorithmInstance.c auxfunc.c cbd.c drng.c indcpa.c kem.c ntt.c poly.c polyvec.c randombytes_api.c reduce.c symmetric-iccs.c verify.c; do
        srcs="$srcs $setdir/$f"
    done
    # shellcheck disable=SC2086
    "$CC" -O2 -std=c99 -I"$setdir" -Wl,--wrap=encode_bw32 "$WORK/kem_interop.c" $srcs -o "$WORK/interop_$lbl"
    res="$("$WORK/interop_$lbl")"
    printf '    %s: %s\n' "$lbl" "$res"
done

printf 'CONFIRMED %s (source-pattern + Reference C256/C512 runtime scope): Algorithm 1 labeling mismatch; normalized-composition agreements 2^26/2^32 (MSB) and 2^10/2^32 (LSB); literal-Algorithm-1 handshakes fail in 20/20 trials per level; no universal all-tree/KAT claim\n' "$ID"
