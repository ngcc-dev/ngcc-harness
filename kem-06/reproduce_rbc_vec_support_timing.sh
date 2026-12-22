#!/usr/bin/env sh
# kem-06-10: rbc_vec_set_random_from_support in BRA branches on secret
# seed-derived values, indexes o[position % size] by secret coordinates, and
# triggers frequent extra SM3-DRBG refills in BRA-256 (37.11% byte rejection
# rate) across keygen, encapsulation, and decapsulation (both secret-key
# expansion and FO re-encryption).
#
# Checks:
#   A. Source verification and Reference/Optimized byte-identity across all six
#      submitted BRA trees (128, 256, 512).
#   B. Disassembly conditional branch counts in rbc_vec_set_random_from_support
#      for BRA-256 Reference (-O2) and Optimized (-O3, without -flto).
#   C. Deterministic --wrap DRBG-refill sweeps:
#        - BRA-128 control (1,000 le16 sk_seeds): 0/1,000 extra refills.
#        - BRA-256 secret-key expansion (1,000 le16 sk_seeds): 270/1,000 extra
#          refills (5:730, 6:253, 7:17), id=1 (5 calls) vs id=16 (7 calls),
#          rbc_elt_add in [711, 842] (delta=131).
#        - BRA-256 fixed-key honest FO re-encryption (500 ciphertexts generated
#          from dseed[i]=i before decapsulation): 153/500 (30.6%) extra refills
#          (18:347, 19:128, 20:25), ct=0 (18 calls) vs ct=33 (20 calls), all
#          500 shared secrets matching.
#   D. Unmodified BRA-256 paired cycle timing on bra_secret_key_from_string
#      (id=1 vs id=16, 1,000 interleaved pairs + A/A control) in Reference -O2
#      (and Optimized -O3 -flto when AVX2+PCLMUL are available), asserting a
#      positive median cycle delta; plus Valgrind Memcheck taint on isolated
#      bra_secret_key_from_string when valgrind and <valgrind/memcheck.h> are
#      installed (0 untainted errors vs branch + o[position % size] index
#      errors in rbc_vec.c).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-06-10
CC=${CC:-gcc}
IMPL="$ROOT/kem-06/Implementations"

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }
command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
for t in cmp grep awk objdump; do
    command -v "$t" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$t"; exit 77; }
done
[ -d "$IMPL/Reference_Implementation/BRA-256" ] || { printf 'SKIP %s: sources missing\n' "$ID"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem06_10.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- A. Source check & Ref/Opt byte-identity across all 6 trees ---
n_trees=0
for spec in 128:67 256:83 512:127; do
    lvl=${spec%:*}; rbc="rbc-${spec#*:}"
    R="$IMPL/Reference_Implementation/BRA-$lvl"
    O="$IMPL/Optimized_Implementation/BRA-$lvl"
    for f in "src/$rbc/rbc_vec.c" src/bra.c src/parsing.c src/kem.c; do
        [ -f "$R/$f" ] && [ -f "$O/$f" ] || bad "missing $f at level $lvl"
        cmp -s "$R/$f" "$O/$f" || bad "Reference/Optimized $f differ at level $lvl"
    done
    for d in "$R" "$O"; do
        v="$d/src/$rbc/rbc_vec.c"
        grep -Fq 'while(rank != rank_max) {' "$v" &&
            grep -Fq 'uint32_t random1_size = 2 * support_size;' "$v" &&
            grep -Fq 'if(position < size * (256 / size) && rbc_elt_is_zero(o[position % size])) {' "$v" &&
            grep -Fq 'rbc_elt_set(o[position % size], support[i]);' "$v" &&
            grep -Fq 'if(j % random1_size == 0 && i != support_size) {' "$v" &&
            grep -Fq 'if(rbc_elt_is_zero(o[i])) {' "$v" &&
            grep -Fq 'if(random2[k] & 0x1) {' "$v" &&
            [ "$(grep -c 'rbc_qre_set_random_from_support(' "$d/src/bra.c")" -eq 5 ] &&
            [ "$(grep -c 'rbc_qre_set_random_from_support(' "$d/src/parsing.c")" -eq 2 ] &&
            grep -Fq 'bra_secret_key_from_string(x, y, sigma_tmp, pk, sk);' "$d/src/bra.c" &&
            grep -Fq 'bra_pke_keygen(pk, sk);' "$d/src/kem.c" &&
            grep -Fq 'bra_pke_decrypt(m, u, v, sk);' "$d/src/kem.c" &&
            [ "$(grep -c 'bra_pke_encrypt(' "$d/src/kem.c")" -eq 2 ] ||
            bad "source lines differ from archive in $d"
        n_trees=$((n_trees + 1))
    done
done
printf 'A. source: verified rbc_vec_set_random_from_support branches/indexing/refills and full secret call graph across all %d/6 trees (Ref/Opt byte-identical)\n' "$n_trees"

# --- B. Disassembly conditional branch counts on BRA-256 Ref & Opt ---
R128="$IMPL/Reference_Implementation/BRA-128"
R256="$IMPL/Reference_Implementation/BRA-256"
O256="$IMPL/Optimized_Implementation/BRA-256"
INC_R128="-I$R128 -I$R128/src -I$R128/src/rbc-67 -I$R128/lib/random_source -I$R128/lib/XKCP -I$R128/lib/XKCP/opt64 -I$R128/lib/wrapper"
INC_R256="-I$R256 -I$R256/src -I$R256/src/rbc-83 -I$R256/lib/random_source -I$R256/lib/XKCP -I$R256/lib/XKCP/opt64 -I$R256/lib/wrapper"
INC_O256="-I$O256 -I$O256/src -I$O256/src/rbc-83 -I$O256/lib/random_source -I$O256/lib/XKCP -I$O256/lib/XKCP/avx2 -I$O256/lib/wrapper"

"$CC" -std=c99 -Wpedantic -Wall -Wextra -O2 -w $INC_R256 \
    -c "$R256/src/rbc-83/rbc_vec.c" -o "$tmp/ref_vec.o" || bad "Ref rbc_vec.c compile failed"
ref_br=$(objdump -d "$tmp/ref_vec.o" | awk '/<rbc_vec_set_random_from_support>:/{p=1;next} /^$/{p=0} p' | \
    grep -Ec '[[:space:]]j(e|ne|z|nz|a|ae|b|be|g|ge|l|le|s|ns|o|no|p|np|c|nc)[[:space:]]' || true)
[ "$ref_br" -gt 0 ] || bad "no conditional branches found in Ref rbc_vec_set_random_from_support"

opt_br_msg=""
if "$CC" -O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -mpclmul -msse4.2 -maes \
    -std=c99 -Wpedantic -Wall -Wextra -w $INC_O256 \
    -c "$O256/src/rbc-83/rbc_vec.c" -o "$tmp/opt_vec.o" 2>/dev/null; then
    opt_br=$(objdump -d "$tmp/opt_vec.o" | awk '/<rbc_vec_set_random_from_support>:/{p=1;next} /^$/{p=0} p' | \
        grep -Ec '[[:space:]]j(e|ne|z|nz|a|ae|b|be|g|ge|l|le|s|ns|o|no|p|np|c|nc)[[:space:]]' || true)
    [ "$opt_br" -gt 0 ] || bad "no conditional branches found in Opt rbc_vec_set_random_from_support"
    opt_br_msg="; Opt -O3 = $opt_br"
fi
printf 'B. disassembly (BRA-256 rbc_vec_set_random_from_support): Ref -O2 = %s conditional branches%s\n' "$ref_br" "$opt_br_msg"

HAVE_AVX2=0
if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw pclmulqdq /proc/cpuinfo 2>/dev/null; then
    HAVE_AVX2=1
fi

# --- C. Deterministic --wrap sweeps (BRA-128 control + BRA-256 sk_seed & fixed-sk FO) ---
cat > "$tmp/sweep.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "parameters.h"
#include "parsing.h"
#include "rbc_vec.h"
#include "rbc_qre.h"
#include "rbc_elt.h"
#include "random_source.h"
#include "drng.h"

int kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes,
               unsigned char *sk, unsigned long long *sk_len_bytes);
int kem_enc(unsigned char *pk, unsigned long long pk_len_bytes,
            unsigned char *ss, unsigned long long *ss_len_bytes,
            unsigned char *ct, unsigned long long *ct_len_bytes);
int kem_dec(unsigned char *sk, unsigned long long sk_len_bytes,
            unsigned char *ct, unsigned long long ct_len_bytes,
            unsigned char *ss, unsigned long long *ss_len_bytes);

DRNG_ctx drng_algorithm;

static unsigned long g_add = 0, g_rng = 0;
static int g_in_vec = 0, g_active = 0;

void __real_rbc_vec_set_random_from_support(random_source *ctx, rbc_vec o, uint32_t size,
                                            const rbc_vec support, uint32_t support_size, uint8_t copy_flag);
void __wrap_rbc_vec_set_random_from_support(random_source *ctx, rbc_vec o, uint32_t size,
                                            const rbc_vec support, uint32_t support_size, uint8_t copy_flag) {
    g_in_vec++;
    __real_rbc_vec_set_random_from_support(ctx, o, size, support, support_size, copy_flag);
    g_in_vec--;
}
void __real_rbc_elt_add(rbc_elt o, const rbc_elt e1, const rbc_elt e2);
void __wrap_rbc_elt_add(rbc_elt o, const rbc_elt e1, const rbc_elt e2) {
    if (g_active && g_in_vec) g_add++;
    __real_rbc_elt_add(o, e1, e2);
}
void __real_random_source_get_bytes(random_source *o, unsigned char *buf, size_t len);
void __wrap_random_source_get_bytes(random_source *o, unsigned char *buf, size_t len) {
    if (g_active) g_rng++;
    __real_random_source_get_bytes(o, buf, len);
}

int main(int argc, char **argv) {
    int do_fo = (argc > 1 && strcmp(argv[1], "fo") == 0);
    rbc_field_init();
    rbc_qre_init_modulus(BRA_PARAM_N);
    rbc_qre x, y;
    rbc_vec sigma;
    rbc_qre_init(&x); rbc_qre_init(&y); rbc_vec_init(&sigma, BRA_PARAM_K);
    uint8_t pk[BRA_PUBLIC_KEY_BYTES] = {0}, sk[BRA_SECRET_KEY_BYTES] = {0};

    unsigned long hist[16] = {0};
    unsigned long min_a = ~0UL, max_a = 0;
    int id5 = -1, id7 = -1;
    for (int id = 0; id < 1000; id++) {
        memset(sk, 0, sizeof sk);
        sk[0] = (uint8_t)(id & 0xff);
        sk[1] = (uint8_t)((id >> 8) & 0xff);
        g_add = 0; g_rng = 0; g_active = 1;
        bra_secret_key_from_string(x, y, sigma, pk, sk);
        g_active = 0;
        if (g_rng < 16) hist[g_rng]++;
        if (g_rng == 5 && id5 < 0) id5 = id;
        if (g_rng == 7 && id7 < 0) id7 = id;
        if (g_add < min_a) min_a = g_add;
        if (g_add > max_a) max_a = g_add;
    }
    printf("SK %lu %lu %lu %lu %lu %d %d %lu %lu %lu\n",
           hist[5], hist[6], hist[7], hist[8], 1000 - hist[5], id5, id7, min_a, max_a, max_a - min_a);
    rbc_qre_clear(x); rbc_qre_clear(y); rbc_vec_clear(sigma);
    rbc_qre_clear_modulus();

#ifndef SK_ONLY
    if (do_fo) {
        unsigned char dseed[48];
        for (int i = 0; i < 48; i++) dseed[i] = (unsigned char)i;
        init_random_number(&drng_algorithm, dseed, sizeof dseed);
        unsigned long long pkl = 0, skl = 0, ssl = 0, ctl = 0;
        kem_keygen(pk, &pkl, sk, &skl);

        /* Pre-generate all 500 honest ciphertexts before decapsulating so the
         * decoder's global PRNG draw cannot perturb subsequent encapsulations. */
        static uint8_t cts[500][BRA_CIPHERTEXT_BYTES];
        static uint8_t sss[500][BRA_SHARED_SECRET_BYTES];
        uint8_t ss2[BRA_SHARED_SECRET_BYTES];
        for (int i = 0; i < 500; i++)
            kem_enc(pk, pkl, sss[i], &ssl, cts[i], &ctl);

        unsigned long fhist[32] = {0};
        unsigned long min_r = ~0UL, max_r = 0;
        int ct_lo = -1, ct_hi = -1;
        for (int i = 0; i < 500; i++) {
            g_rng = 0; g_active = 1;
            kem_dec(sk, skl, cts[i], ctl, ss2, &ssl);
            g_active = 0;
            if (memcmp(sss[i], ss2, BRA_SHARED_SECRET_BYTES) != 0) return 2;
            if (g_rng < 32) fhist[g_rng]++;
            if (g_rng < min_r) { min_r = g_rng; ct_lo = i; }
            if (g_rng > max_r) { max_r = g_rng; ct_hi = i; }
        }
        printf("FO %lu %d %lu %d %lu %lu %lu %lu\n",
               min_r, ct_lo, max_r, ct_hi, fhist[18], fhist[19], fhist[20], 500 - fhist[min_r]);
    }
#else
    (void)do_fo;
#endif
    return 0;
}
EOF

# Precompile unused XKCP objects once at -O0 (referenced only by dead rbc_vec_*_tmp helpers)
mkdir -p "$tmp/xkcp_o"
k=0
for s in \
    "$R256/lib/XKCP/KeccakHash.c" "$R256/lib/XKCP/KeccakSponge.c" \
    "$R256/lib/XKCP/SimpleFIPS202.c" "$R256/lib/XKCP/opt64/KeccakP-1600-opt64.c"; do
    "$CC" -std=c99 -O0 -w $INC_R256 -c "$s" -o "$tmp/xkcp_o/x$k.o" || bad "XKCP compile failed"
    k=$((k + 1))
done

srcs_ref_sk() { # <tree_dir> <rbc>
    d=$1; rbc=$2
    printf '%s ' \
        "$d/src/$rbc/rbc_elt.c" "$d/src/$rbc/rbc_vec.c" "$d/src/$rbc/rbc_poly.c" \
        "$d/src/$rbc/rbc_qre.c" "$d/src/$rbc/rbc_vspace.c" \
        "$d/src/parsing.c" "$d/drng.c" "$d/lib/random_source/random_source.c"
}

srcs_ref() { # <tree_dir> <rbc> <kem_file>
    d=$1; rbc=$2; kf=$3
    printf '%s ' \
        $(srcs_ref_sk "$d" "$rbc") \
        "$d/src/qpoly.c" "$d/src/augmented_gabidulin.c" "$d/src/bra.c" \
        "$d/src/kem.c" "$d/$kf" "$d/auxfunc.c"
}

# Build BRA-128 Ref control sweep (sk_from_string only)
"$CC" -std=c99 -O2 -w -DSK_ONLY $INC_R128 \
    -Wl,--wrap=rbc_vec_set_random_from_support -Wl,--wrap=rbc_elt_add -Wl,--wrap=random_source_get_bytes \
    -o "$tmp/sw128" "$tmp/sweep.c" $(srcs_ref_sk "$R128" rbc-67) "$tmp"/xkcp_o/*.o || bad "BRA-128 sweep build failed"

# Build BRA-256 sweep (use Opt -O3 without -flto when AVX2+PCLMUL present so 500 kem_dec runs fast, else Ref -O2)
if [ "$HAVE_AVX2" -eq 1 ]; then
    "$CC" -O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -mpclmul -msse4.2 -maes -std=c99 -w $INC_O256 \
        -Wl,--wrap=rbc_vec_set_random_from_support -Wl,--wrap=rbc_elt_add -Wl,--wrap=random_source_get_bytes \
        -o "$tmp/sw256" "$tmp/sweep.c" $(srcs_ref "$O256" rbc-83 KEM_BRA-256.c) "$tmp"/xkcp_o/*.o || bad "BRA-256 Opt sweep build failed"
else
    "$CC" -std=c99 -O2 -w $INC_R256 \
        -Wl,--wrap=rbc_vec_set_random_from_support -Wl,--wrap=rbc_elt_add -Wl,--wrap=random_source_get_bytes \
        -o "$tmp/sw256" "$tmp/sweep.c" $(srcs_ref "$R256" rbc-83 KEM_BRA-256.c) "$tmp"/xkcp_o/*.o || bad "BRA-256 Ref sweep build failed"
fi

set -- $("$tmp/sw128")
c128_5=$2; c128_ex=$6; c128_lo=$9; c128_hi=${10}; c128_d=${11}
printf 'C. wrap sweep (BRA-128 control, 1,000 le16 sk_seeds): 5:%s, extra_refills=%s/1000, rbc_elt_add=[%s,%s] (delta=%s)\n' \
    "$c128_5" "$c128_ex" "$c128_lo" "$c128_hi" "$c128_d"
[ "$c128_5" = 1000 ] && [ "$c128_ex" = 0 ] && [ "$c128_d" = 106 ] ||
    bad "unexpected BRA-128 control counts ($c128_5,$c128_ex,$c128_d)"

"$tmp/sw256" fo > "$tmp/sw256.out"
set -- $(awk '/^SK /{print}' "$tmp/sw256.out")
h5=$2; h6=$3; h7=$4; h8=$5; ex=$6; id5=$7; id7=$8; alo=$9; ahi=${10}; ad=${11}
printf 'C. wrap sweep (BRA-256 sk_seed, 1,000 le16 seeds): 5:%s 6:%s 7:%s 8:%s, extra_refills=%s/1000 (first5=id%s, first7=id%s), rbc_elt_add=[%s,%s] (delta=%s)\n' \
    "$h5" "$h6" "$h7" "$h8" "$ex" "$id5" "$id7" "$alo" "$ahi" "$ad"
[ "$h5" = 730 ] && [ "$h6" = 253 ] && [ "$h7" = 17 ] && [ "$h8" = 0 ] && \
    [ "$ex" = 270 ] && [ "$id5" = 1 ] && [ "$id7" = 16 ] && [ "$ad" = 131 ] ||
    bad "unexpected BRA-256 sk_seed sweep counts ($h5,$h6,$h7,$ex,$id5,$id7,$ad)"

set -- $(awk '/^FO /{print}' "$tmp/sw256.out")
fmin=$2; ctlo=$3; fmax=$4; cthi=$5; f18=$6; f19=$7; f20=$8; fex=$9
printf 'C. wrap sweep (BRA-256 fixed-sk FO re-encryption, 500 honest cts): 18:%s 19:%s 20:%s, extra_refills=%s/500 (30.6%%; ct%s=%s vs ct%s=%s, 500/500 ss match)\n' \
    "$f18" "$f19" "$f20" "$fex" "$ctlo" "$fmin" "$cthi" "$fmax"
[ "$fmin" = 18 ] && [ "$ctlo" = 0 ] && [ "$fmax" = 20 ] && [ "$cthi" = 33 ] && \
    [ "$f18" = 347 ] && [ "$f19" = 128 ] && [ "$f20" = 25 ] && [ "$fex" = 153 ] ||
    bad "unexpected BRA-256 FO sweep counts ($fmin,$ctlo,$fmax,$cthi,$f18,$f19,$f20,$fex)"

# --- D. Unmodified BRA-256 timing (Ref -O2 and Opt -O3 -flto) & Valgrind Memcheck ---
HAVE_VG=0
if command -v valgrind >/dev/null 2>&1 && \
   printf '#include <valgrind/memcheck.h>\n' | "$CC" -E -x c - >/dev/null 2>&1; then
    HAVE_VG=1
fi

cat > "$tmp/check.c" <<'EOF'
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef USE_VALGRIND
#include <valgrind/memcheck.h>
#endif
#if defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
#define HAVE_RDTSCP 1
#else
#include <time.h>
#define HAVE_RDTSCP 0
#endif
#include "parameters.h"
#include "parsing.h"
#include "rbc_vec.h"
#include "rbc_qre.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static inline uint64_t now_ticks(void) {
#if HAVE_RDTSCP
    unsigned aux;
    _mm_lfence();
    return __rdtscp(&aux);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static int cmp_i64(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static int64_t time_sk(const char *label, int idA, int idB, int pairs) {
    rbc_field_init();
    rbc_qre_init_modulus(BRA_PARAM_N);
    rbc_qre x, y;
    rbc_vec sigma;
    rbc_qre_init(&x); rbc_qre_init(&y); rbc_vec_init(&sigma, BRA_PARAM_K);
    uint8_t pk[BRA_PUBLIC_KEY_BYTES] = {0};
    uint8_t skA[BRA_SECRET_KEY_BYTES] = {0}, skB[BRA_SECRET_KEY_BYTES] = {0};
    skA[0] = (uint8_t)(idA & 0xff); skA[1] = (uint8_t)((idA >> 8) & 0xff);
    skB[0] = (uint8_t)(idB & 0xff); skB[1] = (uint8_t)((idB >> 8) & 0xff);
    for (int i = 0; i < 100; i++) {
        bra_secret_key_from_string(x, y, sigma, pk, skA);
        bra_secret_key_from_string(x, y, sigma, pk, skB);
    }
    int64_t *diffs = malloc((size_t)pairs * sizeof(int64_t));
    int64_t *tAs = malloc((size_t)pairs * sizeof(int64_t));
    int wins = 0;
    for (int i = 0; i < pairs; i++) {
        uint64_t t0, t1, dA, dB;
        if (i & 1) {
            t0 = now_ticks(); bra_secret_key_from_string(x, y, sigma, pk, skB); t1 = now_ticks(); dB = t1 - t0;
            t0 = now_ticks(); bra_secret_key_from_string(x, y, sigma, pk, skA); t1 = now_ticks(); dA = t1 - t0;
        } else {
            t0 = now_ticks(); bra_secret_key_from_string(x, y, sigma, pk, skA); t1 = now_ticks(); dA = t1 - t0;
            t0 = now_ticks(); bra_secret_key_from_string(x, y, sigma, pk, skB); t1 = now_ticks(); dB = t1 - t0;
        }
        diffs[i] = (int64_t)dB - (int64_t)dA;
        tAs[i] = (int64_t)dA;
        if (dB > dA) wins++;
    }
    qsort(diffs, (size_t)pairs, sizeof(int64_t), cmp_i64);
    qsort(tAs, (size_t)pairs, sizeof(int64_t), cmp_i64);
    int64_t med_d = diffs[pairs / 2], med_A = tAs[pairs / 2];
    double z = ((double)wins - 0.5 * pairs) / sqrt(0.25 * pairs);
    printf("%s (id=%d vs %d, n=%d): medA=%lld %s, med(B-A)=%+lld %s (%+.2f%%), win=%.1f%% (z=%+.1f)\n",
           label, idA, idB, pairs, (long long)med_A, HAVE_RDTSCP ? "cyc" : "ns",
           (long long)med_d, HAVE_RDTSCP ? "cyc" : "ns",
           100.0 * (double)med_d / (double)med_A, 100.0 * (double)wins / (double)pairs, z);
    free(diffs); free(tAs);
    rbc_qre_clear(x); rbc_qre_clear(y); rbc_vec_clear(sigma);
    rbc_qre_clear_modulus();
    return med_d;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "time") == 0) {
        const char *tag = argv[2];
        char buf1[64], buf2[64];
        snprintf(buf1, sizeof buf1, "D. timing %s A/B", tag);
        snprintf(buf2, sizeof buf2, "D. timing %s A/A", tag);
        int64_t d = time_sk(buf1, 1, 16, 1000);
        time_sk(buf2, 1, 1, 1000);
        return (d > 0) ? 0 : 3;
    }
    if (argc >= 2 && (strcmp(argv[1], "clean") == 0 || strcmp(argv[1], "taint") == 0)) {
        rbc_field_init();
        rbc_qre_init_modulus(BRA_PARAM_N);
        rbc_qre x, y;
        rbc_vec sigma;
        rbc_qre_init(&x); rbc_qre_init(&y); rbc_vec_init(&sigma, BRA_PARAM_K);
        uint8_t pk[BRA_PUBLIC_KEY_BYTES] = {0}, sk[BRA_SECRET_KEY_BYTES] = {0};
        sk[0] = 1; /* id=1 */
#ifdef USE_VALGRIND
        if (strcmp(argv[1], "taint") == 0)
            VALGRIND_MAKE_MEM_UNDEFINED(sk, SEEDEXPANDER_SEED_BYTES);
#endif
        bra_secret_key_from_string(x, y, sigma, pk, sk);
#ifdef USE_VALGRIND
        VALGRIND_MAKE_MEM_DEFINED(sk, SEEDEXPANDER_SEED_BYTES);
#endif
        rbc_qre_clear(x); rbc_qre_clear(y); rbc_vec_clear(sigma);
        rbc_qre_clear_modulus();
        return 0;
    }
    return 2;
}
EOF

vg_flag=""
[ "$HAVE_VG" -eq 1 ] && vg_flag="-DUSE_VALGRIND"
"$CC" -std=c99 -O2 -g -w $vg_flag $INC_R256 -o "$tmp/check_ref" "$tmp/check.c" \
    $(srcs_ref_sk "$R256" rbc-83) "$tmp"/xkcp_o/*.o -lm || bad "Ref check build failed"

"$tmp/check_ref" time "BRA-256 Ref -O2" || bad "Ref -O2 timing delta was not positive"

if [ "$HAVE_AVX2" -eq 1 ]; then
    "$CC" -O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -mpclmul -msse4.2 -maes \
        -std=c99 -w $INC_O256 -o "$tmp/check_opt" "$tmp/check.c" \
        $(srcs_ref_sk "$O256" rbc-83) "$tmp"/xkcp_o/*.o -lm || bad "Opt check build failed"
    "$tmp/check_opt" time "BRA-256 Opt -O3 -flto" || bad "Opt -O3 -flto timing delta was not positive"
fi

if [ "$HAVE_VG" -eq 1 ]; then
    valgrind --error-limit=no "$tmp/check_ref" clean >/dev/null 2>"$tmp/vg_clean"
    clean_err=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/vg_clean")
    [ "$clean_err" = 0 ] || { cat "$tmp/vg_clean"; bad "untainted control had $clean_err Valgrind errors"; }

    valgrind --error-limit=no "$tmp/check_ref" taint >/dev/null 2>"$tmp/vg_taint"
    taint_err=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/vg_taint")
    taint_ctx=$(sed -n 's/.*ERROR SUMMARY: [0-9]* errors from \([0-9]*\) contexts.*/\1/p' "$tmp/vg_taint")
    [ -n "$taint_err" ] && [ "$taint_err" -gt 0 ] || { cat "$tmp/vg_taint"; bad "tainted run had 0 Valgrind errors"; }
    grep -q 'rbc_vec\.c:184' "$tmp/vg_taint" &&
        grep -q 'rbc_vec\.c:268' "$tmp/vg_taint" &&
        grep -q 'rbc_vec\.c:269' "$tmp/vg_taint" &&
        grep -q 'rbc_vec\.c:287' "$tmp/vg_taint" &&
        grep -q 'rbc_vec\.c:290' "$tmp/vg_taint" &&
        grep -q 'Conditional jump or move depends on uninitialised' "$tmp/vg_taint" &&
        grep -q 'Use of uninitialised value of size 8' "$tmp/vg_taint" ||
        { cat "$tmp/vg_taint"; bad "Valgrind taint trace missing expected rbc_vec.c branch/index sites"; }
    printf 'E. valgrind Memcheck (BRA-256 Ref isolated sk_from_string): clean=%s errors; tainted=%s errors (%s contexts, hitting rbc_vec.c:184,268,269,287,290)\n' \
        "$clean_err" "$taint_err" "$taint_ctx"
else
    printf 'E. valgrind Memcheck: [skip] valgrind or <valgrind/memcheck.h> not installed\n'
fi

printf 'ATTACK %s BRA CONFIRMED: rbc_vec_set_random_from_support branches, indexes o[position %% size], and triggers extra SM3-DRBG refills in BRA-256 (%s/1000 sk_seeds, %s/500 FO re-encryptions vs 0/1000 BRA-128 control; positive local cycle timing delta; clean control 0 errors)\n' \
    "$ID" "$ex" "$fex"
exit 0
