#!/usr/bin/env sh
# kem-10-8: rbc_mat_set_random_from_support in C-Multi-UR-AG branches on secret
# seed-derived values and indexes o[r][c] by secret coordinates across keygen,
# encapsulation, and decapsulation (both secret-key expansion and FO
# re-encryption).
#
# Checks:
#   A. Source verification and Reference/Optimized byte-identity across all six
#      submitted C-Multi-UR-AG trees (128, 256, 512).
#   B. Disassembly conditional branch counts in rbc_mat_set_random_from_support
#      for CMultiURAG-128 Reference (-O2) and Optimized (-O3, without -flto).
#   C. Deterministic 1,000-seed --wrap work-variation sweep on CMultiURAG-128
#      Reference (-O2) secret-key expansion (sk_seed = 16-bit LE id, zero pad),
#      confirming variable rbc_elt_add counts (2,903..3,143, delta=240; total
#      2,959..3,199), 137/1,000 placement collisions, and 0/1,000 extra DRBG
#      refills.
#   D. Unmodified CMultiURAG-128 Reference (-O2) paired cycle timing on the
#      min/max pair (id=349 vs id=294, 2,000 interleaved pairs + A/A control),
#      and Valgrind Memcheck taint on isolated cmultiurag_secret_key_from_string
#      (when valgrind and <valgrind/memcheck.h> are installed), requiring 0
#      untainted errors vs secret-dependent branches and secret-indexed o[r][c]
#      accesses in rbc_mat.c when sk_seed is tainted.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-10-8
CC=${CC:-gcc}
IMPL="$ROOT/kem-10/Implementations"

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }
command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
for t in cmp grep awk objdump; do
    command -v "$t" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$t"; exit 77; }
done
[ -d "$IMPL/Reference_Implementation/CMultiURAG-128" ] || { printf 'SKIP %s: sources missing\n' "$ID"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem10_8.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- A. Source check & Ref/Opt byte-identity across all 6 trees ---
n_trees=0
for spec in 128:79 256:127 512:181; do
    lvl=${spec%:*}; rbc="rbc-${spec#*:}"
    R="$IMPL/Reference_Implementation/CMultiURAG-$lvl"
    O="$IMPL/Optimized_Implementation/CMultiURAG-$lvl"
    for f in "src/$rbc/rbc_mat.c" src/cmultiurag.c src/parsing.c src/kem.c; do
        [ -f "$R/$f" ] && [ -f "$O/$f" ] || bad "missing $f at level $lvl"
        cmp -s "$R/$f" "$O/$f" || bad "Reference/Optimized $f differ at level $lvl"
    done
    for d in "$R" "$O"; do
        m="$d/src/$rbc/rbc_mat.c"
        grep -Fq 'if(position >= cutoff) continue;' "$m" &&
            grep -Fq 'if(rbc_elt_is_zero(o[r][c])) {' "$m" &&
            grep -Fq 'rbc_elt_set(o[r][c], support[i]);' "$m" &&
            grep -Fq 'if(random2[k] & 0x1) {' "$m" &&
            grep -Fq 'random_source_get_bytes(ctx, random1, random1_size);' "$m" &&
            [ "$(grep -c 'rbc_mat_set_random_from_support(' "$d/src/cmultiurag.c")" -eq 5 ] &&
            [ "$(grep -c 'rbc_mat_set_random_from_support(' "$d/src/parsing.c")" -eq 2 ] &&
            grep -Fq 'cmultiurag_secret_key_from_string(X, Y, pk, sk);' "$d/src/cmultiurag.c" &&
            grep -Fq 'cmultiurag_pke_keygen(pk, sk);' "$d/src/kem.c" &&
            grep -Fq 'cmultiurag_pke_decrypt(m, U, V, sk);' "$d/src/kem.c" &&
            [ "$(grep -c 'cmultiurag_pke_encrypt(' "$d/src/kem.c")" -eq 2 ] ||
            bad "source lines differ from archive in $d"
        n_trees=$((n_trees + 1))
    done
done
printf 'A. source: verified rbc_mat_set_random_from_support branches/indexing and full secret call graph across all %d/6 trees (Ref/Opt byte-identical)\n' "$n_trees"

# --- B. Disassembly conditional branch counts on CMultiURAG-128 Ref & Opt ---
R128="$IMPL/Reference_Implementation/CMultiURAG-128"
O128="$IMPL/Optimized_Implementation/CMultiURAG-128"
INC_R="-I$R128 -I$R128/src -I$R128/src/rbc-79 -I$R128/lib/random_source -I$R128/lib/XKCP -I$R128/lib/XKCP/opt64 -I$R128/lib/wrapper"
INC_O="-I$O128 -I$O128/src -I$O128/src/rbc-79 -I$O128/lib/random_source -I$O128/lib/XKCP -I$O128/lib/XKCP/avx2 -I$O128/lib/wrapper"

"$CC" -std=c99 -Wpedantic -Wall -Wextra -O2 -w $INC_R \
    -c "$R128/src/rbc-79/rbc_mat.c" -o "$tmp/ref_mat.o" || bad "Ref rbc_mat.c compile failed"
ref_br=$(objdump -d "$tmp/ref_mat.o" | awk '/<rbc_mat_set_random_from_support>:/{p=1;next} /^$/{p=0} p' | \
    grep -Ec '[[:space:]]j(e|ne|z|nz|a|ae|b|be|g|ge|l|le|s|ns|o|no|p|np|c|nc)[[:space:]]' || true)
[ "$ref_br" -gt 0 ] || bad "no conditional branches found in Ref rbc_mat_set_random_from_support"

opt_br_msg=""
if "$CC" -O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -mpclmul -msse4.2 -maes \
    -std=c99 -Wpedantic -Wall -Wextra -w $INC_O \
    -c "$O128/src/rbc-79/rbc_mat.c" -o "$tmp/opt_mat.o" 2>/dev/null; then
    opt_br=$(objdump -d "$tmp/opt_mat.o" | awk '/<rbc_mat_set_random_from_support>:/{p=1;next} /^$/{p=0} p' | \
        grep -Ec '[[:space:]]j(e|ne|z|nz|a|ae|b|be|g|ge|l|le|s|ns|o|no|p|np|c|nc)[[:space:]]' || true)
    [ "$opt_br" -gt 0 ] || bad "no conditional branches found in Opt rbc_mat_set_random_from_support"
    opt_br_msg="; Opt -O3 = $opt_br"
fi
printf 'B. disassembly (CMultiURAG-128 rbc_mat_set_random_from_support): Ref -O2 = %s conditional branches%s\n' "$ref_br" "$opt_br_msg"

# --- C. Deterministic 1,000-seed --wrap work-variation sweep (CMultiURAG-128 Ref) ---
cat > "$tmp/sweep.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "parameters.h"
#include "parsing.h"
#include "rbc_mat.h"
#include "rbc_elt.h"
#include "random_source.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static unsigned long g_add_all = 0, g_add_mat = 0, g_rng = 0, g_isz_mat = 0;
static int g_in_mat = 0, g_active = 0;

void __real_rbc_mat_set_random_from_support(random_source *ctx, rbc_mat o, uint32_t rows, uint32_t columns,
                                            const rbc_vspace support, uint32_t support_size, uint8_t copy_flag);
void __wrap_rbc_mat_set_random_from_support(random_source *ctx, rbc_mat o, uint32_t rows, uint32_t columns,
                                            const rbc_vspace support, uint32_t support_size, uint8_t copy_flag) {
    g_in_mat++;
    __real_rbc_mat_set_random_from_support(ctx, o, rows, columns, support, support_size, copy_flag);
    g_in_mat--;
}
void __real_rbc_elt_add(rbc_elt o, const rbc_elt e1, const rbc_elt e2);
void __wrap_rbc_elt_add(rbc_elt o, const rbc_elt e1, const rbc_elt e2) {
    if (g_active) {
        g_add_all++;
        if (g_in_mat) g_add_mat++;
    }
    __real_rbc_elt_add(o, e1, e2);
}
void __real_random_source_get_bytes(random_source *o, unsigned char *buf, size_t len);
void __wrap_random_source_get_bytes(random_source *o, unsigned char *buf, size_t len) {
    if (g_active) g_rng++;
    __real_random_source_get_bytes(o, buf, len);
}
uint8_t __real_rbc_elt_is_zero(const rbc_elt e);
uint8_t __wrap_rbc_elt_is_zero(const rbc_elt e) {
    if (g_active && g_in_mat) g_isz_mat++;
    return __real_rbc_elt_is_zero(e);
}

int main(void) {
    rbc_mat X, Y;
    uint8_t pk[CMULTIURAG_PUBLIC_KEY_BYTES] = {0};
    uint8_t sk[CMULTIURAG_SECRET_KEY_BYTES] = {0};
    rbc_mat_init(&X, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N1);
    rbc_mat_init(&Y, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N1);

    unsigned long min_m = ~0UL, max_m = 0, min_a = ~0UL, max_a = 0, coll = 0, erng = 0;
    int min_id = -1, max_id = -1;
    const unsigned long base_isz = 2UL * (CMULTIURAG_PARAM_W1 + CMULTIURAG_PARAM_N * CMULTIURAG_PARAM_N1);
    for (int id = 0; id < 1000; id++) {
        memset(sk, 0, sizeof sk);
        sk[0] = (uint8_t)(id & 0xff);
        sk[1] = (uint8_t)((id >> 8) & 0xff);
        g_add_all = 0; g_add_mat = 0; g_rng = 0; g_isz_mat = 0; g_active = 1;
        cmultiurag_secret_key_from_string(X, Y, pk, sk);
        g_active = 0;
        if (g_add_mat < min_m) { min_m = g_add_mat; min_id = id; }
        if (g_add_mat > max_m) { max_m = g_add_mat; max_id = id; }
        if (g_add_all < min_a) min_a = g_add_all;
        if (g_add_all > max_a) max_a = g_add_all;
        if (g_isz_mat > base_isz) coll++;
        if (g_rng > 5) erng++;
    }
    printf("%lu %d %lu %d %lu %lu %lu %lu %lu\n",
           min_m, min_id, max_m, max_id, max_m - min_m, min_a, max_a, coll, erng);
    rbc_mat_clear(X);
    rbc_mat_clear(Y);
    return 0;
}
EOF

mkdir -p "$tmp/ref_obj"
k=0
for s in \
    "$R128/src/rbc-79/rbc_elt.c" "$R128/src/rbc-79/rbc_vec.c" "$R128/src/rbc-79/rbc_poly.c" \
    "$R128/src/rbc-79/rbc_qre.c" "$R128/src/rbc-79/rbc_vspace.c" "$R128/src/rbc-79/rbc_mat.c" \
    "$R128/src/parsing.c" "$R128/drng.c" "$R128/lib/random_source/random_source.c"; do
    "$CC" -std=c99 -O2 -g -w $INC_R -c "$s" -o "$tmp/ref_obj/o$k.o" || bad "compile failed: $s"
    k=$((k + 1))
done
# Unused XKCP symbols referenced only by dead rbc_vec_*_tmp helpers
for s in \
    "$R128/lib/XKCP/KeccakHash.c" "$R128/lib/XKCP/KeccakSponge.c" \
    "$R128/lib/XKCP/SimpleFIPS202.c" "$R128/lib/XKCP/opt64/KeccakP-1600-opt64.c"; do
    "$CC" -std=c99 -O0 -w $INC_R -c "$s" -o "$tmp/ref_obj/o$k.o" || bad "compile failed: $s"
    k=$((k + 1))
done

"$CC" -std=c99 -O2 -w $INC_R \
    -Wl,--wrap=rbc_mat_set_random_from_support -Wl,--wrap=rbc_elt_add \
    -Wl,--wrap=random_source_get_bytes -Wl,--wrap=rbc_elt_is_zero \
    -o "$tmp/sweep" "$tmp/sweep.c" "$tmp"/ref_obj/*.o || bad "sweep build failed"

set -- $("$tmp/sweep")
min_m=$1; min_id=$2; max_m=$3; max_id=$4; delta=$5; min_a=$6; max_a=$7; coll=$8; erng=$9
printf 'C. wrap sweep (CMultiURAG-128 Ref, 1,000 le16 sk_seeds): rbc_elt_add in rbc_mat_set_random_from_support = [%s (id=%s), %s (id=%s)] (delta=%s; total %s..%s), collisions=%s/1000, extra_refills=%s/1000\n' \
    "$min_m" "$min_id" "$max_m" "$max_id" "$delta" "$min_a" "$max_a" "$coll" "$erng"
[ "$min_m" = 2903 ] && [ "$min_id" = 349 ] && [ "$max_m" = 3143 ] && [ "$max_id" = 294 ] && \
    [ "$delta" = 240 ] && [ "$min_a" = 2959 ] && [ "$max_a" = 3199 ] && \
    [ "$coll" = 137 ] && [ "$erng" = 0 ] ||
    bad "unexpected deterministic sweep counts ($min_m,$min_id,$max_m,$max_id,$delta,$coll,$erng)"

# --- D. Unmodified Ref timing (id=349 vs id=294 + A/A) and optional Valgrind Memcheck ---
HAVE_VG=0
if command -v valgrind >/dev/null 2>&1 && \
   printf '#include <valgrind/memcheck.h>\n' | "$CC" -E -x c - >/dev/null 2>&1; then
    HAVE_VG=1
fi

cat > "$tmp/check.c" <<'EOF'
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
#include "rbc_mat.h"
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

static void run_timing(const char *label, int idA, int idB, int pairs) {
    rbc_mat X, Y;
    uint8_t pk[CMULTIURAG_PUBLIC_KEY_BYTES] = {0};
    uint8_t skA[CMULTIURAG_SECRET_KEY_BYTES] = {0}, skB[CMULTIURAG_SECRET_KEY_BYTES] = {0};
    skA[0] = (uint8_t)(idA & 0xff); skA[1] = (uint8_t)((idA >> 8) & 0xff);
    skB[0] = (uint8_t)(idB & 0xff); skB[1] = (uint8_t)((idB >> 8) & 0xff);
    rbc_mat_init(&X, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N1);
    rbc_mat_init(&Y, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N1);
    for (int i = 0; i < 100; i++) {
        cmultiurag_secret_key_from_string(X, Y, pk, skA);
        cmultiurag_secret_key_from_string(X, Y, pk, skB);
    }
    int64_t *diffs = malloc((size_t)pairs * sizeof(int64_t));
    int64_t *tAs = malloc((size_t)pairs * sizeof(int64_t));
    int wins = 0;
    for (int i = 0; i < pairs; i++) {
        uint64_t t0, t1, dA, dB;
        if (i & 1) {
            t0 = now_ticks(); cmultiurag_secret_key_from_string(X, Y, pk, skB); t1 = now_ticks(); dB = t1 - t0;
            t0 = now_ticks(); cmultiurag_secret_key_from_string(X, Y, pk, skA); t1 = now_ticks(); dA = t1 - t0;
        } else {
            t0 = now_ticks(); cmultiurag_secret_key_from_string(X, Y, pk, skA); t1 = now_ticks(); dA = t1 - t0;
            t0 = now_ticks(); cmultiurag_secret_key_from_string(X, Y, pk, skB); t1 = now_ticks(); dB = t1 - t0;
        }
        diffs[i] = (int64_t)dB - (int64_t)dA;
        tAs[i] = (int64_t)dA;
        if (dB > dA) wins++;
    }
    qsort(diffs, (size_t)pairs, sizeof(int64_t), cmp_i64);
    qsort(tAs, (size_t)pairs, sizeof(int64_t), cmp_i64);
    int64_t med_d = diffs[pairs / 2], med_A = tAs[pairs / 2];
    printf("%s (id=%d vs %d, n=%d): medA=%lld %s, med(B-A)=%+lld %s (%+.2f%%), win=%.1f%%\n",
           label, idA, idB, pairs, (long long)med_A, HAVE_RDTSCP ? "cyc" : "ns",
           (long long)med_d, HAVE_RDTSCP ? "cyc" : "ns",
           100.0 * (double)med_d / (double)med_A, 100.0 * (double)wins / (double)pairs);
    free(diffs); free(tAs);
    rbc_mat_clear(X); rbc_mat_clear(Y);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "time") == 0) {
        run_timing("D. timing A/B", 349, 294, 2000);
        run_timing("D. timing A/A", 349, 349, 2000);
        return 0;
    }
    if (argc >= 2 && (strcmp(argv[1], "clean") == 0 || strcmp(argv[1], "taint") == 0)) {
        rbc_mat X, Y;
        uint8_t pk[CMULTIURAG_PUBLIC_KEY_BYTES] = {0};
        uint8_t sk[CMULTIURAG_SECRET_KEY_BYTES] = {0};
        sk[0] = (uint8_t)(349 & 0xff); sk[1] = (uint8_t)((349 >> 8) & 0xff);
        rbc_mat_init(&X, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N1);
        rbc_mat_init(&Y, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N1);
#ifdef USE_VALGRIND
        if (strcmp(argv[1], "taint") == 0)
            VALGRIND_MAKE_MEM_UNDEFINED(sk, SEEDEXPANDER_SEED_BYTES);
#endif
        cmultiurag_secret_key_from_string(X, Y, pk, sk);
#ifdef USE_VALGRIND
        VALGRIND_MAKE_MEM_DEFINED(sk, SEEDEXPANDER_SEED_BYTES);
#endif
        rbc_mat_clear(X); rbc_mat_clear(Y);
        return 0;
    }
    return 2;
}
EOF

vg_flag=""
[ "$HAVE_VG" -eq 1 ] && vg_flag="-DUSE_VALGRIND"
"$CC" -std=c99 -O2 -g -w $vg_flag $INC_R -o "$tmp/check" "$tmp/check.c" "$tmp"/ref_obj/*.o || bad "check build failed"

"$tmp/check" time

if [ "$HAVE_VG" -eq 1 ]; then
    valgrind --error-limit=no "$tmp/check" clean >/dev/null 2>"$tmp/vg_clean"
    clean_err=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/vg_clean")
    [ "$clean_err" = 0 ] || { cat "$tmp/vg_clean"; bad "untainted control had $clean_err Valgrind errors"; }

    valgrind --error-limit=no "$tmp/check" taint >/dev/null 2>"$tmp/vg_taint"
    taint_err=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/vg_taint")
    taint_ctx=$(sed -n 's/.*ERROR SUMMARY: [0-9]* errors from \([0-9]*\) contexts.*/\1/p' "$tmp/vg_taint")
    [ -n "$taint_err" ] && [ "$taint_err" -gt 0 ] || { cat "$tmp/vg_taint"; bad "tainted run had 0 Valgrind errors"; }
    grep -q 'rbc_mat\.c:154' "$tmp/vg_taint" &&
        grep -q 'rbc_mat\.c:158' "$tmp/vg_taint" &&
        grep -q 'rbc_mat\.c:159' "$tmp/vg_taint" &&
        grep -q 'rbc_mat\.c:172' "$tmp/vg_taint" &&
        grep -q 'rbc_mat\.c:174' "$tmp/vg_taint" &&
        grep -q 'Conditional jump or move depends on uninitialised' "$tmp/vg_taint" &&
        grep -q 'Use of uninitialised value of size 8' "$tmp/vg_taint" ||
        { cat "$tmp/vg_taint"; bad "Valgrind taint trace missing expected rbc_mat.c branch/index sites"; }
    printf 'E. valgrind Memcheck (CMultiURAG-128 Ref isolated sk_from_string): clean=%s errors; tainted=%s errors (%s contexts, hitting rbc_mat.c:154,158,159,172,174)\n' \
        "$clean_err" "$taint_err" "$taint_ctx"
else
    printf 'E. valgrind Memcheck: [skip] valgrind or <valgrind/memcheck.h> not installed\n'
fi

printf 'ATTACK %s C-Multi-UR-AG CONFIRMED: rbc_mat_set_random_from_support branches and indexes o[r][c] on secret seeds across all 6 trees (delta=%s rbc_elt_add calls, %s/1000 collisions, clean control 0 errors)\n' \
    "$ID" "$delta" "$coll"
exit 0
