#!/usr/bin/env sh
# sign-32-7: UVW's global DRNG_ctx *uvw_drng pointer (SIG_AlgorithmInstance.c:19)
# is temporarily redirected to a stack-local DRNG_ctx inside generate_f3_matrix
# (:116-123) and generate_dp_matrix (:135-143) without synchronization. Under
# concurrent sig_sign or sig_keygen calls, threads corrupt each other's matrix
# expansion and can permanently leave uvw_drng pointing into an exited thread's
# stack frame.
#
# Checks:
#   1. Source audit across all six submitted UVW trees
#      ({Reference,Optimized}_Implementation/UVW-{128,256,512}).
#   2. Unsanitized UVW-128 Optimized builds (-O3 -march=native -mtune=native
#      -DUSE_API_PKC) with mutex-serialised get_random_number/init_random_number
#      and wrapped uvw_verify (to observe the real verification verdict despite
#      sign-32-1), plus a _Thread_local uvw_drng fixed control in $tmp.
#   3. Single-thread controls: valid signatures pass uvw_verify, fail cross-key
#      verify, and leave uvw_drng == &drng_algorithm.
#   4. 5 concurrent sig_sign pairs (each guarded by alarm() against corrupted-
#      matrix rejection-sampling spins): assert invalid uvw_verify hits with
#      rc=0, 0 cross-key/forged accepts, >=1 dangling uvw_drng, and post-race
#      stack-cache eviction triggering SIGSEGV (rc=139) on a subsequent
#      single-threaded sig_sign() (with a 4-pair fallback wave if needed).
#   5. Fixed _Thread_local uvw_drng control: 2 concurrent sig_sign pairs (4
#      signatures), asserting 4/4 valid under uvw_verify, 0 cross-key accepts,
#      and 0 dangling pointers.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-32-7
CC=${CC:-gcc}

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }

IMPL="$ROOT/sign-32/Implementations"
[ -d "$IMPL/Reference_Implementation/UVW-128" ] && [ -d "$IMPL/Optimized_Implementation/UVW-128" ] ||
    bad "UVW implementation trees not found under $ROOT/sign-32"

# 1. Source audit across all six submitted trees
n_trees=0
for fam in Reference Optimized; do
    for lvl in 128 256 512; do
        d="$IMPL/${fam}_Implementation/UVW-${lvl}"
        [ -d "$d" ] || bad "$d missing"
        tr -d '\r' <"$d/SIG_AlgorithmInstance.c" | sed -n '19p' |
            grep -Fq 'DRNG_ctx *uvw_drng = &drng_algorithm;' ||
            bad "$d/SIG_AlgorithmInstance.c:19 missing global uvw_drng definition"
        tr -d '\r' <"$d/SIG_AlgorithmInstance.h" | sed -n '17p' |
            grep -Fq 'extern DRNG_ctx *uvw_drng;' ||
            bad "$d/SIG_AlgorithmInstance.h:17 missing extern uvw_drng"
        tr -d '\r' <"$d/SIG_AlgorithmInstance.c" | awk '
            NR == 118 && /DRNG_ctx \*saved_drng = uvw_drng;/ { f1 = 1 }
            NR == 119 && /uvw_drng = &local_drng;/ { f2 = 1 }
            NR == 122 && /uvw_drng = saved_drng;/ { f3 = 1 }
            NR == 137 && /DRNG_ctx \*saved_drng = uvw_drng;/ { d1 = 1 }
            NR == 138 && /uvw_drng = &local_drng;/ { d2 = 1 }
            NR == 142 && /uvw_drng = saved_drng;/ { d3 = 1 }
            END { exit (f1 && f2 && f3 && d1 && d2 && d3) ? 0 : 1 }
        ' || bad "$d/SIG_AlgorithmInstance.c missing save/reassign/restore in generate_{f3,dp}_matrix"
        grep -Fq 'extern DRNG_ctx *uvw_drng;' "$d/uvw.c" || bad "$d/uvw.c missing extern uvw_drng"
        grep -Fq 'extern DRNG_ctx *uvw_drng;' "$d/fq_arithmetic/vf3.c" || bad "$d/fq_arithmetic/vf3.c missing extern uvw_drng"
        grep -Fq 'extern DRNG_ctx *uvw_drng;' "$d/fq_arithmetic/dp.c" || bad "$d/fq_arithmetic/dp.c missing extern uvw_drng"
        n_trees=$((n_trees + 1))
    done
done
[ "$n_trees" = 6 ] || bad "audited $n_trees/6 UVW trees"
printf 'source: all 6 UVW trees ({Reference,Optimized}_Implementation/UVW-{128,256,512}) reassign global uvw_drng to stack-local local_drng in generate_f3_matrix (:116-123) and generate_dp_matrix (:135-143)\n'

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign32-drng-race.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# Prepare unmodified and _Thread_local fixed copies of UVW-128 Optimized in $tmp
SRC="$IMPL/Optimized_Implementation/UVW-128"
cp -R "$SRC" "$tmp/fixed_uvw"
sed -i 's/^DRNG_ctx \*uvw_drng = &drng_algorithm;/_Thread_local DRNG_ctx *uvw_drng = \&drng_algorithm;/' \
    "$tmp/fixed_uvw/SIG_AlgorithmInstance.c"
sed -i 's/^extern DRNG_ctx \*uvw_drng;/extern _Thread_local DRNG_ctx *uvw_drng;/' \
    "$tmp/fixed_uvw/SIG_AlgorithmInstance.h"
sed -i 's/extern DRNG_ctx \*uvw_drng;/extern _Thread_local DRNG_ctx *uvw_drng;/' \
    "$tmp/fixed_uvw/uvw.c" \
    "$tmp/fixed_uvw/fq_arithmetic/vf3.c" \
    "$tmp/fixed_uvw/fq_arithmetic/dp.c"

grep -Fq '_Thread_local DRNG_ctx *uvw_drng = &drng_algorithm;' "$tmp/fixed_uvw/SIG_AlgorithmInstance.c" ||
    bad "failed to patch fixed SIG_AlgorithmInstance.c"
grep -Fq 'extern _Thread_local DRNG_ctx *uvw_drng;' "$tmp/fixed_uvw/SIG_AlgorithmInstance.h" ||
    bad "failed to patch fixed SIG_AlgorithmInstance.h"

# Write C test driver
cat <<'EOF' >"$tmp/drv.c"
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "SIG_AlgorithmInstance.h"
#include "uvw.h"

DRNG_ctx drng_algorithm;

static pthread_mutex_t g_drng_mu = PTHREAD_MUTEX_INITIALIZER;

int __real_get_random_number(DRNG_ctx *drng, unsigned char *buf, unsigned long long bits);
int __wrap_get_random_number(DRNG_ctx *drng, unsigned char *buf, unsigned long long bits)
{
    pthread_mutex_lock(&g_drng_mu);
    int r = __real_get_random_number(drng, buf, bits);
    pthread_mutex_unlock(&g_drng_mu);
    return r;
}

int __real_init_random_number(DRNG_ctx *drng, const unsigned char *seed, unsigned long long len);
int __wrap_init_random_number(DRNG_ctx *drng, const unsigned char *seed, unsigned long long len)
{
    pthread_mutex_lock(&g_drng_mu);
    int r = __real_init_random_number(drng, seed, len);
    pthread_mutex_unlock(&g_drng_mu);
    return r;
}

static _Thread_local int g_last_verify = -1;
bool __real_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign);
bool __wrap_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign)
{
    bool ok = __real_uvw_verify(pk, ctx, sign);
    g_last_verify = ok ? 1 : 0;
    return ok;
}

static int verify_real(unsigned char *pk, unsigned long long pkl,
                       unsigned char *sn, unsigned long long snl,
                       unsigned char *msg, unsigned long long msgl)
{
    g_last_verify = -1;
    sig_verify(pk, pkl, sn, snl, msg, msgl);
    return g_last_verify;
}

static void write_bin(const char *path, const unsigned char *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(buf, 1, len, f) != len) {
        fprintf(stderr, "write failed: %s\n", path);
        _exit(2);
    }
    fclose(f);
}

static void read_bin(const char *path, unsigned char *buf, size_t len)
{
    FILE *f = fopen(path, "rb");
    if (!f || fread(buf, 1, len, f) != len) {
        fprintf(stderr, "read failed: %s\n", path);
        _exit(2);
    }
    fclose(f);
}

typedef struct {
    unsigned char *sk;
    unsigned long long skl;
    unsigned char msg[24];
    unsigned long long msgl;
    unsigned char *sn;
    unsigned long long snl;
    pthread_barrier_t *bar;
    int rc;
} sign_job_t;

static void *sign_worker(void *vp)
{
    sign_job_t *j = (sign_job_t *)vp;
    pthread_barrier_wait(j->bar);
    j->rc = sig_sign(j->sk, j->skl, j->msg, j->msgl, j->sn, &j->snl);
    return NULL;
}

static void *dummy_worker(void *vp)
{
    pthread_barrier_t *b = (pthread_barrier_t *)vp;
    volatile unsigned char touch[4096];
    touch[0] = 0x5A;
    touch[4095] = 0xA5;
    pthread_barrier_wait(b);
    return NULL;
}

static void evict_stack_cache(void)
{
    /* 32 concurrent threads x 2 MiB = 64 MiB > glibc 40 MiB NPTL stack cache */
    enum { N = 32 };
    pthread_t th[N];
    pthread_barrier_t b;
    pthread_attr_t attr;
    pthread_barrier_init(&b, NULL, N);
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 2 * 1024 * 1024);
    for (int i = 0; i < N; i++) {
        if (pthread_create(&th[i], &attr, dummy_worker, &b) != 0) _exit(2);
    }
    for (int i = 0; i < N; i++) {
        pthread_join(th[i], NULL);
    }
    pthread_attr_destroy(&attr);
    pthread_barrier_destroy(&b);
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *dir = argv[2];
    char path[512];

    unsigned long long pkl = sig_get_pk_len_bytes();
    unsigned long long skl = sig_get_sk_len_bytes();
    unsigned long long snl = sig_get_sn_len_bytes();

    if (strcmp(mode, "gen") == 0 && argc == 5) {
        int id = atoi(argv[3]);
        int sbyte = atoi(argv[4]);
        unsigned char seed[48];
        memset(seed, 0, sizeof seed);
        seed[0] = (unsigned char)sbyte;
        init_random_number(&drng_algorithm, seed, sizeof seed);
        unsigned char *pk = malloc((size_t)pkl);
        unsigned char *sk = malloc((size_t)skl);
        if (!pk || !sk) return 2;
        unsigned long long pl = pkl, sl = skl;
        if (sig_keygen(pk, &pl, sk, &sl) != 0) return 2;
        snprintf(path, sizeof path, "%s/pk%d.bin", dir, id); write_bin(path, pk, (size_t)pkl);
        snprintf(path, sizeof path, "%s/sk%d.bin", dir, id); write_bin(path, sk, (size_t)skl);
        printf("GEN id=%d pkl=%llu skl=%llu snl=%llu\n", id, pl, sl, snl);
        return 0;
    }

    unsigned char *pk0 = malloc((size_t)pkl), *pk1 = malloc((size_t)pkl);
    unsigned char *sk0 = malloc((size_t)skl), *sk1 = malloc((size_t)skl);
    snprintf(path, sizeof path, "%s/pk0.bin", dir); read_bin(path, pk0, (size_t)pkl);
    snprintf(path, sizeof path, "%s/pk1.bin", dir); read_bin(path, pk1, (size_t)pkl);
    snprintf(path, sizeof path, "%s/sk0.bin", dir); read_bin(path, sk0, (size_t)skl);
    snprintf(path, sizeof path, "%s/sk1.bin", dir); read_bin(path, sk1, (size_t)skl);

    if (strcmp(mode, "single") == 0 && argc == 4) {
        int id = atoi(argv[3]);
        alarm(30);
        unsigned char seed[48];
        memset(seed, 0x20 + id, sizeof seed);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        unsigned char *sk = (id == 0) ? sk0 : sk1;
        unsigned char *pk_own = (id == 0) ? pk0 : pk1;
        unsigned char *pk_oth = (id == 0) ? pk1 : pk0;
        unsigned char msg[16];
        snprintf((char *)msg, sizeof msg, "single_msg_%d", id);
        unsigned char *sn = malloc((size_t)snl);
        unsigned long long sl = snl;
        int rc = sig_sign(sk, skl, msg, strlen((char *)msg), sn, &sl);
        int dangling = (uvw_drng != &drng_algorithm);
        int v_own = verify_real(pk_own, pkl, sn, sl, msg, strlen((char *)msg));
        int v_cross = verify_real(pk_oth, pkl, sn, sl, msg, strlen((char *)msg));
        printf("SINGLE id=%d rc=%d v_own=%d v_cross=%d dangling=%d\n",
               id, rc, v_own, v_cross, dangling);
        return (rc == 0 && v_own == 1 && v_cross == 0 && dangling == 0) ? 0 : 1;
    }

    if (strcmp(mode, "pair") == 0 && argc == 6) {
        int trial = atoi(argv[3]);
        int do_evict = atoi(argv[4]);
        int timeout_s = atoi(argv[5]);
        alarm((unsigned)timeout_s);

        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x40 + trial * 7 + i);
        init_random_number(&drng_algorithm, seed, sizeof seed);

        unsigned char *sn0 = malloc((size_t)snl);
        unsigned char *sn1 = malloc((size_t)snl);
        pthread_barrier_t bar;
        pthread_barrier_init(&bar, NULL, 2);

        sign_job_t j0, j1;
        memset(&j0, 0, sizeof j0);
        memset(&j1, 0, sizeof j1);
        j0.sk = sk0; j0.skl = skl; j0.sn = sn0; j0.snl = snl; j0.bar = &bar; j0.rc = -99;
        j1.sk = sk1; j1.skl = skl; j1.sn = sn1; j1.snl = snl; j1.bar = &bar; j1.rc = -99;
        snprintf((char *)j0.msg, sizeof j0.msg, "pair_%02d_A", trial); j0.msgl = strlen((char *)j0.msg);
        snprintf((char *)j1.msg, sizeof j1.msg, "pair_%02d_B", trial); j1.msgl = strlen((char *)j1.msg);

        pthread_t t0, t1;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 2 * 1024 * 1024);
        if (pthread_create(&t0, &attr, sign_worker, &j0) != 0) _exit(2);
        if (pthread_create(&t1, &attr, sign_worker, &j1) != 0) _exit(2);
        pthread_join(t0, NULL);
        pthread_join(t1, NULL);
        pthread_attr_destroy(&attr);
        pthread_barrier_destroy(&bar);

        int dangling = (uvw_drng != &drng_algorithm);
        int v0_own = verify_real(pk0, pkl, j0.sn, j0.snl, j0.msg, j0.msgl);
        int v1_own = verify_real(pk1, pkl, j1.sn, j1.snl, j1.msg, j1.msgl);
        int v0_cross = verify_real(pk1, pkl, j0.sn, j0.snl, j0.msg, j0.msgl);
        int v1_cross = verify_real(pk0, pkl, j1.sn, j1.snl, j1.msg, j1.msgl);

        printf("PAIR trial=%d rc0=%d rc1=%d v0=%d v1=%d cross=%d dangling=%d\n",
               trial, j0.rc, j1.rc, v0_own, v1_own, v0_cross + v1_cross, dangling);
        fflush(stdout);

        if (do_evict && dangling) {
            alarm(8);
            evict_stack_cache();
            unsigned char *sn_after = malloc((size_t)snl);
            unsigned long long sl_after = snl;
            unsigned char msg_after[24] = "post_evict_sign";
            int rc_after = sig_sign(sk0, skl, msg_after, 15, sn_after, &sl_after);
            printf("POST_EVICT trial=%d survived rc=%d\n", trial, rc_after);
            fflush(stdout);
        }
        return 0;
    }

    return 2;
}
EOF

build_uvw() {
    dir=$1
    out=$2
    "$CC" -DUSE_API_PKC -O3 -march=native -mtune=native -w -std=gnu11 -pthread \
        -I"$dir" -I"$dir/fq_arithmetic" \
        -Wl,--wrap=get_random_number,--wrap=init_random_number,--wrap=uvw_verify \
        "$tmp/drv.c" \
        "$dir/SIG_AlgorithmInstance.c" "$dir/uvw.c" "$dir/gauss.c" \
        "$dir/auxfunc.c" "$dir/drng.c" \
        "$dir/fq_arithmetic/vf3.c" "$dir/fq_arithmetic/mf3.c" "$dir/fq_arithmetic/dp.c" \
        -lm -o "$tmp/$out" >"$tmp/cc_$out.log" 2>&1
}

build_uvw "$SRC" uvw_unmod & p1=$!
build_uvw "$tmp/fixed_uvw" uvw_fixed & p2=$!
rc1=0; wait "$p1" || rc1=$?
rc2=0; wait "$p2" || rc2=$?
[ "$rc1" = 0 ] && [ "$rc2" = 0 ] || {
    cat "$tmp"/cc_*.log 2>/dev/null || true
    bad "UVW-128 build failed (rc=$rc1/$rc2)"
}

# Generate 2 deterministic key pairs in parallel (seeds 6 and 5 succeed on 1st try)
"$tmp/uvw_unmod" gen "$tmp" 0 6 >"$tmp/gen0.out" 2>/dev/null & pg0=$!
"$tmp/uvw_unmod" gen "$tmp" 1 5 >"$tmp/gen1.out" 2>/dev/null & pg1=$!
rcg0=0; wait "$pg0" || rcg0=$?
rcg1=0; wait "$pg1" || rcg1=$?
[ "$rcg0" = 0 ] && [ "$rcg1" = 0 ] || bad "UVW-128 keygen failed"
cat "$tmp/gen0.out" "$tmp/gen1.out"

# Launch all four stages in parallel (15 threads total, avoids cache thrashing):
#   (1) 1 single-thread control (key0)
#   (2)+(3) 5 concurrent sig_sign pairs (with stack-cache eviction SIGSEGV check)
#   (4) 2 fixed _Thread_local concurrent sig_sign pairs
(
    rc=0
    "$tmp/uvw_unmod" single "$tmp" 0 >"$tmp/s_0.out" 2>/dev/null || rc=$?
    printf '%d\n' "$rc" >"$tmp/s_0.rc"
) &

for t in 0 1 2 3 4; do
    (
        rc=0
        "$tmp/uvw_unmod" pair "$tmp" "$t" 1 15 >"$tmp/r_$t.out" 2>/dev/null || rc=$?
        printf '%d\n' "$rc" >"$tmp/r_$t.rc"
    ) &
done

for t in 0 1; do
    (
        rc=0
        "$tmp/uvw_fixed" pair "$tmp" "$t" 0 30 >"$tmp/f_$t.out" 2>/dev/null || rc=$?
        printf '%d\n' "$rc" >"$tmp/f_$t.rc"
    ) &
done
wait

# Verify (1) Single-thread control
rc=$(cat "$tmp/s_0.rc")
line=$(cat "$tmp/s_0.out")
printf 'control (single-thread): %s\n' "$line"
[ "$rc" = 0 ] || bad "single-thread control failed (rc=$rc: $line)"

# Verify (2) & (3) Concurrent sig_sign pairs + post-eviction SIGSEGV
total_pairs=5
tally_raced() {
    comp_pairs=0
    timeout_pairs=0
    rc0_sigs=0
    invalid_sigs=0
    valid_raced=0
    cross_accepts=0
    dangling_pairs=0
    segv_hits=0
    survived_after_evict=0
    i=0
    while [ "$i" -lt "$total_pairs" ]; do
        rc=$(cat "$tmp/r_$i.rc")
        pair_line=$(grep '^PAIR ' "$tmp/r_$i.out" || true)
        if [ -z "$pair_line" ]; then
            if [ "$rc" = 142 ]; then
                timeout_pairs=$((timeout_pairs + 1))
            else
                bad "raced pair $i exited rc=$rc without PAIR output"
            fi
            i=$((i + 1))
            continue
        fi
        comp_pairs=$((comp_pairs + 1))
        r0=$(printf '%s\n' "$pair_line" | sed -n 's/.*rc0=\([-0-9]*\).*/\1/p')
        r1=$(printf '%s\n' "$pair_line" | sed -n 's/.*rc1=\([-0-9]*\).*/\1/p')
        v0=$(printf '%s\n' "$pair_line" | sed -n 's/.*v0=\([0-9]*\).*/\1/p')
        v1=$(printf '%s\n' "$pair_line" | sed -n 's/.*v1=\([0-9]*\).*/\1/p')
        cr=$(printf '%s\n' "$pair_line" | sed -n 's/.*cross=\([0-9]*\).*/\1/p')
        dg=$(printf '%s\n' "$pair_line" | sed -n 's/.*dangling=\([0-9]*\).*/\1/p')
        [ "$r0" = 0 ] && rc0_sigs=$((rc0_sigs + 1))
        [ "$r1" = 0 ] && rc0_sigs=$((rc0_sigs + 1))
        if [ "$v0" = 0 ]; then invalid_sigs=$((invalid_sigs + 1)); else valid_raced=$((valid_raced + 1)); fi
        if [ "$v1" = 0 ]; then invalid_sigs=$((invalid_sigs + 1)); else valid_raced=$((valid_raced + 1)); fi
        cross_accepts=$((cross_accepts + cr))
        if [ "$dg" = 1 ]; then
            dangling_pairs=$((dangling_pairs + 1))
            if [ "$rc" = 139 ]; then
                segv_hits=$((segv_hits + 1))
            elif grep -q '^POST_EVICT ' "$tmp/r_$i.out"; then
                survived_after_evict=$((survived_after_evict + 1))
            fi
        fi
        i=$((i + 1))
    done
}

tally_raced
if [ "$segv_hits" = 0 ] || [ "$comp_pairs" -lt 2 ]; then
    for t in 5 6 7 8; do
        (
            rc=0
            "$tmp/uvw_unmod" pair "$tmp" "$t" 1 15 >"$tmp/r_$t.out" 2>/dev/null || rc=$?
            printf '%d\n' "$rc" >"$tmp/r_$t.rc"
        ) &
    done
    wait
    total_pairs=9
    tally_raced
fi

printf 'concurrent sig_sign (%d pairs): completed=%d/%d spin_timeout=%d/%d rc0_sigs=%d/%d invalid_uvw_verify=%d/%d cross_accepts=%d dangling_pairs=%d/%d post_evict_sigsegv=%d/%d\n' \
    "$total_pairs" "$comp_pairs" "$total_pairs" "$timeout_pairs" "$total_pairs" \
    "$rc0_sigs" "$((comp_pairs * 2))" "$invalid_sigs" "$((comp_pairs * 2))" \
    "$cross_accepts" "$dangling_pairs" "$comp_pairs" "$segv_hits" "$dangling_pairs"

[ "$comp_pairs" -ge 2 ] || bad "too few raced pairs completed ($comp_pairs/$total_pairs)"
[ "$invalid_sigs" -gt 0 ] || bad "expected invalid uvw_verify hits under concurrent sig_sign, got 0"
[ "$cross_accepts" = 0 ] || bad "unexpected cross-key accept ($cross_accepts)"
[ "$dangling_pairs" -gt 0 ] || bad "no raced pair left uvw_drng dangling"
[ "$segv_hits" -gt 0 ] || bad "dangling uvw_drng did not trigger SIGSEGV after stack-cache eviction (segv=$segv_hits dangling=$dangling_pairs survived=$survived_after_evict)"

# Verify (4) Fixed _Thread_local control (2 concurrent pairs = 4 signatures)
fix_valid=0
fix_cross=0
fix_dangling=0
for t in 0 1; do
    rc=$(cat "$tmp/f_$t.rc")
    pair_line=$(grep '^PAIR ' "$tmp/f_$t.out" || true)
    [ "$rc" = 0 ] && [ -n "$pair_line" ] || bad "fixed pair $t failed (rc=$rc)"
    r0=$(printf '%s\n' "$pair_line" | sed -n 's/.*rc0=\([-0-9]*\).*/\1/p')
    r1=$(printf '%s\n' "$pair_line" | sed -n 's/.*rc1=\([-0-9]*\).*/\1/p')
    v0=$(printf '%s\n' "$pair_line" | sed -n 's/.*v0=\([0-9]*\).*/\1/p')
    v1=$(printf '%s\n' "$pair_line" | sed -n 's/.*v1=\([0-9]*\).*/\1/p')
    cr=$(printf '%s\n' "$pair_line" | sed -n 's/.*cross=\([0-9]*\).*/\1/p')
    dg=$(printf '%s\n' "$pair_line" | sed -n 's/.*dangling=\([0-9]*\).*/\1/p')
    [ "$r0" = 0 ] && [ "$r1" = 0 ] || bad "fixed pair $t returned non-zero sig_sign ($r0/$r1)"
    fix_valid=$((fix_valid + v0 + v1))
    fix_cross=$((fix_cross + cr))
    fix_dangling=$((fix_dangling + dg))
done

printf 'fixed (_Thread_local uvw_drng, 2 concurrent pairs): valid_uvw_verify=%d/4 cross_accepts=%d dangling=%d/2\n' \
    "$fix_valid" "$fix_cross" "$fix_dangling"
[ "$fix_valid" = 4 ] && [ "$fix_cross" = 0 ] && [ "$fix_dangling" = 0 ] ||
    bad "_Thread_local fixed control failed (valid=$fix_valid/4 cross=$fix_cross dangling=$fix_dangling)"

printf 'ATTACK %s UVW-128 CONFIRMED: concurrent sig_sign returns rc=0 with invalid signatures (%d/%d fail uvw_verify, 0 cross-key accepts), leaves uvw_drng dangling (%d/%d pairs), and crashes a subsequent single-threaded sig_sign with SIGSEGV (%d/%d dangling runs); single-thread and _Thread_local controls pass 100%%\n' \
    "$ID" "$invalid_sigs" "$((comp_pairs * 2))" "$dangling_pairs" "$comp_pairs" "$segv_hits" "$dangling_pairs"
exit 0
