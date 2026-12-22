#!/usr/bin/env sh
# kem-31-9: Unsynchronized global kernel-point array K[83] in QIMEN-PIKE
# (src/ec/ref/ecx/kps.c:6, src/ec/ref/include/isog.h:18) is shared across
# threads during concurrent kem_keygen, kem_enc, and kem_dec calls.
#
# Checks:
#   1. Source audit in both Implementations/Implementations (Reference) and
#      Implementations/Optimized_Implementation across NGCC-1, NGCC-2, NGCC-3
#      (K[83] in kps.c/isog.h, callers in xisog.c/xeval.c/isog_chains.c/
#      pike_compressed.c, plus secondary static spint R=0 in modarith_p*.c).
#   2. Unsanitized NGCC-1 Reference builds (-O2 default, -O2 -DNDEBUG, and a
#      _Thread_local K[83] + _Thread_local R control at -O2 with asserts on),
#      all with mutex-serialised get_random_number (-Wl,--wrap=get_random_number).
#   3. Single-threaded controls (valid decapsulation succeeds, invalid rejected).
#   4. Default assert build: 5 concurrent kem_dec subprocesses abort with
#      SIGABRT (rc=134) at test_point_order_twof (biextension.c:1448).
#   5. -DNDEBUG build: concurrent kem_dec (2 valid + 1 invalid thread) fails
#      valid decapsulations with rc=-1, with 0 wrong ss, 0 invalid accepts,
#      and 0 cross-thread secret leaks.
#   6. Fixed _Thread_local control (asserts on): 100% valid ok, 0 invalid
#      accepts, 0 crashes.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-31-9
CC=${CC:-gcc}

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }

REF="$ROOT/kem-31/Implementations/Implementations"
OPT="$ROOT/kem-31/Implementations/Optimized_Implementation"
[ -d "$REF" ] && [ -d "$OPT" ] || bad "QIMEN-PIKE implementation trees not found under $ROOT/kem-31"

# 1. Source audit across Reference and Optimized trees (NGCC-1/2/3)
cmp -s "$REF/src/ec/ref/ecx/kps.c" "$OPT/src/ec/ref/ecx/kps.c" ||
    bad "kps.c differs between Reference and Optimized"
cmp -s "$REF/src/ec/ref/include/isog.h" "$OPT/src/ec/ref/include/isog.h" ||
    bad "isog.h differs between Reference and Optimized"

for tree in "$REF" "$OPT"; do
    tr -d '\r' <"$tree/src/ec/ref/ecx/kps.c" | sed -n '6p' | grep -Fq 'ec_point_t K[83];' ||
        bad "$tree: kps.c:6 missing global ec_point_t K[83];"
    tr -d '\r' <"$tree/src/ec/ref/include/isog.h" | sed -n '18p' | grep -Fq 'extern ec_point_t K[83];' ||
        bad "$tree: isog.h:18 missing extern ec_point_t K[83];"
    grep -Fq 'K[j].x' "$tree/src/ec/ref/ecx/xisog.c" ||
        bad "$tree: xisog.c missing K[j] read"
    grep -Fq 'K[j].z' "$tree/src/ec/ref/ecx/xeval.c" ||
        bad "$tree: xeval.c missing K[j] read"
    grep -Fq 'ec_eval_odd_substep(' "$tree/src/ec/ref/ecx/isog_chains.c" ||
        bad "$tree: isog_chains.c missing ec_eval_odd_substep"
    for ln in 197 612 761; do
        tr -d '\r' <"$tree/src/pike/ref/pikex_compressed/pike_compressed.c" | sed -n "${ln}p" |
            grep -Fq 'ec_eval_odd(' || bad "$tree: pike_compressed.c:$ln missing ec_eval_odd"
    done
    # Secondary static spint R=0 in modcmv/modcsw across all three primes
    for spec in "NGCC_1/modarith_p479.c:502:519" "NGCC_2/modarith_p765.c:635:652" "NGCC_3/modarith_p1534.c:1004:1021"; do
        f=${spec%%:*}
        rest=${spec#*:}
        l1=${rest%%:*}
        l2=${rest#*:}
        tr -d '\r' <"$tree/src/gf/ref/$f" | sed -n "${l1}p" | grep -Fq 'static spint R=0;' ||
            bad "$tree: $f:$l1 missing static spint R=0"
        tr -d '\r' <"$tree/src/gf/ref/$f" | sed -n "${l2}p" | grep -Fq 'static spint R=0;' ||
            bad "$tree: $f:$l2 missing static spint R=0"
    done
done
printf 'source: Reference and Optimized share byte-identical global ec_point_t K[83] (kps.c:6, isog.h:18) reached from keygen/enc/dec via ec_eval_odd (pike_compressed.c:197,612,761), plus static spint R=0 in modarith_p{479,765,1534}.c\n'

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem31-kps-race.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# Check GMP and pthread availability
cat <<'EOF' >"$tmp/probe.c"
#include <gmp.h>
#include <pthread.h>
int main(void) { mpz_t a; mpz_init(a); mpz_clear(a); return 0; }
EOF
"$CC" -pthread "$tmp/probe.c" -lgmp -o "$tmp/probe" >/dev/null 2>&1 || {
    printf 'SKIP %s: GMP or pthread unavailable (source checks passed)\n' "$ID"
    exit 77
}

# Prepare _Thread_local fixed copy of Reference tree in $tmp
cp -R "$REF/src" "$tmp/fixed_src"
cp -R "$REF/include" "$tmp/fixed_include"
sed -i 's/^ec_point_t K\[83\];/_Thread_local ec_point_t K[83];/' "$tmp/fixed_src/ec/ref/ecx/kps.c"
sed -i 's/^extern ec_point_t K\[83\];/extern _Thread_local ec_point_t K[83];/' "$tmp/fixed_src/ec/ref/include/isog.h"
sed -i 's/static spint R=0;/static _Thread_local spint R=0;/' "$tmp/fixed_src/gf/ref/NGCC_1/modarith_p479.c"

grep -Fq '_Thread_local ec_point_t K[83];' "$tmp/fixed_src/ec/ref/ecx/kps.c" ||
    bad "failed to patch fixed kps.c"
grep -Fq 'extern _Thread_local ec_point_t K[83];' "$tmp/fixed_src/ec/ref/include/isog.h" ||
    bad "failed to patch fixed isog.h"
[ "$(grep -c 'static _Thread_local spint R=0;' "$tmp/fixed_src/gf/ref/NGCC_1/modarith_p479.c")" = 2 ] ||
    bad "failed to patch fixed modarith_p479.c"

# Write C test driver
cat <<'EOF' >"$tmp/drv.c"
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static pthread_mutex_t g_drng_mu = PTHREAD_MUTEX_INITIALIZER;
int __real_get_random_number(DRNG_ctx *drng, unsigned char *buf, unsigned long long bits);
int __wrap_get_random_number(DRNG_ctx *drng, unsigned char *buf, unsigned long long bits)
{
    pthread_mutex_lock(&g_drng_mu);
    int rc = __real_get_random_number(drng, buf, bits);
    pthread_mutex_unlock(&g_drng_mu);
    return rc;
}

static void write_bin(const char *path, const unsigned char *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(buf, 1, len, f) != len) {
        fprintf(stderr, "write failed: %s\n", path);
        exit(2);
    }
    fclose(f);
}

static void read_bin(const char *path, unsigned char *buf, size_t len)
{
    FILE *f = fopen(path, "rb");
    if (!f || fread(buf, 1, len, f) != len) {
        fprintf(stderr, "read failed: %s\n", path);
        exit(2);
    }
    fclose(f);
}

typedef struct {
    unsigned char *sk;
    unsigned char *ct;
    unsigned char *exp_ss;
    unsigned char *other_ss0;
    unsigned char *other_ss1;
    unsigned long long skl;
    unsigned long long ctl;
    unsigned long long ssl;
    int is_valid;
    int iters;
    pthread_barrier_t *bar;
    int ok_cnt;
    int fail_cnt;
    int wrong_ss_cnt;
    int bad_accept_cnt;
    int cross_leak_cnt;
} dec_arg_t;

static void *dec_worker(void *vp)
{
    dec_arg_t *a = (dec_arg_t *)vp;
    unsigned char *ss = malloc((size_t)a->ssl);
    if (!ss) exit(2);

    for (int i = 0; i < a->iters; i++) {
        pthread_barrier_wait(a->bar);
        unsigned long long ssl = a->ssl;
        memset(ss, 0xCC, (size_t)a->ssl);
        int rc = kem_dec(a->sk, a->skl, a->ct, a->ctl, ss, &ssl);
        if (a->is_valid) {
            if (rc == 0) {
                if (memcmp(ss, a->exp_ss, (size_t)a->ssl) == 0) {
                    a->ok_cnt++;
                } else {
                    a->wrong_ss_cnt++;
                }
            } else {
                a->fail_cnt++;
            }
            if (memcmp(ss, a->other_ss0, (size_t)a->ssl) == 0) {
                a->cross_leak_cnt++;
            }
        } else {
            if (rc == 0) {
                a->bad_accept_cnt++;
            } else {
                a->fail_cnt++;
            }
            if (memcmp(ss, a->other_ss0, (size_t)a->ssl) == 0 ||
                memcmp(ss, a->other_ss1, (size_t)a->ssl) == 0) {
                a->cross_leak_cnt++;
            }
        }
    }
    free(ss);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *dir = argv[2];
    char path[512];

    unsigned long long pkl = kem_get_pk_len_bytes();
    unsigned long long skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes();
    unsigned long long ssl = kem_get_ss_len_bytes();

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x31 + i);
        if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;

        unsigned char *pk = malloc((size_t)pkl);
        unsigned char *sk = malloc((size_t)skl);
        unsigned char *ct = malloc((size_t)ctl);
        unsigned char *ss = malloc((size_t)ssl);
        unsigned char *ss_chk = malloc((size_t)ssl);
        for (int k = 0; k < 2; k++) {
            unsigned long long pl = pkl, sl = skl, cl = ctl, ssl1 = ssl, ssl2 = ssl;
            if (kem_keygen(pk, &pl, sk, &sl) != 0) return 2;
            if (kem_enc(pk, pl, ss, &ssl1, ct, &cl) != 0) return 2;
            if (kem_dec(sk, sl, ct, cl, ss_chk, &ssl2) != 0) return 2;
            if (memcmp(ss, ss_chk, (size_t)ssl) != 0) return 2;
            snprintf(path, sizeof path, "%s/sk%d.bin", dir, k); write_bin(path, sk, (size_t)skl);
            snprintf(path, sizeof path, "%s/ct%d.bin", dir, k); write_bin(path, ct, (size_t)ctl);
            snprintf(path, sizeof path, "%s/ss%d.bin", dir, k); write_bin(path, ss, (size_t)ssl);
            if (k == 0) {
                ct[ctl - 1] ^= 0x01;
                snprintf(path, sizeof path, "%s/ct_bad.bin", dir); write_bin(path, ct, (size_t)ctl);
            }
        }
        printf("GEN ok pkl=%llu skl=%llu ctl=%llu ssl=%llu\n", pkl, skl, ctl, ssl);
        return 0;
    }

    unsigned char *sk0 = malloc((size_t)skl), *sk1 = malloc((size_t)skl);
    unsigned char *ct0 = malloc((size_t)ctl), *ct1 = malloc((size_t)ctl), *ct_bad = malloc((size_t)ctl);
    unsigned char *ss0 = malloc((size_t)ssl), *ss1 = malloc((size_t)ssl);
    snprintf(path, sizeof path, "%s/sk0.bin", dir); read_bin(path, sk0, (size_t)skl);
    snprintf(path, sizeof path, "%s/sk1.bin", dir); read_bin(path, sk1, (size_t)skl);
    snprintf(path, sizeof path, "%s/ct0.bin", dir); read_bin(path, ct0, (size_t)ctl);
    snprintf(path, sizeof path, "%s/ct1.bin", dir); read_bin(path, ct1, (size_t)ctl);
    snprintf(path, sizeof path, "%s/ct_bad.bin", dir); read_bin(path, ct_bad, (size_t)ctl);
    snprintf(path, sizeof path, "%s/ss0.bin", dir); read_bin(path, ss0, (size_t)ssl);
    snprintf(path, sizeof path, "%s/ss1.bin", dir); read_bin(path, ss1, (size_t)ssl);

    if (strcmp(mode, "single") == 0) {
        unsigned char *out = malloc((size_t)ssl);
        int ok = 0, bad_rej = 0, bad_acc = 0, cross = 0;
        for (int rep = 0; rep < 2; rep++) {
            unsigned long long l = ssl;
            if (kem_dec(sk0, skl, ct0, ctl, out, &l) == 0 && memcmp(out, ss0, (size_t)ssl) == 0) ok++;
            if (kem_dec(sk1, skl, ct1, ctl, out, &l) == 0 && memcmp(out, ss1, (size_t)ssl) == 0) ok++;
            int r = kem_dec(sk0, skl, ct_bad, ctl, out, &l);
            if (r == 0) bad_acc++; else bad_rej++;
            if (memcmp(out, ss0, (size_t)ssl) == 0 || memcmp(out, ss1, (size_t)ssl) == 0) cross++;
        }
        printf("SINGLE valid_ok=%d/4 bad_reject=%d/2 bad_accept=%d cross_leak=%d\n",
               ok, bad_rej, bad_acc, cross);
        return (ok == 4 && bad_rej == 2 && bad_acc == 0 && cross == 0) ? 0 : 1;
    }

    if (strcmp(mode, "race2") == 0 || strcmp(mode, "race3") == 0) {
        int iters = (argc >= 4) ? atoi(argv[3]) : 10;
        int nthr = (strcmp(mode, "race3") == 0) ? 3 : 2;
        pthread_barrier_t bar;
        pthread_barrier_init(&bar, NULL, (unsigned)nthr);

        dec_arg_t args[3];
        memset(args, 0, sizeof args);
        args[0] = (dec_arg_t){ sk0, ct0, ss0, ss1, NULL, skl, ctl, ssl, 1, iters, &bar, 0, 0, 0, 0, 0 };
        args[1] = (dec_arg_t){ sk1, ct1, ss1, ss0, NULL, skl, ctl, ssl, 1, iters, &bar, 0, 0, 0, 0, 0 };
        args[2] = (dec_arg_t){ sk0, ct_bad, NULL, ss0, ss1, skl, ctl, ssl, 0, iters, &bar, 0, 0, 0, 0, 0 };

        pthread_t th[3];
        for (int t = 0; t < nthr; t++) {
            if (pthread_create(&th[t], NULL, dec_worker, &args[t]) != 0) return 2;
        }
        for (int t = 0; t < nthr; t++) {
            pthread_join(th[t], NULL);
        }
        pthread_barrier_destroy(&bar);

        int valid_ok = args[0].ok_cnt + args[1].ok_cnt;
        int valid_fail = args[0].fail_cnt + args[1].fail_cnt;
        int wrong_ss = args[0].wrong_ss_cnt + args[1].wrong_ss_cnt;
        int bad_rej = (nthr == 3) ? args[2].fail_cnt : 0;
        int bad_acc = (nthr == 3) ? args[2].bad_accept_cnt : 0;
        int cross = args[0].cross_leak_cnt + args[1].cross_leak_cnt + ((nthr == 3) ? args[2].cross_leak_cnt : 0);
        printf("RACE%d valid_total=%d valid_ok=%d dec_fail=%d wrong_ss=%d bad_total=%d bad_reject=%d bad_accept=%d cross_leak=%d\n",
               nthr, 2 * iters, valid_ok, valid_fail, wrong_ss,
               (nthr == 3) ? iters : 0, bad_rej, bad_acc, cross);
        return 0;
    }

    return 2;
}
EOF

PIKE_COMMON='src/ngcc/common/KEM_AlgorithmInstance.c src/ngcc/common/drng.c src/ngcc/common/auxfunc.c
    src/common/generic/aes_c.c src/common/generic/fips202.c src/common/generic/pike_hash.c
    src/common/generic/tools.c src/intbig/ref/generic/intbig.c
    src/quaternion/ref/generic/algebra.c src/quaternion/ref/generic/ideal.c
    src/quaternion/ref/generic/dim4.c src/quaternion/ref/generic/dim2.c
    src/quaternion/ref/generic/integers.c src/quaternion/ref/generic/lattice.c
    src/quaternion/ref/generic/finit.c src/quaternion/ref/generic/printer.c
    src/quaternion/ref/generic/lll.c src/quaternion/ref/generic/matkermod.c
    src/klpt/ref/klptx/tools.c src/gf/ref/gfx/fp2.c src/gf/ref/gfx/mp.c
    src/ec/ref/pike_ecx/ec.c src/ec/ref/ecx/kps.c src/ec/ref/ecx/xisog.c src/ec/ref/ecx/xeval.c
    src/ec/ref/ecx/isog_chains.c src/ec/ref/pike_ecx/basis.c src/ec/ref/ecx/biextension.c
    src/hd/ref/hdx/hd.c src/hd/ref/hdx/theta_structure.c src/hd/ref/hdx/theta_isogenies.c
    src/id2iso/ref/id2isox/id2iso.c src/pike/ref/pikex_compressed/pike_compressed.c
    src/gf/ref/NGCC_1/fp_p479.c
    src/precomp/ref/NGCC_1/gf_constants.c src/precomp/ref/NGCC_1/torsion_constants.c
    src/precomp/ref/NGCC_1/endomorphism_action.c src/precomp/ref/NGCC_1/klpt_constants.c
    src/precomp/ref/NGCC_1/quaternion_data.c'

build_pike() {
    src_root=$1
    inc_root=$2
    out=$3
    extra=$4
    s=""
    for f in $PIKE_COMMON; do
        s="$s $src_root/${f#src/}"
    done
    # shellcheck disable=SC2086
    "$CC" -O2 -w -std=gnu11 -pthread $extra \
        -DALGORITHM_INSTANCE="\"NGCC-1\"" -DNGCC_PIKE_LEVEL=1 -DOUTPUT_BLANK_TEST_VECTORS=0 \
        -DPIKE_XOF_BACKEND=2 -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX \
        -I"$src_root/ngcc/common" -I"$inc_root" -I"$src_root/common/generic/include" \
        -I"$src_root/intbig/ref/generic/include" -I"$src_root/quaternion/ref/generic/include" \
        -I"$src_root/precomp/ref/NGCC_1/include" -I"$src_root/klpt/ref/include" \
        -I"$src_root/gf/ref/include" -I"$src_root/ec/ref/include" \
        -I"$src_root/hd/ref/include" -I"$src_root/id2iso/ref/include" \
        -I"$src_root/pike/ref/include" -I"$src_root/pike/ref/pikex_compressed/include" \
        -Wl,--wrap=get_random_number \
        -o "$tmp/$out" "$tmp/drv.c" $s -lgmp >"$tmp/cc_$out.log" 2>&1
}

build_pike "$REF/src" "$REF/include" pike_assert "" & p1=$!
build_pike "$REF/src" "$REF/include" pike_ndebug "-DNDEBUG" & p2=$!
build_pike "$tmp/fixed_src" "$tmp/fixed_include" pike_fixed "" & p3=$!
rc1=0; wait "$p1" || rc1=$?
rc2=0; wait "$p2" || rc2=$?
rc3=0; wait "$p3" || rc3=$?
[ "$rc1" = 0 ] && [ "$rc2" = 0 ] && [ "$rc3" = 0 ] || {
    cat "$tmp"/cc_*.log 2>/dev/null || true
    bad "NGCC-1 build failed (rc=$rc1/$rc2/$rc3)"
}

# Generate deterministic fixtures once
"$tmp/pike_assert" gen "$tmp" >"$tmp/gen.out" || bad "fixture generation failed"
cat "$tmp/gen.out"

# (1) Single-thread controls
s_assert=$("$tmp/pike_assert" single "$tmp") || bad "single-thread control (assert) failed"
s_ndebug=$("$tmp/pike_ndebug" single "$tmp") || bad "single-thread control (-DNDEBUG) failed"
printf 'control (single-thread, assert): %s\n' "$s_assert"
printf 'control (single-thread, -DNDEBUG): %s\n' "$s_ndebug"

# (2) Default assert build: 5 concurrent kem_dec subprocesses -> SIGABRT (rc=134)
for i in 1 2 3 4 5; do
    (
        ulimit -c 0 2>/dev/null || true
        rc=0
        "$tmp/pike_assert" race2 "$tmp" 25 >"$tmp/ab_$i.out" 2>"$tmp/ab_$i.err" || rc=$?
        printf '%d\n' "$rc" >"$tmp/ab_$i.rc"
    ) &
done
wait

aborts=0
twof_hits=0
for i in 1 2 3 4 5; do
    rc=$(cat "$tmp/ab_$i.rc")
    if [ "$rc" = 134 ]; then
        aborts=$((aborts + 1))
    fi
    if grep -Fq 'test_point_order_twof' "$tmp/ab_$i.err"; then
        twof_hits=$((twof_hits + 1))
    fi
done
printf 'default assert build (5 concurrent kem_dec runs): sigabrt=%d/5 test_point_order_twof=%d/5\n' "$aborts" "$twof_hits"
[ "$aborts" -ge 3 ] && [ "$twof_hits" -ge 1 ] || {
    for i in 1 2 3 4 5; do
        printf '  run %d rc=%s err=%s\n' "$i" "$(cat "$tmp/ab_$i.rc")" "$(tr '\n' ' ' <"$tmp/ab_$i.err")"
    done
    bad "expected SIGABRT at test_point_order_twof, got sigabrt=$aborts/5 twof=$twof_hits/5"
}

# (3) -DNDEBUG build & (4) Fixed _Thread_local control (run in parallel)
(
    rc=0
    "$tmp/pike_ndebug" race3 "$tmp" 15 >"$tmp/nd.out" 2>"$tmp/nd.err" || rc=$?
    printf '%d\n' "$rc" >"$tmp/nd.rc"
) &
p_nd=$!
(
    rc=0
    "$tmp/pike_fixed" race3 "$tmp" 15 >"$tmp/fx.out" 2>"$tmp/fx.err" || rc=$?
    printf '%d\n' "$rc" >"$tmp/fx.rc"
) &
p_fx=$!
wait "$p_nd" "$p_fx"

[ "$(cat "$tmp/nd.rc")" = 0 ] || bad "-DNDEBUG concurrent kem_dec crashed (rc=$(cat "$tmp/nd.rc"))"
nd_out=$(cat "$tmp/nd.out")
printf 'ndebug concurrent kem_dec: %s\n' "$nd_out"
nd_fail=$(printf '%s\n' "$nd_out" | sed -n 's/.*dec_fail=\([0-9]*\).*/\1/p')
nd_wrong=$(printf '%s\n' "$nd_out" | sed -n 's/.*wrong_ss=\([0-9]*\).*/\1/p')
nd_bacc=$(printf '%s\n' "$nd_out" | sed -n 's/.*bad_accept=\([0-9]*\).*/\1/p')
nd_cross=$(printf '%s\n' "$nd_out" | sed -n 's/.*cross_leak=\([0-9]*\).*/\1/p')
[ -n "$nd_fail" ] && [ "$nd_fail" -gt 0 ] || bad "-DNDEBUG build saw 0 decapsulation failures"
[ "$nd_wrong" = 0 ] || bad "-DNDEBUG build returned wrong shared secret ($nd_wrong)"
[ "$nd_bacc" = 0 ] || bad "-DNDEBUG build accepted invalid ciphertext ($nd_bacc)"
[ "$nd_cross" = 0 ] || bad "-DNDEBUG build leaked secret across threads ($nd_cross)"

[ "$(cat "$tmp/fx.rc")" = 0 ] || {
    cat "$tmp/fx.err" 2>/dev/null || true
    bad "_Thread_local fixed control crashed/aborted (rc=$(cat "$tmp/fx.rc"))"
}
fx_out=$(cat "$tmp/fx.out")
printf 'fixed (_Thread_local K[83] + R, asserts on): %s\n' "$fx_out"
case "$fx_out" in
    *"valid_total=30 valid_ok=30 dec_fail=0 wrong_ss=0 bad_total=15 bad_reject=15 bad_accept=0 cross_leak=0"*) ;;
    *) bad "_Thread_local fixed control did not achieve 100% pass: $fx_out" ;;
esac

printf 'ATTACK %s QIMEN-PIKE NGCC-1 CONFIRMED: concurrent kem_dec aborts with SIGABRT (%d/5 at test_point_order_twof) in default builds and fails valid decapsulations (dec_fail=%s/30, wrong_ss=0, bad_accept=0, cross_leak=0) under -DNDEBUG; single-thread and _Thread_local controls pass 100%%\n' \
    "$ID" "$aborts" "$nd_fail"
exit 0
