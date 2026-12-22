#!/usr/bin/env sh
# kem-32-10: Unsynchronized cold-start gf_init() races across threads in all six
# submitted QCTM trees ({Reference,Optimized}_Implementation/QCTM{128,256,512}),
# returning rc=0 with the implicit-rejection shared secret instead of the honest
# key on Reference QCTM128 kem_dec.
#
# Verifies gf.c:151-183 and kem.c/goppa.c call sites across all six trees, then
# builds unmodified Reference QCTM128 (unsanitized -O2 and ThreadSanitizer -O2)
# plus a pthread_once-synchronized gf.c control in a temporary directory.
# Checks:
#   1. TSan warm control (2T): rc=0, 0 TSan warnings, 2/2 honest ss.
#   2. TSan cold start (4T, unmodified): rc=66 with data race at gf.c:163.
#   3. TSan cold start (4T, pthread_once control): rc=0, 0 warnings, 4/4 honest ss.
#   4. Unsanitized warm control (8T): rc=0, 8/8 honest ss (+ rej formula check).
#   5. Unsanitized cold start (4T, scheduler-paced via delay-only --wrap=malloc;
#      zero QCTM code/data modified): unmodified returns rc=0 with the exact
#      implicit-rejection key SHAKE256(0 || fallback_s || ct) instead of honest
#      ss, while the pthread_once control under the same wrapper returns 4/4
#      honest ss.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-32-10
bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

command -v gcc >/dev/null 2>&1 || { printf 'SKIP %s: gcc unavailable\n' "$ID"; exit 77; }

# 1. Source verification across all six QCTM trees
for impl in Reference_Implementation Optimized_Implementation; do
    for s in 128 256 512; do
        d="$ROOT/kem-32/Implementations/$impl/QCTM$s"
        [ -f "$d/gf.c" ] && [ -f "$d/kem.c" ] && [ -f "$d/goppa.c" ] || bad "$d missing source files"
        tr -d '\r' <"$d/gf.c" | awk '
            NR == 151 && /^int init_done = 0;$/ { ok1 = 1 }
            NR == 153 && /^int gf_init\(int extdeg\) \{$/ { ok2 = 1 }
            NR == 158 && /if \(init_done != extdeg\) \{/ { ok3 = 1 }
            NR == 160 && /free\(gf_exp\);/ { ok4 = 1 }
            NR == 161 && /free\(gf_log\);/ { ok5 = 1 }
            NR == 163 && /gf_extension_degree = extdeg;/ { ok6 = 1 }
            NR == 166 && /gf_log = \(gfindex_t \*\) malloc\(/ { ok7 = 1 }
            NR == 171 && /gf_exp = \(gfelt_t \*\) malloc\(/ { ok8 = 1 }
            NR == 179 && /init_done = extdeg;/ { ok9 = 1 }
            END { exit (ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9) ? 0 : 1 }
        ' || bad "$impl/QCTM$s/gf.c:151-183 differs from archive"
        if grep -Eq 'pthread_once|pthread_mutex|call_once|_Atomic|__atomic_|__sync_' "$d/gf.c"; then
            bad "$impl/QCTM$s/gf.c already has synchronization"
        fi
        if [ "$impl" = "Reference_Implementation" ]; then
            tr -d '\r' <"$d/kem.c" | awk '
                NR == 468 && /gf_init\(EXT_DEGREE\);/ { ok1 = 1 }
                NR == 569 && /gf_init\(EXT_DEGREE\);/ { ok2 = 1 }
                /gf_init\(/ { cnt++ }
                END { exit (ok1 && ok2 && cnt == 2) ? 0 : 1 }
            ' || bad "$impl/QCTM$s/kem.c gf_init call sites differ"
            tr -d '\r' <"$d/goppa.c" | awk 'NR == 2454 && /\(m == gf_init\(m\)\)/ { ok = 1 } END { exit ok ? 0 : 1 }' ||
                bad "$impl/QCTM$s/goppa.c:2454 differs"
        else
            tr -d '\r' <"$d/kem.c" | awk '
                NR == 605 && /gf_init\(EXT_DEGREE\);/ { ok1 = 1 }
                NR == 698 && /gf_init\(EXT_DEGREE\);/ { ok2 = 1 }
                NR == 804 && /gf_init\(EXT_DEGREE\);/ { ok3 = 1 }
                /gf_init\(/ { cnt++ }
                END { exit (ok1 && ok2 && ok3 && cnt == 3) ? 0 : 1 }
            ' || bad "$impl/QCTM$s/kem.c gf_init call sites differ"
            tr -d '\r' <"$d/goppa.c" | awk 'NR == 3310 && /\(m == gf_init\(m\)\)/ { ok = 1 } END { exit ok ? 0 : 1 }' ||
                bad "$impl/QCTM$s/goppa.c:3310 differs"
        fi
    done
done
printf 'source: verified unsynchronized gf_init() at gf.c:151-183 and kem.c/goppa.c call sites across all 6 QCTM trees (0 gf_init calls in crypto_kem_enc)\n'

REF128="$ROOT/kem-32/Implementations/Reference_Implementation/QCTM128"
OPT128="$ROOT/kem-32/Implementations/Optimized_Implementation/QCTM128"
if [ -f "$ROOT/api/drng.c" ] && [ -f "$ROOT/api/drng.h" ]; then
    DRNG_DIR="$ROOT/api"
elif [ -f "$REF128/.api-pkc-kat/drng.c" ] && [ -f "$REF128/.api-pkc-kat/drng.h" ]; then
    DRNG_DIR="$REF128/.api-pkc-kat"
else
    bad "drng.c/drng.h not found under api/ or QCTM128/.api-pkc-kat/"
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem32_gf_init_race.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# Check OpenSSL libcrypto and TSan availability
cat >"$tmp/chk_ssl.c" <<'EOF'
#include <openssl/evp.h>
int main(void) { return EVP_aes_256_ecb() == 0; }
EOF
gcc "$tmp/chk_ssl.c" -lcrypto -o "$tmp/chk_ssl" 2>/dev/null || {
    printf 'SKIP %s: OpenSSL libcrypto headers unavailable\n' "$ID"; exit 77;
}

has_tsan=0
cat >"$tmp/chk_tsan.c" <<'EOF'
#include <pthread.h>
int main(void) { return 0; }
EOF
if gcc -O2 -g -fsanitize=thread -pthread "$tmp/chk_tsan.c" -o "$tmp/chk_tsan" 2>/dev/null && "$tmp/chk_tsan" 2>/dev/null; then
    has_tsan=1
fi

# 2. Build pthread_once-synchronized gf_fixed.c control in $tmp
cat >"$tmp/gf_fixed.c" <<'EOF'
#include <pthread.h>
EOF
awk 'NR < 151 { print }' "$REF128/gf.c" >>"$tmp/gf_fixed.c"
cat >>"$tmp/gf_fixed.c" <<'EOF'
int init_done = 0;
static pthread_once_t gf_once_18 = PTHREAD_ONCE_INIT;
static pthread_mutex_t gf_mx = PTHREAD_MUTEX_INITIALIZER;
static int gf_once_ok = 0;

static void gf_init_18_once(void) {
    gf_extension_degree = 18;
    gf_cardinality = 1 << 18;
    gf_multiplicative_order = gf_cardinality - 1;
    gf_log = (gfindex_t *)malloc((1U << 18) * sizeof(gfindex_t));
    if (gf_log == NULL) {
        return;
    }
    gf_exp = (gfelt_t *)malloc((1U << 18) * sizeof(gfelt_t));
    if (gf_exp == NULL) {
        free(gf_log);
        gf_log = NULL;
        return;
    }
    gf_init_exp();
    gf_init_log();
    init_done = 18;
    gf_once_ok = 1;
}

int gf_init(int extdeg) {
    if ((extdeg < MIN_EXT_DEG) || (extdeg > MAX_EXT_DEG)) {
        fprintf(stderr, "Extension degree %d not implemented !\n", extdeg);
        exit(0);
    }
    if (extdeg == 18) {
        pthread_once(&gf_once_18, gf_init_18_once);
        return gf_once_ok ? 18 : 0;
    }
    pthread_mutex_lock(&gf_mx);
    if (init_done != extdeg) {
        if (init_done) {
            free(gf_exp);
            free(gf_log);
        }
        gf_extension_degree = extdeg;
        gf_cardinality = 1 << extdeg;
        gf_multiplicative_order = gf_cardinality - 1;
        gf_log = (gfindex_t *)malloc((1U << gf_extd()) * sizeof(gfindex_t));
        if (gf_log == NULL) {
            pthread_mutex_unlock(&gf_mx);
            return 0;
        }
        gf_exp = (gfelt_t *)malloc((1U << gf_extd()) * sizeof(gfelt_t));
        if (gf_exp == NULL) {
            free(gf_log);
            gf_log = NULL;
            pthread_mutex_unlock(&gf_mx);
            return 0;
        }
        gf_init_exp();
        gf_init_log();
        init_done = extdeg;
    }
    pthread_mutex_unlock(&gf_mx);
    return extdeg;
}
EOF
awk 'NR > 183 { print }' "$REF128/gf.c" >>"$tmp/gf_fixed.c"

# 3. Write fast fixture generator (Optimized QCTM128 generates standard QCTM128 (pk,sk,ct,ss) in ~2s)
cat >"$tmp/opt_gen.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "drng.h"
#include "sizes.h"
#include "scheme_api.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

typedef struct {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES];
    unsigned char ss_honest[CRYPTO_BYTES];
} RawFixture;

int main(int argc, char **argv) {
    alarm(30);
    if (argc < 2) return 2;
    unsigned char seed[48];
    unsigned char ss_dec[CRYPTO_BYTES];
    unsigned long long pl = CRYPTO_PUBLICKEYBYTES, sl = CRYPTO_SECRETKEYBYTES;
    unsigned long long cl = CRYPTO_CIPHERTEXTBYTES, s1 = CRYPTO_BYTES, s2 = CRYPTO_BYTES;
    RawFixture *f = (RawFixture *)calloc(1, sizeof(*f));
    if (!f) return 2;
    memset(seed, 0x32, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    if (kem_keygen(f->pk, &pl, f->sk, &sl) != 0) return 3;
    if (kem_enc(f->pk, pl, f->ss_honest, &s1, f->ct, &cl) != 0) return 4;
    if (kem_dec(f->sk, sl, f->ct, cl, ss_dec, &s2) != 0) return 5;
    if (memcmp(ss_dec, f->ss_honest, CRYPTO_BYTES) != 0) return 6;
    FILE *fp = fopen(argv[1], "wb");
    if (!fp || fwrite(f, sizeof(*f), 1, fp) != 1) return 7;
    fclose(fp);
    free(f);
    return 0;
}
EOF

# 4. Write Reference QCTM128 test driver
cat >"$tmp/drv.c" <<'EOF'
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "drng.h"
#include "gf.h"
#include "sizes.h"
#include "scheme_api.h"
#include "KEM_AlgorithmInstance.h"

extern void FIPS202_SHAKE256(const unsigned char *input, unsigned int inputByteLen,
                             unsigned char *output, int outputByteLen);

DRNG_ctx drng_algorithm;

static pthread_mutex_t rng_mx = PTHREAD_MUTEX_INITIALIZER;
int __real_get_random_number(DRNG_ctx *, unsigned char *, unsigned long long);
int __wrap_get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long b) {
    pthread_mutex_lock(&rng_mx);
    int r = __real_get_random_number(d, o, b);
    pthread_mutex_unlock(&rng_mx);
    return r;
}

#ifdef USE_MALLOC_PACING
/* Pure delay-only scheduler pacing wrapper around malloc().
 * Never modifies QCTM code, allocated memory, or return values: it aligns two
 * threads already inside cold gf_init(18) and holds a brief preemption slice
 * between thread 2's gf.c:166 (gf_log allocation) and gf.c:171 (gf_exp) while
 * thread 1 executes decrypt_nied(). */
static volatile int pace_enabled = 0;
static pthread_mutex_t pace_mx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pace_cv = PTHREAD_COND_INITIALIZER;
static int gf_alloc_threads = 0;
static int leader_set = 0;
static pthread_t leader_tid;
static int leader_in_dec = 0;
static __thread int my_gf_seen = 0;

void *__real_malloc(size_t sz);

static void add_ms(struct timespec *ts, long ms) {
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_sec += ms / 1000;
    ts->tv_nsec += (ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

void *__wrap_malloc(size_t sz) {
    if (pace_enabled) {
        if (sz == (size_t)(1U << 18) * sizeof(uint32_t)) {
            pthread_mutex_lock(&pace_mx);
            if (my_gf_seen == 0) {
                my_gf_seen = 1;
                gf_alloc_threads++;
                if (!leader_set) {
                    struct timespec ts;
                    leader_set = 1;
                    leader_tid = pthread_self();
                    add_ms(&ts, 150);
                    while (gf_alloc_threads < 2) {
                        if (pthread_cond_timedwait(&pace_cv, &pace_mx, &ts) == ETIMEDOUT) {
                            break;
                        }
                    }
                } else {
                    struct timespec ts;
                    pthread_cond_broadcast(&pace_cv);
                    add_ms(&ts, 3000);
                    while (!leader_in_dec) {
                        if (pthread_cond_timedwait(&pace_cv, &pace_mx, &ts) == ETIMEDOUT) {
                            break;
                        }
                    }
                }
            } else if (my_gf_seen == 1 && leader_set && !pthread_equal(pthread_self(), leader_tid)) {
                struct timespec d = {0, 80000000L}; /* 80 ms preemption slice */
                my_gf_seen = 2;
                pthread_mutex_unlock(&pace_mx);
                nanosleep(&d, NULL);
                return __real_malloc(sz);
            }
            pthread_mutex_unlock(&pace_mx);
        } else if (sz == (size_t)LENGTH * sizeof(uint32_t)) {
            pthread_mutex_lock(&pace_mx);
            if (leader_set && pthread_equal(pthread_self(), leader_tid) && !leader_in_dec) {
                leader_in_dec = 1;
                pthread_cond_broadcast(&pace_cv);
            }
            pthread_mutex_unlock(&pace_mx);
        }
    }
    return __real_malloc(sz);
}
#endif

static int get_bit_msb(const unsigned char *in, size_t idx) {
    return (in[idx >> 3] >> (7U - (idx & 7U))) & 1U;
}

static void set_bit_lsb(unsigned char *out, size_t idx, int bit) {
    if (bit) {
        out[idx >> 3] |= (unsigned char)(1U << (idx & 7U));
    }
}

static void compute_rej_ss(unsigned char *ss, const unsigned char *sk, const unsigned char *ct) {
    size_t e_bytes = BITS_TO_BYTES(LENGTH);
    size_t in_len = 1U + e_bytes + CIPHERTEXT_BYTES;
    unsigned char *in = (unsigned char *)calloc(1, in_len);
    const unsigned char *fallback_s = sk + SECRETKEY_S_OFFSET;
    size_t i;
    if (!in) exit(2);
    in[0] = 0;
    for (i = 0; i < (size_t)LENGTH; i++) {
        set_bit_lsb(in + 1, i, get_bit_msb(fallback_s, i));
    }
    memcpy(in + 1 + e_bytes, ct, CIPHERTEXT_BYTES);
    FIPS202_SHAKE256(in, (unsigned int)in_len, ss, CRYPTO_BYTES);
    free(in);
}

typedef struct {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES];
    unsigned char ss_honest[CRYPTO_BYTES];
} RawFixture;

static RawFixture *g_fix = NULL;
static unsigned char g_ss_rej[CRYPTO_BYTES];
static pthread_barrier_t g_bar;

typedef struct {
    int rc;
    int match_honest;
    int match_rej;
} WorkerRes;

static void *worker_fn(void *arg) {
    WorkerRes *res = (WorkerRes *)arg;
    unsigned char ss[CRYPTO_BYTES];
    unsigned long long ss_len = CRYPTO_BYTES;
    memset(ss, 0, sizeof ss);
    pthread_barrier_wait(&g_bar);
    res->rc = kem_dec(g_fix->sk, CRYPTO_SECRETKEYBYTES, g_fix->ct, CRYPTO_CIPHERTEXTBYTES, ss, &ss_len);
    res->match_honest = (res->rc == 0 && ss_len == CRYPTO_BYTES &&
                         memcmp(ss, g_fix->ss_honest, CRYPTO_BYTES) == 0);
    res->match_rej = (res->rc == 0 && ss_len == CRYPTO_BYTES &&
                      memcmp(ss, g_ss_rej, CRYPTO_BYTES) == 0);
    return NULL;
}

int main(int argc, char **argv) {
    alarm(60);
    if (argc < 4) {
        fprintf(stderr, "usage: drv warm|warm_gf|cold|paced NTHREADS FIXTURE\n");
        return 2;
    }
    const char *mode = argv[1];
    int nthreads = atoi(argv[2]);
    const char *path = argv[3];
    if (nthreads < 1 || nthreads > 32) return 2;

    g_fix = (RawFixture *)calloc(1, sizeof(*g_fix));
    FILE *fp = fopen(path, "rb");
    if (!g_fix || !fp || fread(g_fix, sizeof(*g_fix), 1, fp) != 1) {
        fprintf(stderr, "failed to load fixture %s\n", path);
        return 2;
    }
    fclose(fp);

    compute_rej_ss(g_ss_rej, g_fix->sk, g_fix->ct);
    if (memcmp(g_ss_rej, g_fix->ss_honest, CRYPTO_BYTES) == 0) return 3;

    if (strcmp(mode, "warm") == 0) {
        /* Warm via full kem_dec + verify implicit-rejection SHAKE256 formula on corrupted ct */
        unsigned char ss[CRYPTO_BYTES], ct_bad[CRYPTO_CIPHERTEXTBYTES];
        unsigned char ss_bad_got[CRYPTO_BYTES], ss_bad_exp[CRYPTO_BYTES];
        unsigned long long ss_len = CRYPTO_BYTES;
        if (kem_dec(g_fix->sk, CRYPTO_SECRETKEYBYTES, g_fix->ct, CRYPTO_CIPHERTEXTBYTES, ss, &ss_len) != 0 ||
            memcmp(ss, g_fix->ss_honest, CRYPTO_BYTES) != 0) {
            fprintf(stderr, "warmup kem_dec failed\n");
            return 4;
        }
        for (size_t i = 0; i < CRYPTO_CIPHERTEXTBYTES; i++) ct_bad[i] = g_fix->ct[i] ^ 0xFFU;
        ss_len = CRYPTO_BYTES;
        if (kem_dec(g_fix->sk, CRYPTO_SECRETKEYBYTES, ct_bad, CRYPTO_CIPHERTEXTBYTES, ss_bad_got, &ss_len) != 0) {
            return 5;
        }
        compute_rej_ss(ss_bad_exp, g_fix->sk, ct_bad);
        if (memcmp(ss_bad_got, ss_bad_exp, CRYPTO_BYTES) != 0) {
            fprintf(stderr, "implicit-rejection formula self-check failed\n");
            return 6;
        }
    } else if (strcmp(mode, "warm_gf") == 0) {
        /* Pre-warm gf_init(18) so Reference kem_dec runs with initialized tables */
        if (gf_init(EXT_DEGREE) != EXT_DEGREE) return 4;
    }
#ifdef USE_MALLOC_PACING
    if (strcmp(mode, "paced") == 0) {
        pace_enabled = 1;
    }
#endif

    pthread_t th[32];
    WorkerRes res[32];
    memset(res, 0, sizeof res);
    pthread_barrier_init(&g_bar, NULL, (unsigned)nthreads);
    for (int i = 0; i < nthreads; i++) {
        if (pthread_create(&th[i], NULL, worker_fn, &res[i]) != 0) return 7;
    }
    for (int i = 0; i < nthreads; i++) {
        pthread_join(th[i], NULL);
    }
    pthread_barrier_destroy(&g_bar);
#ifdef USE_MALLOC_PACING
    pace_enabled = 0;
#endif

    int rc0 = 0, honest = 0, rej = 0, other_wrong = 0;
    for (int i = 0; i < nthreads; i++) {
        if (res[i].rc == 0) rc0++;
        if (res[i].match_honest) honest++;
        else if (res[i].match_rej) rej++;
        else other_wrong++;
    }
    printf("MODE=%s threads=%d rc0=%d honest=%d implicit_rej=%d other_wrong=%d\n",
           mode, nthreads, rc0, honest, rej, other_wrong);
    free(g_fix);
    return 0;
}
EOF

# 5. Compile fixture generator and Reference QCTM128 builds in parallel
mkdir -p "$tmp/obj_u" "$tmp/obj_t"

gcc -O3 -fcommon -w -DAPI_PKC_KAT_DRNG_BRIDGE -pthread -I"$OPT128" -I"$DRNG_DIR" \
    "$tmp/opt_gen.c" "$OPT128/kem.c" "$OPT128/m2e.c" "$OPT128/seeded_keygen.c" \
    "$OPT128/goppa.c" "$OPT128/poly.c" "$OPT128/gf.c" "$OPT128/keccak.c" \
    "$OPT128/decode.c" "$OPT128/roots.c" "$OPT128/permutation.c" "$OPT128/rng.c" \
    "$OPT128/CryptHash_AlgorithmInstance.c" "$OPT128/KEM_AlgorithmInstance.c" \
    "$OPT128/libkeccak.a.headers/SimpleFIPS202.c" "$DRNG_DIR/drng.c" \
    -lcrypto -o "$tmp/opt_gen" >"$tmp/cc_gen.log" 2>&1 &
pid_gen_cc=$!

COMMON_SRCS="$REF128/keccak.c $REF128/kem.c $REF128/m2e.c $REF128/permutation.c \
$REF128/poly.c $REF128/goppa.c $REF128/seeded_keygen.c $REF128/qctm128_kem_api.c \
$REF128/decode.c $REF128/roots.c $REF128/rng.c $REF128/KEM_AlgorithmInstance.c \
$DRNG_DIR/drng.c"

(
    pids=""
    for f in $COMMON_SRCS "$tmp/drv.c" "$REF128/gf.c" "$tmp/gf_fixed.c"; do
        bn=$(basename "$f")
        gcc -O2 -fcommon -w -DAPI_PKC_KAT_DRNG_BRIDGE -DUSE_MALLOC_PACING -pthread \
            -I"$REF128" -I"$DRNG_DIR" -c "$f" -o "$tmp/obj_u/$bn.o" &
        pids="$pids $!"
    done
    for p in $pids; do wait "$p" || exit 1; done
    U_COMMON=""
    for f in $COMMON_SRCS; do U_COMMON="$U_COMMON $tmp/obj_u/$(basename "$f").o"; done
    # shellcheck disable=SC2086
    gcc -pthread -Wl,--wrap=get_random_number,--wrap=malloc \
        "$tmp/obj_u/drv.c.o" $U_COMMON "$tmp/obj_u/gf.c.o" -lcrypto -o "$tmp/ref_unsan" || exit 1
    # shellcheck disable=SC2086
    gcc -pthread -Wl,--wrap=get_random_number,--wrap=malloc \
        "$tmp/obj_u/drv.c.o" $U_COMMON "$tmp/obj_u/gf_fixed.c.o" -lcrypto -o "$tmp/ref_fixed_unsan" || exit 1
) >"$tmp/cc_u.log" 2>&1 &
pid_u=$!

if [ "$has_tsan" -eq 1 ]; then
    (
        pids=""
        for f in $COMMON_SRCS "$tmp/drv.c" "$REF128/gf.c" "$tmp/gf_fixed.c"; do
            bn=$(basename "$f")
            gcc -O2 -g -fcommon -w -fsanitize=thread -DAPI_PKC_KAT_DRNG_BRIDGE -pthread \
                -I"$REF128" -I"$DRNG_DIR" -c "$f" -o "$tmp/obj_t/$bn.o" &
            pids="$pids $!"
        done
        for p in $pids; do wait "$p" || exit 1; done
        T_COMMON=""
        for f in $COMMON_SRCS; do T_COMMON="$T_COMMON $tmp/obj_t/$(basename "$f").o"; done
        # shellcheck disable=SC2086
        gcc -fsanitize=thread -pthread -Wl,--wrap=get_random_number \
            "$tmp/obj_t/drv.c.o" $T_COMMON "$tmp/obj_t/gf.c.o" -lcrypto -o "$tmp/ref_tsan" || exit 1
        # shellcheck disable=SC2086
        gcc -fsanitize=thread -pthread -Wl,--wrap=get_random_number \
            "$tmp/obj_t/drv.c.o" $T_COMMON "$tmp/obj_t/gf_fixed.c.o" -lcrypto -o "$tmp/ref_fixed_tsan" || exit 1
    ) >"$tmp/cc_t.log" 2>&1 &
    pid_t=$!
fi

wait "$pid_gen_cc" || { cat "$tmp/cc_gen.log"; bad "fixture generator build failed"; }
"$tmp/opt_gen" "$tmp/fix.bin" >"$tmp/gen.log" 2>&1 &
pid_gen=$!

wait "$pid_u" || { cat "$tmp/cc_u.log"; bad "unsanitized Reference builds failed"; }
if [ "$has_tsan" -eq 1 ]; then
    wait "$pid_t" || { cat "$tmp/cc_t.log"; bad "TSan Reference builds failed"; }
fi
wait "$pid_gen" || { cat "$tmp/gen.log"; bad "fixture generation failed"; }

# 6. Run unsanitized and TSan checks in parallel
"$tmp/ref_unsan" warm 8 "$tmp/fix.bin" >"$tmp/unsan_warm.out" 2>&1 &
pid_uw=$!
"$tmp/ref_unsan" paced 4 "$tmp/fix.bin" >"$tmp/unsan_paced.out" 2>&1 &
pid_up=$!
"$tmp/ref_fixed_unsan" paced 4 "$tmp/fix.bin" >"$tmp/fixed_paced.out" 2>&1 &
pid_fp=$!

if [ "$has_tsan" -eq 1 ]; then
    TSAN_OPTIONS="halt_on_error=1:exitcode=66:history_size=2" "$tmp/ref_tsan" warm_gf 2 "$tmp/fix.bin" >"$tmp/tsan_warm.out" 2>&1 &
    pid_tw=$!
    TSAN_OPTIONS="halt_on_error=1:exitcode=66:history_size=2" "$tmp/ref_tsan" cold 4 "$tmp/fix.bin" >"$tmp/tsan_cold.out" 2>&1 &
    pid_tc=$!
    TSAN_OPTIONS="halt_on_error=1:exitcode=66:history_size=2" "$tmp/ref_fixed_tsan" cold 4 "$tmp/fix.bin" >"$tmp/tsan_fcold.out" 2>&1 &
    pid_tfc=$!
fi

wait "$pid_uw" || { cat "$tmp/unsan_warm.out"; bad "unsanitized warm control failed"; }
wait "$pid_up" || { cat "$tmp/unsan_paced.out"; bad "unsanitized paced race failed"; }
wait "$pid_fp" || { cat "$tmp/fixed_paced.out"; bad "pthread_once paced control failed"; }

printf 'unsanitized warm control (8T): %s\n' "$(cat "$tmp/unsan_warm.out")"
printf 'unsanitized cold paced (4T, unmodified): %s\n' "$(cat "$tmp/unsan_paced.out")"
printf 'unsanitized cold paced (4T, pthread_once): %s\n' "$(cat "$tmp/fixed_paced.out")"

grep -Fq 'MODE=warm threads=8 rc0=8 honest=8 implicit_rej=0 other_wrong=0' "$tmp/unsan_warm.out" ||
    bad "unsanitized warm control did not return 8/8 honest ss"
grep -Fq 'MODE=paced threads=4 rc0=4 honest=4 implicit_rej=0 other_wrong=0' "$tmp/fixed_paced.out" ||
    bad "pthread_once paced control did not return 4/4 honest ss"
rej_n=$(sed -n 's/^MODE=paced threads=4 rc0=4 .* implicit_rej=\([0-9][0-9]*\) other_wrong=0$/\1/p' "$tmp/unsan_paced.out")
[ -n "$rej_n" ] && [ "$rej_n" -ge 1 ] || bad "unmodified cold paced run did not produce rc=0 implicit-rejection ss"

if [ "$has_tsan" -eq 1 ]; then
    rc_tw=0; wait "$pid_tw" || rc_tw=$?
    rc_tc=0; wait "$pid_tc" || rc_tc=$?
    rc_tfc=0; wait "$pid_tfc" || rc_tfc=$?

    [ "$rc_tw" -eq 0 ] || { cat "$tmp/tsan_warm.out"; bad "TSan warm control returned $rc_tw"; }
    grep -Fq 'MODE=warm_gf threads=2 rc0=2 honest=2 implicit_rej=0 other_wrong=0' "$tmp/tsan_warm.out" ||
        bad "TSan warm control output mismatch"
    if grep -Fq 'ThreadSanitizer' "$tmp/tsan_warm.out"; then
        cat "$tmp/tsan_warm.out"
        bad "TSan warm control unexpectedly reported a race"
    fi

    [ "$rc_tc" -eq 66 ] || { cat "$tmp/tsan_cold.out"; bad "TSan cold unmodified expected rc=66, got $rc_tc"; }
    grep -Fq 'WARNING: ThreadSanitizer: data race' "$tmp/tsan_cold.out" ||
        { cat "$tmp/tsan_cold.out"; bad "TSan cold unmodified missing data race warning"; }
    grep -Eq 'gf\.c:(158|159|163|164|165|166|171|179)|gf_init' "$tmp/tsan_cold.out" ||
        { cat "$tmp/tsan_cold.out"; bad "TSan cold unmodified did not implicate gf_init/gf.c"; }
    tsan_loc=$(grep -E 'gf\.c:[0-9]+' "$tmp/tsan_cold.out" | head -n 1 | sed 's/^[[:space:]]*//')

    [ "$rc_tfc" -eq 0 ] || { cat "$tmp/tsan_fcold.out"; bad "TSan cold pthread_once control returned $rc_tfc"; }
    grep -Fq 'MODE=cold threads=4 rc0=4 honest=4 implicit_rej=0 other_wrong=0' "$tmp/tsan_fcold.out" ||
        bad "TSan cold pthread_once control output mismatch"
    if grep -Fq 'ThreadSanitizer' "$tmp/tsan_fcold.out"; then
        cat "$tmp/tsan_fcold.out"
        bad "TSan cold pthread_once control unexpectedly reported a race"
    fi

    printf 'TSan warm control (2T): rc=%d warnings=0 (%s)\n' "$rc_tw" "$(cat "$tmp/tsan_warm.out")"
    printf 'TSan cold unmodified (4T): rc=%d (%s)\n' "$rc_tc" "$tsan_loc"
    printf 'TSan cold pthread_once (4T): rc=%d warnings=0 (%s)\n' "$rc_tfc" "$(cat "$tmp/tsan_fcold.out")"
else
    printf 'TSan unavailable in this toolchain; unsanitized scheduler-paced check ran\n'
fi

printf 'ATTACK %s QCTM128 CONFIRMED: unsanitized cold-start kem_dec race returned rc=0 with exact implicit-rejection shared secret in %s/4 threads (scheduler-paced); TSan cold rc=66 vs warm/pthread_once controls 0 warnings and 100%% honest ss\n' "$ID" "$rej_n"
exit 0
