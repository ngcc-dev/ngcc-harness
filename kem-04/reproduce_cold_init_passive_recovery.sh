#!/usr/bin/env sh
# kem-04-10 (BAG-Piglet): Unsynchronized cold-start field and quotient-ring
# initialization (ensure_field_initialized -> ffi_field_init -> rbc_field_init /
# rbc_qre_init_modulus -> rbc_poly_sparse_init) publishes init = 1 prematurely
# and allows concurrent ffi_vec_mul calls to observe rbc_qre_modulus_degree == 0
# or rbc_qre_modulus == NULL, silently zeroing polynomial products while
# returning rc = 0.
#
# Demonstrates at shipped -O3 (-mpclmul on x86_64), without sanitizers:
#   1. Source verification across all 8 submitted trees
#      ({Reference,Optimized}_Implementation/bag_piglet{128,256,384,512}).
#   2. Path B (unpaced, -DBAG_PIGLET_KAT=1 with mutex-serialized DRNG):
#      cold-start concurrent kem_enc on a valid pk produces ciphertexts whose
#      exact plaintext m and honest shared secret ss1 are recovered by a passive
#      eavesdropper holding only (pk, ct) using x = 0, while single-threaded and
#      pre-warmed controls produce 0 mismatches and 0 passive recoveries.
#   3. Path A (shipped OS-RNG build): cold-start concurrent kem_keygen publishes
#      verbatim secret (y0, y1) in pk (publicly recognizable by low rank <= 4)
#      and allows the same passive x = 0 eavesdropper to recover exact m and
#      honest ss1 from (pk, ct) alone for 5/5 subsequent single-threaded honest
#      encapsulations, while warm/single controls have 0 weak keys and 0
#      passive recoveries. Runs an unpaced cold-start kem_keygen sweep first,
#      and also confirms Path A with a delay-only scheduling pause at
#      rbc_poly_sparse_init (zero BAG-Piglet code or memory modified) so the
#      witness never flakes on fast or low-core hosts.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID=kem-04-10
bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

if [ -n "${CC:-}" ]; then
    COMPILER="$CC"
elif command -v gcc >/dev/null 2>&1; then
    COMPILER=gcc
elif [ -x /usr/bin/clang ]; then
    COMPILER=/usr/bin/clang
elif command -v cc >/dev/null 2>&1; then
    COMPILER=cc
else
    printf 'SKIP %s: C compiler unavailable\n' "$ID"
    exit 77
fi

IMPL="$ROOT/kem-04/Implementations"
[ -d "$IMPL/Reference_Implementation/bag_piglet128" ] || bad "tree not found under $ROOT"

# 1. Source verification across all 8 trees
n=0
for tree in Reference_Implementation Optimized_Implementation; do
    for lvl in 128 256 384 512; do
        d="$IMPL/$tree/bag_piglet$lvl"
        grep -Fq 'static int initialized = 0;' "$d/src/kat/KEM_AlgorithmInstance.c" ||
            bad "$d/src/kat/KEM_AlgorithmInstance.c missing static initialized"
        awk '
            /int init = 0;/ { f1 = NR }
            /init = 1;/ { f2 = NR }
            /rbc_field_init\(\);/ { f3 = NR }
            /rbc_qre_init_modulus\(/ { f4 = NR }
            END { exit (f1 && f2 && f3 && f4 && f2 < f3 && f3 < f4) ? 0 : 1 }
        ' "$d/src/ffi/ffi_field.c" || bad "$d/src/ffi/ffi_field.c init order changed"
        grep -Fq 'if(rbc_qre_modulus_degree == 0)' "$d/src/rbc/rbc_qre.c" ||
            bad "$d/src/rbc/rbc_qre.c missing degree==0 guard"
        grep -Fq 'if(modulus == NULL || modulus->coeffs_nb == 0' "$d/src/rbc/rbc_poly.c" ||
            bad "$d/src/rbc/rbc_poly.c missing silent-zero guard"
        grep -Fq 'if(left == NULL || right == NULL || result == NULL)' "$d/src/ffi/ffi_vec.c" ||
            bad "$d/src/ffi/ffi_vec.c missing NULL silent-zero guard"
        grep -Fq 'ffi_vec_mul(&s[i], &x[0], &h[i], PARAM_N);' "$d/src/scheme/bag_piglet.c" ||
            bad "$d/src/scheme/bag_piglet.c missing keygen mul"
        grep -Fq 'ffi_vec_mul(&v[k], &s[i], &r2[i + k * BLOCK], PARAM_N);' "$d/src/scheme/bag_piglet.c" ||
            bad "$d/src/scheme/bag_piglet.c missing enc mul"
        if grep -Eq 'pthread_once|pthread_mutex|call_once|_Atomic|__atomic_|__sync_' \
            "$d/src/kat/KEM_AlgorithmInstance.c" "$d/src/ffi/ffi_field.c" \
            "$d/src/rbc/rbc_qre.c" "$d/src/rbc/rbc_elt.c"; then
            bad "$d already contains synchronization primitives"
        fi
        n=$((n + 1))
    done
done
[ "$n" = 8 ] || bad "expected 8 trees, found $n"
printf 'source: verified unsynchronized cold-start init and silent-zero ffi_vec_mul paths across 8/8 BAG-Piglet trees\n'

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${TMPDIR%/}/kem04_cold_init.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

cat >"$WORK/driver.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "KEM_AlgorithmInstance.h"
#include "auxfunc.h"
#include "bag_piglet.h"
#include "drng.h"
#include "ffi_field.h"
#include "ffi_vec.h"
#include "parameters.h"
#include "parsing.h"
#include "rbc_poly.h"

#ifdef BAG_PIGLET_KAT
DRNG_ctx drng_algorithm;
static pthread_mutex_t g_drng_mx = PTHREAD_MUTEX_INITIALIZER;
extern int __real_get_random_number(DRNG_ctx *drng, unsigned char *out,
                                    unsigned long long bits);
int __wrap_get_random_number(DRNG_ctx *drng, unsigned char *out,
                             unsigned long long bits) {
    pthread_mutex_lock(&g_drng_mx);
    int rc = __real_get_random_number(drng, out, bits);
    pthread_mutex_unlock(&g_drng_mx);
    return rc;
}
#endif

#ifdef PACE_POLY_SPARSE
static volatile int g_pace_active = 0;
static volatile int g_pace_used = 0;
extern void __real_rbc_poly_sparse_init(rbc_poly_sparse *p, uint32_t coeffs_nb,
                                        const uint32_t *coeffs);
void __wrap_rbc_poly_sparse_init(rbc_poly_sparse *p, uint32_t coeffs_nb,
                                 const uint32_t *coeffs) {
    /* Delay-only scheduling pause before publishing rbc_qre_modulus;
     * modifies zero BAG-Piglet code or data. */
    if (g_pace_active && __sync_bool_compare_and_swap(&g_pace_used, 0, 1)) {
        usleep(4000);
    }
    __real_rbc_poly_sparse_init(p, coeffs_nb, coeffs);
}
#endif

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int read_all(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return -1;
        }
        p += (size_t)r;
        n -= (size_t)r;
    }
    return 0;
}

/* Public KDF helper matching src/common/ccakem.c:21-72 (uses only public pk, ct, m). */
static void xof_domain(uint8_t *out, size_t outlen,
                       const uint8_t *in, size_t inlen, uint8_t dom) {
    uint8_t *buf = (uint8_t *)malloc(inlen + 1);
    if (!buf) abort();
    memcpy(buf, in, inlen);
    buf[inlen] = dom;
    pseudoXOF(8ULL * outlen, buf, 8ULL * (inlen + 1), out);
    free(buf);
}

/* Passive eavesdropper: receives ONLY public (pk, ct), uses sk_zero = (pk_seed, x=0). */
static void passive_recover_from_pk_ct(uint8_t ss_rec[CCAKEM_KEY_SIZE],
                                       uint8_t m_rec[CPAPKE_PT_SIZE],
                                       const uint8_t pk[CCAKEM_PK_SIZE],
                                       const uint8_t ct[CCAKEM_CT_SIZE]) {
    uint8_t sk_zero[CPAPKE_SK_SIZE];
    uint8_t id[PARAMS_ID_SIZE];
    uint8_t g_in[PARAMS_ID_SIZE + CPAPKE_PT_SIZE + PARAMS_SALT_SIZE];
    uint8_t kr[PARAMS_PREKEY_SIZE + PARAMS_RAND_SIZE];
    uint8_t k_in[PARAMS_PREKEY_SIZE + CPAPKE_CT_SIZE];

    memset(sk_zero, 0, sizeof(sk_zero));
    memcpy(sk_zero, pk, SEEDEXPANDER_SEED_BYTES);
    bag_piglet_pke_decrypt(m_rec, ct, sk_zero);

    xof_domain(id, sizeof(id), pk, CCAKEM_PK_SIZE, 0x02);
    memcpy(g_in, id, sizeof(id));
    memcpy(g_in + sizeof(id), m_rec, CPAPKE_PT_SIZE);
    memcpy(g_in + sizeof(id) + CPAPKE_PT_SIZE, ct + CPAPKE_CT_SIZE, PARAMS_SALT_SIZE);
    xof_domain(kr, sizeof(kr), g_in, sizeof(g_in), 0x03);

    memcpy(k_in, kr, PARAMS_PREKEY_SIZE);
    memcpy(k_in + PARAMS_PREKEY_SIZE, ct, CPAPKE_CT_SIZE);
    xof_domain(ss_rec, CCAKEM_KEY_SIZE, k_in, sizeof(k_in), 0x04);
}

/* Validation-only helper (NEVER passed to the eavesdropper): checks whether pk's
 * (s[0], s[1]) match the true secret noise vectors (y[0], y[1]) bit-for-bit. */
static int check_pk_equals_secret_y(const uint8_t pk[CCAKEM_PK_SIZE],
                                    const uint8_t sk[CCAKEM_SK_SIZE],
                                    unsigned int *rank0, unsigned int *rank1) {
    uint8_t expanded[SEEDEXPANDER_SEED_BYTES + PARAMS_PREKEY_SIZE];
    uint8_t pke_seed[SEEDEXPANDER_SEED_BYTES];
    uint8_t sk_seed[SEEDEXPANDER_SEED_BYTES];
    uint8_t pk_seed_from_pk[SEEDEXPANDER_SEED_BYTES];
    uint8_t *seed_out = (uint8_t *)malloc(SEEDEXPANDER_MAX_LENGTH);
    uint8_t *out = (uint8_t *)malloc(SEEDEXPANDER_MAX_LENGTH);
    ffi_vec s_pk[BLOCK] = {{0}};
    ffi_vec support_total = {0};
    ffi_vec support_x[1] = {{0}};
    ffi_vec x_tmp[1] = {{0}};
    ffi_vec support_y[BLOCK] = {{0}};
    ffi_vec y_true[BLOCK] = {{0}};
    int exact = 0;

    if (!seed_out || !out) abort();
    bag_piglet_key_from_string(pk_seed_from_pk, s_pk, pk, 2);
    *rank0 = ffi_vec_get_rank(&s_pk[0], PARAM_N);
    *rank1 = ffi_vec_get_rank(&s_pk[1], PARAM_N);

    xof_domain(expanded, sizeof(expanded), sk, CCAKEM_SK_SIZE, 0x01);
    memcpy(pke_seed, expanded, SEEDEXPANDER_SEED_BYTES);
    pseudoXOF(8ULL * SEEDEXPANDER_MAX_LENGTH, pke_seed,
              8ULL * SEEDEXPANDER_SEED_BYTES, seed_out);
    memcpy(sk_seed, seed_out, SEEDEXPANDER_SEED_BYTES);

    pseudoXOF(8ULL * SEEDEXPANDER_MAX_LENGTH, sk_seed,
              8ULL * SEEDEXPANDER_SEED_BYTES, out);
    int sup_blocks = ffi_vec_set_random_full_rank_using_shake(
        &support_total, WEIGHT_TOTAL_1, out);
    size_t off = (size_t)sup_blocks * (WEIGHT_TOTAL_1 * PARAM_M / 8 + 1);
    const size_t stride = PARAM_N * FFI_ELT_BYTES + 2 * WEIGHT_TOTAL_1;

    for (int j = 0; j < WEIGHT_X_VALUES; ++j) {
        ffi_elt val = ffi_vec_get_coeff(&support_total, (unsigned)j);
        ffi_vec_set_coeff(&support_x[0], &val, (unsigned)j);
    }
    ffi_vec_set_random_from_support_using_shake(&x_tmp[0], PARAM_N,
                                                &support_x[0], WEIGHT_X_VALUES,
                                                out + off);
    off += stride;

    for (int j = 0; j < WEIGHT_Y1_VALUES; ++j) {
        ffi_elt val = ffi_vec_get_coeff(&support_total, (unsigned)(j + WEIGHT_X_VALUES));
        ffi_vec_set_coeff(&support_y[0], &val, (unsigned)j);
    }
    for (int j = 0; j < WEIGHT_Y2_VALUES; ++j) {
        ffi_elt val = ffi_vec_get_coeff(&support_total,
                                        (unsigned)(j + WEIGHT_X_VALUES + WEIGHT_Y1_VALUES));
        ffi_vec_set_coeff(&support_y[1], &val, (unsigned)j);
    }
    ffi_vec_set_random_from_support_using_shake(&y_true[0], PARAM_N,
                                                &support_y[0], WEIGHT_Y1_VALUES,
                                                out + off);
    off += stride;
    ffi_vec_set_random_from_support_using_shake(&y_true[1], PARAM_N,
                                                &support_y[1], WEIGHT_Y2_VALUES,
                                                out + off);

    if (ffi_vec_is_equal_to(&s_pk[0], &y_true[0], PARAM_N) &&
        ffi_vec_is_equal_to(&s_pk[1], &y_true[1], PARAM_N)) {
        exact = 1;
    }

    for (int i = 0; i < BLOCK; ++i) {
        ffi_vec_clear(&s_pk[i]);
        ffi_vec_clear(&support_y[i]);
        ffi_vec_clear(&y_true[i]);
    }
    ffi_vec_clear(&support_x[0]);
    ffi_vec_clear(&x_tmp[0]);
    ffi_vec_clear(&support_total);
    free(out);
    free(seed_out);
    return exact;
}

typedef struct {
    int rc;
    uint8_t ct[CCAKEM_CT_SIZE];
    uint8_t ss[CCAKEM_KEY_SIZE];
} enc_out_t;

typedef struct {
    int rc;
    uint8_t pk[CCAKEM_PK_SIZE];
    uint8_t sk[CCAKEM_SK_SIZE];
} kg_out_t;

typedef struct {
    int mismatch;
    int passive_ok;
} enc_eval_t;

typedef struct {
    int low_rank;
    int exact_y;
    int enc_tests;
    int dec_disagree;
    int passive_ok;
} kg_eval_t;

enum { CMD_QUIT = 0, CMD_EVAL_ENC = 1, CMD_EVAL_KG = 2 };

/* Persistent clean single-threaded verifier process (keeps parent 100% cold). */
static void verifier_loop(int rfd, int wfd) {
    uint8_t pk[CCAKEM_PK_SIZE], sk[CCAKEM_SK_SIZE];
    uint8_t ct[CCAKEM_CT_SIZE], ss1[CCAKEM_KEY_SIZE], ss2[CCAKEM_KEY_SIZE];
    unsigned long long pklen = 0, sklen = 0, ctlen = 0, sslen = 0;

    if (kem_keygen(pk, &pklen, sk, &sklen) != 0) _exit(2);
    if (kem_enc(pk, pklen, ss1, &sslen, ct, &ctlen) != 0) _exit(2);
    if (kem_dec(sk, sklen, ct, ctlen, ss2, &sslen) != 0) _exit(2);
    if (memcmp(ss1, ss2, CCAKEM_KEY_SIZE) != 0) _exit(2);

    if (write_all(wfd, pk, sizeof(pk)) != 0 ||
        write_all(wfd, sk, sizeof(sk)) != 0) _exit(2);

    for (;;) {
        uint8_t cmd = 0;
        if (read_all(rfd, &cmd, 1) != 0 || cmd == CMD_QUIT) break;

        if (cmd == CMD_EVAL_ENC) {
            enc_out_t rec;
            enc_eval_t ev = {0, 0};
            if (read_all(rfd, &rec, sizeof(rec)) != 0) _exit(2);
            unsigned long long dlen = 0;
            uint8_t dec_ss[CCAKEM_KEY_SIZE];
            uint8_t rec_ss[CCAKEM_KEY_SIZE], rec_m[CPAPKE_PT_SIZE];
            kem_dec(sk, CCAKEM_SK_SIZE, rec.ct, CCAKEM_CT_SIZE, dec_ss, &dlen);
            if (memcmp(dec_ss, rec.ss, CCAKEM_KEY_SIZE) != 0) {
                ev.mismatch = 1;
            }
            passive_recover_from_pk_ct(rec_ss, rec_m, pk, rec.ct);
            if (memcmp(rec_ss, rec.ss, CCAKEM_KEY_SIZE) == 0) {
                ev.passive_ok = 1;
            }
            if (write_all(wfd, &ev, sizeof(ev)) != 0) _exit(2);
        } else if (cmd == CMD_EVAL_KG) {
            kg_out_t rec;
            kg_eval_t ev = {0, 0, 0, 0, 0};
            if (read_all(rfd, &rec, sizeof(rec)) != 0) _exit(2);
            unsigned int r0 = 0, r1 = 0;
            int exact_y = check_pk_equals_secret_y(rec.pk, rec.sk, &r0, &r1);
            if (r0 <= WEIGHT_Y1_VALUES && r1 <= WEIGHT_Y2_VALUES) {
                ev.low_rank = 1;
                ev.exact_y = exact_y;
                ev.enc_tests = 5;
                for (int e = 0; e < 5; ++e) {
                    uint8_t ect[CCAKEM_CT_SIZE], ess1[CCAKEM_KEY_SIZE];
                    uint8_t ess2[CCAKEM_KEY_SIZE], rss[CCAKEM_KEY_SIZE];
                    uint8_t rm[CPAPKE_PT_SIZE];
                    unsigned long long cl = 0, sl1 = 0, sl2 = 0;
                    kem_enc(rec.pk, CCAKEM_PK_SIZE, ess1, &sl1, ect, &cl);
                    kem_dec(rec.sk, CCAKEM_SK_SIZE, ect, cl, ess2, &sl2);
                    if (memcmp(ess1, ess2, CCAKEM_KEY_SIZE) != 0) ev.dec_disagree++;
                    passive_recover_from_pk_ct(rss, rm, rec.pk, ect);
                    if (memcmp(rss, ess1, CCAKEM_KEY_SIZE) == 0) ev.passive_ok++;
                }
            }
            if (write_all(wfd, &ev, sizeof(ev)) != 0) _exit(2);
        }
    }
    _exit(0);
}

typedef struct {
    pthread_barrier_t *bar;
    const uint8_t *valid_pk;
    int is_enc;
    enc_out_t *eout;
    kg_out_t *kout;
} worker_arg_t;

static void *worker_fn(void *arg) {
    worker_arg_t *w = (worker_arg_t *)arg;
    pthread_barrier_wait(w->bar);
    if (w->is_enc) {
        unsigned long long sslen = 0, ctlen = 0;
        w->eout->rc = kem_enc((unsigned char *)w->valid_pk, CCAKEM_PK_SIZE,
                              w->eout->ss, &sslen, w->eout->ct, &ctlen);
    } else {
        unsigned long long pklen = 0, sklen = 0;
        w->kout->rc = kem_keygen(w->kout->pk, &pklen, w->kout->sk, &sklen);
    }
    return NULL;
}

static int run_child_trial(const uint8_t *valid_pk, int is_enc, int warm,
                           int pace, int nthreads, enc_out_t *eouts,
                           kg_out_t *kouts) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        if (warm) {
            uint8_t wpk[CCAKEM_PK_SIZE], wsk[CCAKEM_SK_SIZE];
            unsigned long long l1 = 0, l2 = 0;
            kem_keygen(wpk, &l1, wsk, &l2);
        }
#ifdef PACE_POLY_SPARSE
        g_pace_used = 0;
        g_pace_active = pace ? 1 : 0;
#else
        (void)pace;
#endif
        pthread_barrier_t bar;
        pthread_barrier_init(&bar, NULL, (unsigned)nthreads);
        pthread_t *th = (pthread_t *)calloc((size_t)nthreads, sizeof(pthread_t));
        worker_arg_t *args = (worker_arg_t *)calloc((size_t)nthreads, sizeof(worker_arg_t));
        enc_out_t *eb = is_enc ? (enc_out_t *)calloc((size_t)nthreads, sizeof(enc_out_t)) : NULL;
        kg_out_t *kb = is_enc ? NULL : (kg_out_t *)calloc((size_t)nthreads, sizeof(kg_out_t));

        for (int i = 0; i < nthreads; ++i) {
            args[i].bar = &bar;
            args[i].valid_pk = valid_pk;
            args[i].is_enc = is_enc;
            args[i].eout = is_enc ? &eb[i] : NULL;
            args[i].kout = is_enc ? NULL : &kb[i];
            if (pthread_create(&th[i], NULL, worker_fn, &args[i]) != 0) _exit(3);
        }
        for (int i = 0; i < nthreads; ++i) pthread_join(th[i], NULL);
        pthread_barrier_destroy(&bar);

        if (is_enc) {
            if (write_all(pfd[1], eb, (size_t)nthreads * sizeof(enc_out_t)) != 0) _exit(4);
        } else {
            if (write_all(pfd[1], kb, (size_t)nthreads * sizeof(kg_out_t)) != 0) _exit(4);
        }
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    int rerr = 0;
    if (is_enc) {
        rerr = read_all(pfd[0], eouts, (size_t)nthreads * sizeof(enc_out_t));
    } else {
        rerr = read_all(pfd[0], kouts, (size_t)nthreads * sizeof(kg_out_t));
    }
    close(pfd[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || rerr != 0) return -1;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: %s <mode> <max_trials> <threads> <stop_hits>\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    int max_trials = atoi(argv[2]);
    int nthreads = atoi(argv[3]);
    int stop_hits = atoi(argv[4]);

    int is_enc = 0, warm = 0, pace = 0;
    if (strcmp(mode, "single_enc_ctrl") == 0) { is_enc = 1; warm = 0; nthreads = 1; }
    else if (strcmp(mode, "warm_enc_ctrl") == 0) { is_enc = 1; warm = 1; }
    else if (strcmp(mode, "cold_enc_race") == 0) { is_enc = 1; warm = 0; }
    else if (strcmp(mode, "single_keygen_ctrl") == 0) { is_enc = 0; warm = 0; nthreads = 1; }
    else if (strcmp(mode, "warm_keygen_ctrl") == 0) { is_enc = 0; warm = 1; }
    else if (strcmp(mode, "cold_keygen_race") == 0) { is_enc = 0; warm = 0; }
    else if (strcmp(mode, "cold_keygen_paced") == 0) { is_enc = 0; warm = 0; pace = 1; }
    else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

#ifdef BAG_PIGLET_KAT
    unsigned char drng_seed[48];
    for (size_t i = 0; i < sizeof(drng_seed); ++i) drng_seed[i] = (unsigned char)(0xA5 ^ (i * 17));
    if (init_random_number(&drng_algorithm, drng_seed, sizeof(drng_seed)) != 0) return 2;
#endif

    int to_ver[2], from_ver[2];
    if (pipe(to_ver) != 0 || pipe(from_ver) != 0) return 2;
    pid_t vpid = fork();
    if (vpid < 0) return 2;
    if (vpid == 0) {
        close(to_ver[1]);
        close(from_ver[0]);
        verifier_loop(to_ver[0], from_ver[1]);
    }
    close(to_ver[0]);
    close(from_ver[1]);

    uint8_t valid_pk[CCAKEM_PK_SIZE], valid_sk[CCAKEM_SK_SIZE];
    if (read_all(from_ver[0], valid_pk, sizeof(valid_pk)) != 0 ||
        read_all(from_ver[0], valid_sk, sizeof(valid_sk)) != 0) return 2;

    enc_out_t *eouts = is_enc ? (enc_out_t *)calloc((size_t)nthreads, sizeof(enc_out_t)) : NULL;
    kg_out_t *kouts = is_enc ? NULL : (kg_out_t *)calloc((size_t)nthreads, sizeof(kg_out_t));

    int trials_run = 0, crashes = 0, rc_nz = 0, hit_trials = 0;
    int mismatches = 0, passive_ok = 0, healthy_passive = 0;
    int weak_keys = 0, exact_y_keys = 0, kg_enc_tests = 0, kg_dec_disagree = 0, kg_passive_ok = 0;

    for (int t = 0; t < max_trials; ++t) {
        trials_run++;
#ifdef BAG_PIGLET_KAT
        /* Advance DRNG slightly per trial so forked children have distinct streams. */
        unsigned char bump[16];
        __real_get_random_number(&drng_algorithm, bump, 8ULL * sizeof(bump));
#endif
        if (run_child_trial(valid_pk, is_enc, warm, pace, nthreads, eouts, kouts) != 0) {
            crashes++;
            continue;
        }
        int trial_hit = 0;
        if (is_enc) {
            for (int i = 0; i < nthreads; ++i) {
                if (eouts[i].rc != 0) rc_nz++;
                uint8_t cmd = CMD_EVAL_ENC;
                enc_eval_t ev;
                if (write_all(to_ver[1], &cmd, 1) != 0 ||
                    write_all(to_ver[1], &eouts[i], sizeof(enc_out_t)) != 0 ||
                    read_all(from_ver[0], &ev, sizeof(ev)) != 0) return 2;
                if (ev.mismatch) {
                    mismatches++;
                    if (ev.passive_ok) {
                        passive_ok++;
                        trial_hit = 1;
                    }
                } else if (ev.passive_ok) {
                    healthy_passive++;
                }
            }
        } else {
            for (int i = 0; i < nthreads; ++i) {
                if (kouts[i].rc != 0) rc_nz++;
                uint8_t cmd = CMD_EVAL_KG;
                kg_eval_t ev;
                if (write_all(to_ver[1], &cmd, 1) != 0 ||
                    write_all(to_ver[1], &kouts[i], sizeof(kg_out_t)) != 0 ||
                    read_all(from_ver[0], &ev, sizeof(ev)) != 0) return 2;
                if (ev.low_rank) {
                    weak_keys++;
                    if (ev.exact_y) exact_y_keys++;
                    kg_enc_tests += ev.enc_tests;
                    kg_dec_disagree += ev.dec_disagree;
                    kg_passive_ok += ev.passive_ok;
                    trial_hit = 1;
                }
            }
        }
        if (trial_hit) {
            hit_trials++;
            if (stop_hits > 0 && hit_trials >= stop_hits) break;
        }
    }

    uint8_t quit = CMD_QUIT;
    (void)write_all(to_ver[1], &quit, 1);
    close(to_ver[1]);
    close(from_ver[0]);
    waitpid(vpid, NULL, 0);

    if (is_enc) {
        printf("RESULT mode=%s trials=%d threads=%d crashes=%d rc_nz=%d hit_trials=%d mismatch=%d passive_ss1=%d healthy_passive=%d\n",
               mode, trials_run, nthreads, crashes, rc_nz, hit_trials, mismatches, passive_ok, healthy_passive);
    } else {
        printf("RESULT mode=%s trials=%d threads=%d crashes=%d rc_nz=%d hit_trials=%d weak_keys=%d exact_y=%d enc_tests=%d dec_disagree=%d passive_ss1=%d\n",
               mode, trials_run, nthreads, crashes, rc_nz, hit_trials, weak_keys, exact_y_keys, kg_enc_tests, kg_dec_disagree, kg_passive_ok);
    }
    free(eouts);
    free(kouts);
    return 0;
}
EOF

ARCH_FLAGS=""
case "$(uname -m)" in
    x86_64|amd64|i?86) ARCH_FLAGS="-mpclmul" ;;
esac

D="$IMPL/Reference_Implementation/bag_piglet128"
build_bin() {
    out="$1"
    shift
    "$COMPILER" -O3 $ARCH_FLAGS -std=gnu11 -w -pthread "$@" \
        -I"$D/src/common" -I"$D/src/scheme" -I"$D/src/ffi" -I"$D/src/rbc" \
        -I"$D/src/kat" -I"$D/lib/api_pkc" -I"$D/lib/randombytes" \
        -o "$out" "$WORK/driver.c" \
        "$D/src/common/aes256ctr.c" "$D/src/common/augabidulin.c" \
        "$D/src/common/ccakem.c" "$D/src/common/ccapke.c" \
        "$D/src/common/gabidulin.c" "$D/src/common/parsing.c" \
        "$D/src/common/q_polynomial.c" "$D/src/common/tools.c" \
        "$D/src/ffi/ffi_elt.c" "$D/src/ffi/ffi_field.c" "$D/src/ffi/ffi_vec.c" \
        "$D/src/rbc/rbc_elt.c" "$D/src/rbc/rbc_poly.c" "$D/src/rbc/rbc_qre.c" \
        "$D/src/rbc/rbc_vec.c" "$D/src/rbc/rbc_vspace.c" \
        "$D/src/scheme/bag_piglet.c" "$D/src/kat/KEM_AlgorithmInstance.c" \
        "$D/lib/api_pkc/auxfunc.c" "$D/lib/api_pkc/drng.c" \
        "$D/lib/randombytes/randombytes.c"
}

build_bin "$WORK/kat_bin" -DBAG_PIGLET_KAT=1 -Wl,--wrap=get_random_number ||
    bad "failed to build KAT binary"
build_bin "$WORK/osrng_bin" ||
    bad "failed to build OS-RNG binary"
build_bin "$WORK/osrng_paced_bin" -DPACE_POLY_SPARSE -Wl,--wrap=rbc_poly_sparse_init ||
    bad "failed to build paced OS-RNG binary"

get_kv() {
    printf '%s\n' "$1" | sed -n "s/.* $2=\([0-9][0-9]*\).*/\1/p"
}

# 2. Path B: Unpaced cold-start kem_enc passive recovery + controls (-DBAG_PIGLET_KAT=1, mutex DRNG)
out_se="$("$WORK/kat_bin" single_enc_ctrl 10 1 0)"
printf 'kat128: %s\n' "$out_se"
[ "$(get_kv "$out_se" crashes)" = 0 ] && [ "$(get_kv "$out_se" mismatch)" = 0 ] &&
    [ "$(get_kv "$out_se" passive_ss1)" = 0 ] && [ "$(get_kv "$out_se" healthy_passive)" = 0 ] ||
    bad "single_enc_ctrl failed"

out_we="$("$WORK/kat_bin" warm_enc_ctrl 15 16 0)"
printf 'kat128: %s\n' "$out_we"
[ "$(get_kv "$out_we" crashes)" = 0 ] && [ "$(get_kv "$out_we" mismatch)" = 0 ] &&
    [ "$(get_kv "$out_we" passive_ss1)" = 0 ] && [ "$(get_kv "$out_we" healthy_passive)" = 0 ] ||
    bad "warm_enc_ctrl failed"

out_ce="$("$WORK/kat_bin" cold_enc_race 150 16 2)"
printf 'kat128: %s\n' "$out_ce"
ce_pass="$(get_kv "$out_ce" passive_ss1)"
ce_rcnz="$(get_kv "$out_ce" rc_nz)"
ce_hp="$(get_kv "$out_ce" healthy_passive)"
[ "$ce_rcnz" = 0 ] && [ "$ce_hp" = 0 ] && [ "${ce_pass:-0}" -ge 1 ] ||
    bad "unpaced cold_enc_race did not confirm passive ss1 recovery ($out_ce)"

# 3. Path A: Cold-start kem_keygen verbatim (y0, y1) + passive recovery + controls (OS-RNG)
out_sk="$("$WORK/osrng_bin" single_keygen_ctrl 10 1 0)"
printf 'osrng128: %s\n' "$out_sk"
[ "$(get_kv "$out_sk" crashes)" = 0 ] && [ "$(get_kv "$out_sk" weak_keys)" = 0 ] ||
    bad "single_keygen_ctrl failed"

out_wk="$("$WORK/osrng_bin" warm_keygen_ctrl 15 16 0)"
printf 'osrng128: %s\n' "$out_wk"
[ "$(get_kv "$out_wk" crashes)" = 0 ] && [ "$(get_kv "$out_wk" weak_keys)" = 0 ] ||
    bad "warm_keygen_ctrl failed"

# First try completely unpaced cold-start kem_keygen (fast budget); also confirm
# deterministically with a delay-only scheduling pause at rbc_poly_sparse_init.
out_ck_unpaced="$("$WORK/osrng_bin" cold_keygen_race 80 16 1)"
printf 'osrng128 (unpaced): %s\n' "$out_ck_unpaced"

out_wk_paced="$("$WORK/osrng_paced_bin" warm_keygen_ctrl 10 16 0)"
printf 'osrng128 (paced warm ctrl): %s\n' "$out_wk_paced"
[ "$(get_kv "$out_wk_paced" crashes)" = 0 ] && [ "$(get_kv "$out_wk_paced" weak_keys)" = 0 ] ||
    bad "paced warm_keygen_ctrl failed"

out_ck_paced="$("$WORK/osrng_paced_bin" cold_keygen_paced 5 16 1)"
printf 'osrng128 (delay-only paced): %s\n' "$out_ck_paced"
ck_wk="$(get_kv "$out_ck_paced" weak_keys)"
ck_ey="$(get_kv "$out_ck_paced" exact_y)"
ck_et="$(get_kv "$out_ck_paced" enc_tests)"
ck_dd="$(get_kv "$out_ck_paced" dec_disagree)"
ck_ps="$(get_kv "$out_ck_paced" passive_ss1)"
ck_rcnz="$(get_kv "$out_ck_paced" rc_nz)"
[ "$ck_rcnz" = 0 ] && [ "${ck_wk:-0}" -ge 1 ] && [ "$ck_ey" = "$ck_wk" ] &&
    [ "${ck_et:-0}" -ge 5 ] && [ "$ck_ps" = "$ck_et" ] && [ "$ck_dd" = "$ck_et" ] ||
    bad "cold_keygen_paced did not confirm verbatim (y0,y1) and 100% passive ss1 recovery ($out_ck_paced)"

printf 'CONFIRMED %s: cold-start ffi_field_init/rbc_qre_init_modulus race leaks verbatim (y0,y1) in kem_keygen (%s/%s weak keys, %s/%s passive ss1 recoveries via x=0) and enables unpaced passive ss1 recovery in kem_enc (%s passive recoveries on valid pk); all single-thread and pre-warmed controls clean (0)\n' \
    "$ID" "$ck_ey" "$ck_wk" "$ck_ps" "$ck_et" "$ce_pass"
exit 0
