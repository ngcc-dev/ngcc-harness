#!/usr/bin/env sh
# kem-17-12 (HEP-QC): code_generator_matrix() in common/code.c:64-83 sets
# static status = 1 before populating the file-scope generator matrix G, so
# concurrent cold-start calls to hep_qc_pke_keygen() / kem_keygen() read
# partially filled or all-zero rows of G and silently return rc = 0 with a
# corrupted G_mask (while leaving s = x + y*h intact).
#
# Verifies source lines across both ref and x86_64 trees (all 4 parameter sets
# share common/code.c), then runs unmodified ref and x86_64 hep-qc-1 at shipped
# -O3 without sanitizers (with mutex-serialized get_random_number) across
# single-threaded, pre-warmed, and cold-start concurrent PKE and KEM keygen.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID=kem-17-12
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

IMPL="$ROOT/kem-17/Implementations/Implementations"
[ -f "$IMPL/common/code.c" ] || bad "tree not found under $ROOT"

if [ -f "$ROOT/kem-17/Implementations/Lib/auxfunc/auxfunc.c" ] &&
   [ -f "$ROOT/kem-17/Implementations/Lib/drng/drng.c" ]; then
    AUX_DIR="$ROOT/kem-17/Implementations/Lib/auxfunc"
    DRNG_DIR="$ROOT/kem-17/Implementations/Lib/drng"
elif [ -f "$ROOT/api/auxfunc.c" ] && [ -f "$ROOT/api/drng.c" ]; then
    AUX_DIR="$ROOT/api"
    DRNG_DIR="$ROOT/api"
else
    bad "auxfunc.c/drng.c not found under kem-17/Implementations/Lib/ or api/"
fi

# 1. Source verification
tr -d '\r' <"$IMPL/common/code.c" | awk '
    NR == 64 && /static uint64_t G\[MSG_BIT\]\[VEC_N_SIZE_64\];/ { ok1 = 1 }
    NR == 65 && /static uint8_t status = 0;/ { ok2 = 1 }
    NR == 67 && /if\(status == 1\)/ { ok3 = 1 }
    NR == 70 && /memset\(G, 0, sizeof\(G\)\);/ { ok4 = 1 }
    NR == 71 && /status = 1;/ { ok5 = 1 }
    NR == 81 && /code_encode\(G\[row\], msg_words\);/ { ok6 = 1 }
    NR >= 183 && NR <= 189 && /intermediate_matrix\[i\]\[j\] = G\[i\]\[j\];/ { ok7 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) ? 0 : 1 }
' || bad "common/code.c:64-83,183-189 differs from archive"
if grep -Eq 'pthread_once|pthread_mutex|call_once|_Atomic|__atomic_|__sync_' "$IMPL/common/code.c"; then
    bad "common/code.c already has synchronization primitives"
fi
cmp -s "$IMPL/ref/PKE_HEP_QC.c" "$IMPL/x86_64/PKE_HEP_QC.c" ||
    bad "ref and x86_64 PKE_HEP_QC.c differ"
cmp -s "$IMPL/ref/KEM_HEP_QC.c" "$IMPL/x86_64/KEM_HEP_QC.c" ||
    bad "ref and x86_64 KEM_HEP_QC.c differ"
grep -Fq 'code_generator_matrix();' "$IMPL/ref/PKE_HEP_QC.c" ||
    bad "PKE_HEP_QC.c missing code_generator_matrix() call"
grep -Fq 'hep_qc_pke_keygen(ek_pke, dk_pke, seed_pke);' "$IMPL/ref/KEM_HEP_QC.c" ||
    bad "KEM_HEP_QC.c missing hep_qc_pke_keygen() call"
printf 'source: verified common/code.c:64-83 premature status=1 publish and identical ref/x86_64 PKE/KEM wrappers\n'

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${TMPDIR%/}/kem17_codegen_race.XXXXXX")"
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

#include "KEM_HEP_QC.h"
#include "PKE_HEP_QC.h"
#include "drng.h"
#include "parameters.h"
#include "parsing.h"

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

static int count_zero_cols(const uint8_t *ek_pke) {
    const uint8_t *gbase = ek_pke + SEED_BYTES + VEC_N_SIZE_BYTES;
    const size_t row_bytes = VEC_N_SIZE_64 * 8;
    uint64_t or_words[VEC_N_SIZE_64];
    memset(or_words, 0, sizeof(or_words));
    for (size_t r = 0; r < MSG_BIT; ++r) {
        uint64_t row[VEC_N_SIZE_64];
        memcpy(row, gbase + r * row_bytes, row_bytes);
        for (size_t w = 0; w < VEC_N_SIZE_64; ++w) {
            or_words[w] |= row[w];
        }
    }
    int z = 0;
    for (size_t col = 0; col < PARAM_N; ++col) {
        if (((or_words[col >> 6] >> (col & 63)) & 1ULL) == 0) z++;
    }
    return z;
}

typedef struct {
    uint8_t seed[SEED_BYTES];
    uint8_t ek[PUBLIC_KEY_BYTES];
    uint8_t dk[SEED_BYTES];
} pke_rec_t;

typedef struct {
    int rc;
    uint8_t pk[PUBLIC_KEY_BYTES];
    uint8_t sk[SECRET_KEY_BYTES];
} kem_rec_t;

typedef struct {
    int rt_fail;
    int pk_mm;
    int s_mm;
    int zcols;
} eval_res_t;

enum { CMD_QUIT = 0, CMD_EVAL_PKE = 1, CMD_EVAL_KEM = 2 };

/* Clean warmed verifier process so parent stays 100% cold (status == 0). */
static void verifier_loop(int rfd, int wfd) {
    uint8_t wseed[SEED_BYTES], wek[PUBLIC_KEY_BYTES], wdk[SEED_BYTES];
    memset(wseed, 0x42, sizeof(wseed));
    hep_qc_pke_keygen(wek, wdk, wseed);

    uint8_t *ek_ref = (uint8_t *)malloc(PUBLIC_KEY_BYTES);
    uint8_t dk_ref[SEED_BYTES];
    if (!ek_ref) _exit(2);

    for (;;) {
        uint8_t cmd = 0;
        if (read_all(rfd, &cmd, 1) != 0 || cmd == CMD_QUIT) break;

        if (cmd == CMD_EVAL_PKE) {
            pke_rec_t *rec = (pke_rec_t *)malloc(sizeof(pke_rec_t));
            eval_res_t res = {0, 0, 0, 0};
            if (!rec || read_all(rfd, rec, sizeof(pke_rec_t)) != 0) _exit(2);

            hep_qc_pke_keygen(ek_ref, dk_ref, rec->seed);
            if (memcmp(rec->ek, ek_ref, PUBLIC_KEY_BYTES) != 0) res.pk_mm = 1;
            if (memcmp(rec->ek + SEED_BYTES, ek_ref + SEED_BYTES, VEC_N_SIZE_BYTES) != 0) {
                res.s_mm = 1;
            }
            res.zcols = count_zero_cols(rec->ek);

            uint64_t m[CEIL_DIVIDE(PARAM_K, 8)] = {0};
            uint64_t m_dec[CEIL_DIVIDE(PARAM_K, 8)] = {0};
            uint8_t theta[SEED_BYTES];
            for (size_t i = 0; i < PARAM_K; ++i) ((uint8_t *)m)[i] = (uint8_t)(0xA1 + i);
            for (size_t i = 0; i < SEED_BYTES; ++i) theta[i] = (uint8_t)(0x33 ^ (i * 11));
            ciphertext_pke_t ct;
            memset(&ct, 0, sizeof(ct));
            hep_qc_pke_encrypt(&ct, rec->ek, m, theta);
            hep_qc_pke_decrypt(m_dec, rec->dk, &ct);
            if (memcmp(m, m_dec, PARAM_K) != 0) res.rt_fail = 1;

            free(rec);
            if (write_all(wfd, &res, sizeof(res)) != 0) _exit(2);
        } else if (cmd == CMD_EVAL_KEM) {
            kem_rec_t *rec = (kem_rec_t *)malloc(sizeof(kem_rec_t));
            eval_res_t res = {0, 0, 0, 0};
            if (!rec || read_all(rfd, rec, sizeof(kem_rec_t)) != 0) _exit(2);

            res.zcols = count_zero_cols(rec->pk);
            uint8_t ss1[SHARED_SECRET_BYTES], ss2[SHARED_SECRET_BYTES];
            uint8_t ct[CIPHERTEXT_BYTES];
            unsigned long long sl1 = 0, sl2 = 0, cl = 0;
            kem_enc(rec->pk, PUBLIC_KEY_BYTES, ss1, &sl1, ct, &cl);
            kem_dec(rec->sk, SECRET_KEY_BYTES, ct, CIPHERTEXT_BYTES, ss2, &sl2);
            if (memcmp(ss1, ss2, SHARED_SECRET_BYTES) != 0) res.rt_fail = 1;

            free(rec);
            if (write_all(wfd, &res, sizeof(res)) != 0) _exit(2);
        }
    }
    free(ek_ref);
    _exit(0);
}

typedef struct {
    pthread_barrier_t *bar;
    int is_kem;
    int tid;
    int trial;
    pke_rec_t *prec;
    kem_rec_t *krec;
} worker_arg_t;

static void *worker_fn(void *arg) {
    worker_arg_t *w = (worker_arg_t *)arg;
    pthread_barrier_wait(w->bar);
    if (w->is_kem) {
        unsigned long long pklen = 0, sklen = 0;
        w->krec->rc = kem_keygen(w->krec->pk, &pklen, w->krec->sk, &sklen);
    } else {
        for (size_t i = 0; i < SEED_BYTES; ++i) {
            w->prec->seed[i] = (uint8_t)((w->trial * 37 + w->tid * 13 + (int)i * 7) & 0xFF);
        }
        hep_qc_pke_keygen(w->prec->ek, w->prec->dk, w->prec->seed);
    }
    return NULL;
}

static int run_child(int is_kem, int warm, int nthreads, int trial,
                     pke_rec_t *precs, kem_rec_t *krecs) {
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
            uint8_t wseed[SEED_BYTES], wek[PUBLIC_KEY_BYTES], wdk[SEED_BYTES];
            memset(wseed, 0x55, sizeof(wseed));
            hep_qc_pke_keygen(wek, wdk, wseed);
        }
        pthread_barrier_t bar;
        pthread_barrier_init(&bar, NULL, (unsigned)nthreads);
        pthread_t *th = (pthread_t *)calloc((size_t)nthreads, sizeof(pthread_t));
        worker_arg_t *args = (worker_arg_t *)calloc((size_t)nthreads, sizeof(worker_arg_t));
        pke_rec_t *pb = is_kem ? NULL : (pke_rec_t *)calloc((size_t)nthreads, sizeof(pke_rec_t));
        kem_rec_t *kb = is_kem ? (kem_rec_t *)calloc((size_t)nthreads, sizeof(kem_rec_t)) : NULL;

        for (int i = 0; i < nthreads; ++i) {
            args[i].bar = &bar;
            args[i].is_kem = is_kem;
            args[i].tid = i;
            args[i].trial = trial;
            args[i].prec = is_kem ? NULL : &pb[i];
            args[i].krec = is_kem ? &kb[i] : NULL;
            if (pthread_create(&th[i], NULL, worker_fn, &args[i]) != 0) _exit(3);
        }
        for (int i = 0; i < nthreads; ++i) pthread_join(th[i], NULL);
        pthread_barrier_destroy(&bar);

        if (is_kem) {
            if (write_all(pfd[1], kb, (size_t)nthreads * sizeof(kem_rec_t)) != 0) _exit(4);
        } else {
            if (write_all(pfd[1], pb, (size_t)nthreads * sizeof(pke_rec_t)) != 0) _exit(4);
        }
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    int rerr = is_kem
        ? read_all(pfd[0], krecs, (size_t)nthreads * sizeof(kem_rec_t))
        : read_all(pfd[0], precs, (size_t)nthreads * sizeof(pke_rec_t));
    close(pfd[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || rerr != 0) return -1;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "usage: %s <label> <mode> <max_trials> <threads> <stop_hits>\n", argv[0]);
        return 2;
    }
    const char *label = argv[1];
    const char *mode = argv[2];
    int trials = atoi(argv[3]);
    int nthreads = atoi(argv[4]);
    int stop_hits = atoi(argv[5]);

    int is_kem = 0, warm = 0;
    if (strcmp(mode, "pke_single_ctrl") == 0) { is_kem = 0; warm = 0; nthreads = 1; }
    else if (strcmp(mode, "pke_warm_ctrl") == 0) { is_kem = 0; warm = 1; }
    else if (strcmp(mode, "pke_cold_race") == 0) { is_kem = 0; warm = 0; }
    else if (strcmp(mode, "kem_warm_ctrl") == 0) { is_kem = 1; warm = 1; }
    else if (strcmp(mode, "kem_cold_race") == 0) { is_kem = 1; warm = 0; }
    else { fprintf(stderr, "unknown mode: %s\n", mode); return 2; }

    unsigned char dseed[48];
    for (size_t i = 0; i < sizeof(dseed); ++i) dseed[i] = (unsigned char)(0x5C ^ (i * 19));
    if (init_random_number(&drng_algorithm, dseed, sizeof(dseed)) != 0) return 2;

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

    pke_rec_t *precs = is_kem ? NULL : (pke_rec_t *)calloc((size_t)nthreads, sizeof(pke_rec_t));
    kem_rec_t *krecs = is_kem ? (kem_rec_t *)calloc((size_t)nthreads, sizeof(kem_rec_t)) : NULL;

    int trials_run = 0, crashes = 0, rc_nz = 0, hit_trials = 0;
    int rt_fail = 0, pk_mm = 0, s_mm = 0, zcol_keys = 0, max_zcols = 0;

    for (int t = 0; t < trials; ++t) {
        trials_run++;
        if (run_child(is_kem, warm, nthreads, t, precs, krecs) != 0) {
            crashes++;
            continue;
        }
        int trial_hit = 0;
        for (int i = 0; i < nthreads; ++i) {
            uint8_t cmd = is_kem ? CMD_EVAL_KEM : CMD_EVAL_PKE;
            eval_res_t res;
            if (is_kem && krecs[i].rc != 0) rc_nz++;
            if (write_all(to_ver[1], &cmd, 1) != 0) return 2;
            if (is_kem) {
                if (write_all(to_ver[1], &krecs[i], sizeof(kem_rec_t)) != 0) return 2;
            } else {
                if (write_all(to_ver[1], &precs[i], sizeof(pke_rec_t)) != 0) return 2;
            }
            if (read_all(from_ver[0], &res, sizeof(res)) != 0) return 2;

            if (res.rt_fail) { rt_fail++; trial_hit = 1; }
            if (res.pk_mm) pk_mm++;
            if (res.s_mm) s_mm++;
            if (res.zcols > 0) zcol_keys++;
            if (res.zcols > max_zcols) max_zcols = res.zcols;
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

    printf("RESULT arch=%s mode=%s trials=%d threads=%d total=%d crashes=%d rc_nz=%d hit_trials=%d rt_fail=%d pk_mm=%d s_mm=%d zcol_keys=%d max_zcols=%d\n",
           label, mode, trials_run, nthreads, trials_run * nthreads, crashes, rc_nz,
           hit_trials, rt_fail, pk_mm, s_mm, zcol_keys, max_zcols);
    free(precs);
    free(krecs);
    return 0;
}
EOF

build_arch() {
    arch="$1"
    macro="$2"
    out="$3"
    "$COMPILER" -std=c99 -O3 -w -D_GNU_SOURCE -D"$macro"=1 -pthread \
        -I"$IMPL/common" -I"$IMPL/common/hep-qc-1" \
        -I"$IMPL/$arch" -I"$IMPL/$arch/hep-qc-1" \
        -I"$AUX_DIR" -I"$DRNG_DIR" \
        -Wl,--wrap=get_random_number \
        "$WORK/driver.c" \
        "$IMPL/$arch/KEM_HEP_QC.c" "$IMPL/$arch/PKE_HEP_QC.c" \
        "$IMPL/common/code.c" "$IMPL/common/crypto_memset.c" \
        "$IMPL/common/fft.c" "$IMPL/common/gf.c" "$IMPL/common/gf2x.c" \
        "$IMPL/common/parsing.c" "$IMPL/common/reed_muller.c" \
        "$IMPL/common/reed_solomon.c" "$IMPL/common/symmetric.c" \
        "$IMPL/common/vector.c" \
        "$AUX_DIR/auxfunc.c" "$DRNG_DIR/drng.c" \
        -o "$out"
}

build_arch ref HEP_QC_ARCH_REF "$WORK/hep1_ref" &
bp1=$!
build_arch x86_64 HEP_QC_ARCH_X86_64 "$WORK/hep1_x86_64" &
bp2=$!
wait "$bp1" || bad "ref hep-qc-1 build failed"
wait "$bp2" || bad "x86_64 hep-qc-1 build failed"

get_kv() {
    printf '%s\n' "$1" | sed -n "s/.* $2=\([0-9][0-9]*\).*/\1/p"
}

run_suite() {
    arch="$1"
    bin="$2"
    log="$3"
    : >"$log"

    o_ps="$("$bin" "$arch" pke_single_ctrl 2 1 0)"
    printf '%s\n' "$o_ps" >>"$log"
    [ "$(get_kv "$o_ps" crashes)" = 0 ] && [ "$(get_kv "$o_ps" rt_fail)" = 0 ] &&
        [ "$(get_kv "$o_ps" pk_mm)" = 0 ] && [ "$(get_kv "$o_ps" s_mm)" = 0 ] ||
        { cat "$log"; bad "$arch pke_single_ctrl failed"; }

    o_pw="$("$bin" "$arch" pke_warm_ctrl 2 8 0)"
    printf '%s\n' "$o_pw" >>"$log"
    [ "$(get_kv "$o_pw" crashes)" = 0 ] && [ "$(get_kv "$o_pw" rt_fail)" = 0 ] &&
        [ "$(get_kv "$o_pw" pk_mm)" = 0 ] && [ "$(get_kv "$o_pw" s_mm)" = 0 ] ||
        { cat "$log"; bad "$arch pke_warm_ctrl failed"; }

    o_pc="$("$bin" "$arch" pke_cold_race 15 8 3)"
    printf '%s\n' "$o_pc" >>"$log"
    [ "$(get_kv "$o_pc" crashes)" = 0 ] && [ "$(get_kv "$o_pc" s_mm)" = 0 ] &&
        [ "$(get_kv "$o_pc" rt_fail)" -ge 1 ] && [ "$(get_kv "$o_pc" pk_mm)" -ge 1 ] &&
        [ "$(get_kv "$o_pc" zcol_keys)" -ge 1 ] ||
        { cat "$log"; bad "$arch pke_cold_race did not confirm G_mask corruption with intact s ($o_pc)"; }

    o_kw="$("$bin" "$arch" kem_warm_ctrl 2 8 0)"
    printf '%s\n' "$o_kw" >>"$log"
    [ "$(get_kv "$o_kw" crashes)" = 0 ] && [ "$(get_kv "$o_kw" rt_fail)" = 0 ] &&
        [ "$(get_kv "$o_kw" zcol_keys)" = 0 ] ||
        { cat "$log"; bad "$arch kem_warm_ctrl failed"; }

    o_kc="$("$bin" "$arch" kem_cold_race 15 8 3)"
    printf '%s\n' "$o_kc" >>"$log"
    [ "$(get_kv "$o_kc" crashes)" = 0 ] && [ "$(get_kv "$o_kc" rc_nz)" = 0 ] &&
        [ "$(get_kv "$o_kc" rt_fail)" -ge 1 ] && [ "$(get_kv "$o_kc" zcol_keys)" -ge 1 ] ||
        { cat "$log"; bad "$arch kem_cold_race did not confirm silent rc=0 KEM round-trip failure ($o_kc)"; }
}

run_suite ref "$WORK/hep1_ref" "$WORK/ref.log" &
p1=$!
run_suite x86_64 "$WORK/hep1_x86_64" "$WORK/x86_64.log" &
p2=$!
rc1=0; rc2=0
wait "$p1" || rc1=$?
wait "$p2" || rc2=$?
[ -f "$WORK/ref.log" ] && cat "$WORK/ref.log"
[ -f "$WORK/x86_64.log" ] && cat "$WORK/x86_64.log"
[ "$rc1" = 0 ] && [ "$rc2" = 0 ] || exit 1

printf 'CONFIRMED %s: cold-start code_generator_matrix() race silently returns rc=0 with corrupted G_mask and failed PKE/KEM round-trips in both ref and x86_64 hep-qc-1 while s = x + y*h stays intact (s_mm=0) and all single-thread/pre-warmed controls pass\n' "$ID"
exit 0
