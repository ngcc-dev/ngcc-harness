#!/usr/bin/env sh
# sign-04-8 (GH #367): CEDRUS-alpha wots.c:110-129 lazily initializes
# `static int done = 0;` and `static wots_uint_t dp[SPX_WOTS_LEN+1][SPX_WOTS_S+1];`
# without synchronization inside encode(), followed by `assert(t != -1);` at
# wots.c:146 (active in all shipped Makefiles).
#
# Reached from sig_verify, sig_sign, and sig_keygen across all 16 submitted
# CEDRUS-alpha trees (byte-identical wots.c). Concurrent cold-start calls abort
# with SIGABRT at wots.c:146 or leave dp[][] permanently poisoned so subsequent
# single-threaded verifications reject valid signatures, while preserving the
# constant WOTS+ sum and injectivity (0 invalid/forged accepts).
#
# Verifies:
#   1. Source audit across all 16 CEDRUS-alpha trees (byte-identical wots.c,
#      unsynchronized done/dp + assert(t!=-1), API reachability, no -DNDEBUG).
#   2. Unmodified CEDRUSALPHA-160f Reference (-O2, -lpthread, no sanitizers):
#      - warm-up control (8 threads after 1 warm-up call: 100% valid ok,
#        0 invalid accepts);
#      - 25 fresh cold-start 8-thread sig_verify subprocesses (concurrent valid
#        + invalid checks + post-race single-threaded valid and mutated checks):
#        requires SIGABRT or permanent dp[][] poisoning, with 0 invalid accepts.
#   3. pthread_once-fixed cold-start control across 10 fresh 8-thread
#      subprocesses: requires 0 aborts, 0 concurrent fails, 0 poisoning, and
#      0 invalid accepts.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-04-8
bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"; exit 1; }

command -v gcc >/dev/null 2>&1 || { printf 'SKIP %s: gcc unavailable\n' "$ID"; exit 77; }
command -v python3 >/dev/null 2>&1 || { printf 'SKIP %s: python3 unavailable\n' "$ID"; exit 77; }
ncpu=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
[ "$ncpu" -ge 2 ] || { printf 'SKIP %s: at least 2 CPUs required\n' "$ID"; exit 77; }

IMPL="$ROOT/sign-04/Implementations"
REF160="$IMPL/Reference_Implementation/CEDRUSALPHA-160f"
[ -d "$REF160" ] || bad "CEDRUSALPHA-160f reference tree not found under $IMPL"

# 1. Source audit across all 16 CEDRUS-alpha trees
count=0
for kind in Reference_Implementation Optimized_Implementation; do
    for param in 160f 160s 256f 256s 384f 384s 512f 512s; do
        d="$IMPL/$kind/CEDRUSALPHA-$param"
        [ -f "$d/wots.c" ] || bad "missing $d/wots.c"
        cmp -s "$REF160/wots.c" "$d/wots.c" || bad "wots.c differs in $kind/CEDRUSALPHA-$param"
        grep -qF 'wots_pk_from_sig(' "$d/sign.c" || bad "missing wots_pk_from_sig in $d/sign.c"
        grep -qF 'merkle_sign(' "$d/sign.c" || bad "missing merkle_sign in $d/sign.c"
        grep -qF 'merkle_gen_root(' "$d/sign.c" || bad "missing merkle_gen_root in $d/sign.c"
        grep -qF 'chain_lengths(' "$d/merkle.c" || bad "missing chain_lengths in $d/merkle.c"
        ! grep -qF -- '-DNDEBUG' "$d/Makefile" || bad "unexpected -DNDEBUG in $d/Makefile"
        count=$((count + 1))
    done
done
[ "$count" -eq 16 ] || bad "expected 16 CEDRUS-alpha trees, checked $count"

grep -qF 'static int done = 0;' "$REF160/wots.c" &&
grep -qF 'static wots_uint_t dp[SPX_WOTS_LEN + 1][SPX_WOTS_S + 1];' "$REF160/wots.c" &&
grep -qF 'if (!done)' "$REF160/wots.c" &&
grep -qF 'done = 1;' "$REF160/wots.c" &&
grep -qF 'assert(t!=-1);' "$REF160/wots.c" ||
    bad "expected unsynchronized done/dp/assert constructs not found in wots.c"

printf 'source_audit: OK (16/16 CEDRUS-alpha trees share byte-identical wots.c with unsynchronized done/dp and active assert(t!=-1); reachable via sig_verify, sig_sign, sig_keygen)\n'

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign04_8.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

# Prepare pthread_once-fixed copy of Reference_Implementation/CEDRUSALPHA-160f
cp -R "$REF160" "$tmp/pat"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp/pat/wots.c" <<'PY'
import sys

path = sys.argv[1]
raw = open(path, "rb").read()
nl = "\r\n" if b"\r\n" in raw else "\n"
src = raw.decode("utf-8").replace("\r\n", "\n")

old_inc = "#include <assert.h>\n"
new_inc = "#include <assert.h>\n#include <pthread.h>\n"
assert old_inc in src, "missing assert.h include"
src = src.replace(old_inc, new_inc, 1)

old_block = """void encode(unsigned int *out, wots_uint_t *x, int l)
{

    static int done = 0;
    static wots_uint_t dp[SPX_WOTS_LEN + 1][SPX_WOTS_S + 1];
    int s = SPX_WOTS_S;


    if (!done)
    {

        wots_uint_set1(&dp[0][0]);
        for (int i = 1; i <= l; i++)
            for (int j = 0; j <= s; j++)
            {
                wots_uint_set0(&dp[i][j]);
                int w = (int)wots_w[i-1];
                for (int k = 0; k < w && k <= j; k++)
                    wots_uint_add(&dp[i][j], (const wots_uint_t *)&dp[i][j], (const wots_uint_t *)&dp[i - 1][j - k]);
            }

        done = 1;
    }"""

new_block = """static wots_uint_t dp[SPX_WOTS_LEN + 1][SPX_WOTS_S + 1];
static pthread_once_t dp_once = PTHREAD_ONCE_INIT;

static void init_dp(void)
{
    int s = SPX_WOTS_S;
    wots_uint_set1(&dp[0][0]);
    for (int i = 1; i <= SPX_WOTS_LEN; i++)
        for (int j = 0; j <= s; j++)
        {
            wots_uint_set0(&dp[i][j]);
            int w = (int)wots_w[i - 1];
            for (int k = 0; k < w && k <= j; k++)
                wots_uint_add(&dp[i][j], (const wots_uint_t *)&dp[i][j], (const wots_uint_t *)&dp[i - 1][j - k]);
        }
}

void encode(unsigned int *out, wots_uint_t *x, int l)
{
    int s = SPX_WOTS_S;
    pthread_once(&dp_once, init_dp);"""

assert old_block in src, "expected encode() lazy-init block not found"
src = src.replace(old_block, new_block, 1)
open(path, "wb").write(src.replace("\n", nl).encode("utf-8"))
PY

# Driver C harness exercising public SIG_AlgorithmInstance API
cat >"$tmp/race_drv.c" <<'C'
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include "drng.h"
#include "SIG_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

#define NTHREADS 8
#define MSG_LEN 64
#define POST_INVALID_CHECKS 20

static void disable_coredumps(void) {
    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &rl);
#if defined(__linux__) && defined(PR_SET_DUMPABLE)
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

typedef struct {
    unsigned char *pk;
    unsigned long long pk_len;
    unsigned char *sig;
    unsigned char *sig_bad;
    unsigned long long sig_len;
    unsigned char msg[MSG_LEN];
    unsigned char msg_bad[MSG_LEN];
} vec_t;

static int vec_alloc(vec_t *v) {
    v->pk_len = sig_get_pk_len_bytes();
    v->sig_len = sig_get_sn_len_bytes();
    v->pk = (unsigned char *)calloc(v->pk_len, 1);
    v->sig = (unsigned char *)calloc(v->sig_len, 1);
    v->sig_bad = (unsigned char *)calloc(v->sig_len, 1);
    return (v->pk && v->sig && v->sig_bad) ? 0 : -1;
}

static void vec_free(vec_t *v) {
    free(v->pk);
    free(v->sig);
    free(v->sig_bad);
}

static int gen_vec(const char *path) {
    vec_t v;
    if (vec_alloc(&v) != 0) return 2;
    unsigned long long sk_len = sig_get_sk_len_bytes();
    unsigned char *sk = (unsigned char *)calloc(sk_len, 1);
    if (!sk) return 2;

    unsigned char seed[64];
    for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(0x31u + (unsigned)i * 7u);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    for (int i = 0; i < MSG_LEN; i++) v.msg[i] = (unsigned char)(0xA0u + (unsigned)i);
    memcpy(v.msg_bad, v.msg, MSG_LEN);
    v.msg_bad[0] ^= 0x01u;

    unsigned long long pk_out = v.pk_len, sk_out = sk_len, sig_out = v.sig_len;
    if (sig_keygen(v.pk, &pk_out, sk, &sk_out) != 0) return 3;
    if (sig_sign(sk, sk_out, v.msg, MSG_LEN, v.sig, &sig_out) != 0) return 4;
    if (pk_out != v.pk_len || sig_out != v.sig_len) return 5;

    memcpy(v.sig_bad, v.sig, v.sig_len);
    v.sig_bad[v.sig_len / 2] ^= 0x80u;

    if (sig_verify(v.pk, v.pk_len, v.sig, v.sig_len, v.msg, MSG_LEN) != 0) return 6;
    if (sig_verify(v.pk, v.pk_len, v.sig_bad, v.sig_len, v.msg, MSG_LEN) == 0) return 7;
    if (sig_verify(v.pk, v.pk_len, v.sig, v.sig_len, v.msg_bad, MSG_LEN) == 0) return 8;

    FILE *fp = fopen(path, "wb");
    if (!fp) return 9;
    if (fwrite(v.pk, 1, v.pk_len, fp) != v.pk_len ||
        fwrite(v.sig, 1, v.sig_len, fp) != v.sig_len ||
        fwrite(v.sig_bad, 1, v.sig_len, fp) != v.sig_len ||
        fwrite(v.msg, 1, MSG_LEN, fp) != MSG_LEN ||
        fwrite(v.msg_bad, 1, MSG_LEN, fp) != MSG_LEN) {
        fclose(fp);
        return 10;
    }
    fclose(fp);
    free(sk);
    vec_free(&v);
    return 0;
}

static int load_vec(const char *path, vec_t *v) {
    if (vec_alloc(v) != 0) return -1;
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    int ok = (fread(v->pk, 1, v->pk_len, fp) == v->pk_len &&
              fread(v->sig, 1, v->sig_len, fp) == v->sig_len &&
              fread(v->sig_bad, 1, v->sig_len, fp) == v->sig_len &&
              fread(v->msg, 1, MSG_LEN, fp) == MSG_LEN &&
              fread(v->msg_bad, 1, MSG_LEN, fp) == MSG_LEN);
    fclose(fp);
    return ok ? 0 : -1;
}

typedef struct {
    int tid;
    pthread_barrier_t *bar;
    const vec_t *v;
    int valid_fail;
    int invalid_acc;
} worker_ctx_t;

static void *verify_worker(void *arg) {
    worker_ctx_t *ctx = (worker_ctx_t *)arg;
    const vec_t *v = ctx->v;
    /* 6 threads verify valid sig, 2 threads verify invalid sig/msg simultaneously at cold start */
    pthread_barrier_wait(ctx->bar);
    if (ctx->tid < 6) {
        if (sig_verify(v->pk, v->pk_len, v->sig, v->sig_len, v->msg, MSG_LEN) != 0)
            ctx->valid_fail++;
    } else if (ctx->tid == 6) {
        if (sig_verify(v->pk, v->pk_len, v->sig_bad, v->sig_len, v->msg, MSG_LEN) == 0)
            ctx->invalid_acc++;
    } else {
        if (sig_verify(v->pk, v->pk_len, v->sig, v->sig_len, v->msg_bad, MSG_LEN) == 0)
            ctx->invalid_acc++;
    }
    return NULL;
}

static int run_one(const char *mode, const char *path) {
    vec_t v;
    if (load_vec(path, &v) != 0) return 2;

    if (strcmp(mode, "warm") == 0) {
        if (sig_verify(v.pk, v.pk_len, v.sig, v.sig_len, v.msg, MSG_LEN) != 0) {
            vec_free(&v);
            return 3;
        }
    } else if (strcmp(mode, "cold") != 0) {
        vec_free(&v);
        return 2;
    }

    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, NTHREADS);
    pthread_t th[NTHREADS];
    worker_ctx_t ctx[NTHREADS];
    for (int t = 0; t < NTHREADS; t++) {
        ctx[t].tid = t;
        ctx[t].bar = &bar;
        ctx[t].v = &v;
        ctx[t].valid_fail = 0;
        ctx[t].invalid_acc = 0;
        if (pthread_create(&th[t], NULL, verify_worker, &ctx[t]) != 0) return 4;
    }
    int conc_valid_fail = 0, conc_invalid_acc = 0;
    for (int t = 0; t < NTHREADS; t++) {
        pthread_join(th[t], NULL);
        conc_valid_fail += ctx[t].valid_fail;
        conc_invalid_acc += ctx[t].invalid_acc;
    }
    pthread_barrier_destroy(&bar);

    /* Post-race single-threaded checks: detect permanent dp[][] poisoning and verify forgery resistance */
    int post_valid_fail = (sig_verify(v.pk, v.pk_len, v.sig, v.sig_len, v.msg, MSG_LEN) != 0) ? 1 : 0;
    int post_invalid_acc = 0;
    unsigned char *mut_sig = (unsigned char *)malloc(v.sig_len);
    unsigned char mut_msg[MSG_LEN];
    if (!mut_sig) return 5;
    for (int i = 0; i < POST_INVALID_CHECKS; i++) {
        memcpy(mut_sig, v.sig, v.sig_len);
        memcpy(mut_msg, v.msg, MSG_LEN);
        if ((i & 1) == 0) {
            size_t pos = ((size_t)i * 7919u + 17u) % (size_t)v.sig_len;
            mut_sig[pos] ^= (unsigned char)(1u << (i & 7));
        } else {
            mut_msg[(size_t)i % MSG_LEN] ^= (unsigned char)(1u << (i & 7));
        }
        if (sig_verify(v.pk, v.pk_len, mut_sig, v.sig_len, mut_msg, MSG_LEN) == 0)
            post_invalid_acc++;
    }
    free(mut_sig);
    vec_free(&v);

    printf("SURVIVED conc_valid_fail=%d conc_invalid_acc=%d post_valid_fail=%d post_invalid_acc=%d\n",
           conc_valid_fail, conc_invalid_acc, post_valid_fail, post_invalid_acc);
    return 0;
}

static int run_batch_exec(const char *self, const char *mode, const char *vec_path,
                          int runs, const char *label) {
    int aborts = 0, other_crash = 0, survived = 0, poisoned = 0;
    int conc_fail_runs = 0, conc_invalid_acc = 0, post_invalid_acc = 0;

    for (int r = 0; r < runs; r++) {
        int pfd[2];
        if (pipe(pfd) != 0) return 2;
        pid_t pid = fork();
        if (pid < 0) return 2;
        if (pid == 0) {
            int devnull = open("/dev/null", O_WRONLY);
            close(pfd[0]);
            dup2(pfd[1], STDOUT_FILENO);
            close(pfd[1]);
            if (devnull >= 0) {
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
            char *args[4];
            args[0] = (char *)self;
            args[1] = (char *)mode;
            args[2] = (char *)vec_path;
            args[3] = NULL;
            execv(self, args);
            _exit(127);
        }
        close(pfd[1]);
        char buf[256];
        size_t pos = 0;
        ssize_t n;
        while ((n = read(pfd[0], buf + pos, sizeof(buf) - 1 - pos)) > 0)
            pos += (size_t)n;
        buf[pos] = '\0';
        close(pfd[0]);

        int st = 0;
        if (waitpid(pid, &st, 0) < 0) return 2;
        if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
            int cvf = -1, cia = -1, pvf = -1, pia = -1;
            if (sscanf(buf, "SURVIVED conc_valid_fail=%d conc_invalid_acc=%d post_valid_fail=%d post_invalid_acc=%d",
                       &cvf, &cia, &pvf, &pia) != 4) {
                fprintf(stderr, "%s: unparseable child output: %s\n", label, buf);
                return 3;
            }
            survived++;
            if (cvf > 0) conc_fail_runs++;
            if (pvf > 0) poisoned++;
            conc_invalid_acc += cia;
            post_invalid_acc += pia;
        } else if (WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT) {
            aborts++;
        } else {
            other_crash++;
        }
    }

    printf("%s: runs=%d aborts=%d poisoned=%d conc_valid_fail_runs=%d survived=%d other_crash=%d conc_invalid_acc=%d post_invalid_acc=%d\n",
           label, runs, aborts, poisoned, conc_fail_runs, survived, other_crash, conc_invalid_acc, post_invalid_acc);
    return 0;
}

int main(int argc, char **argv) {
    disable_coredumps();
    if (argc == 3 && strcmp(argv[1], "gen") == 0)
        return gen_vec(argv[2]);
    if (argc == 3 && (strcmp(argv[1], "warm") == 0 || strcmp(argv[1], "cold") == 0))
        return run_one(argv[1], argv[2]);
    if (argc == 6 && strcmp(argv[1], "batch") == 0)
        return run_batch_exec(argv[0], argv[2], argv[3], atoi(argv[4]), argv[5]);
    return 2;
}
C

build_drv() {
    srcdir=$1 out=$2
    gcc -O2 -w -DPARAMS=cedrusa-sm3-160f -I"$srcdir" \
        "$tmp/race_drv.c" \
        "$srcdir/address.c" "$srcdir/auxfunc.c" "$srcdir/drng.c" \
        "$srcdir/fors.c" "$srcdir/hash_sm3.c" "$srcdir/merkle.c" \
        "$srcdir/randombytes.c" "$srcdir/SIG_AlgorithmInstance.c" \
        "$srcdir/sign.c" "$srcdir/thash_sm3_simple.c" \
        "$srcdir/utils.c" "$srcdir/utilsx1.c" "$srcdir/wots.c" "$srcdir/wotsx1.c" \
        -lpthread -o "$out"
}

build_drv "$REF160" "$tmp/drv_unpatched"
build_drv "$tmp/pat" "$tmp/drv_patched"

# Generate valid keypair + signature vector in a clean process
"$tmp/drv_unpatched" gen "$tmp/vec.bin" || bad "vector generation failed"

run_batch() {
    bin=$1 mode=$2 runs=$3 label=$4
    out=$("$bin" batch "$mode" "$tmp/vec.bin" "$runs" "$label") || bad "$label: batch execution failed"
    printf '%s\n' "$out"
    BATCH_ABORTS=$(printf '%s\n' "$out" | sed -n 's/.*aborts=\([0-9]*\).*/\1/p')
    BATCH_OTHER=$(printf '%s\n' "$out" | sed -n 's/.*other_crash=\([0-9]*\).*/\1/p')
    BATCH_POISONED=$(printf '%s\n' "$out" | sed -n 's/.*poisoned=\([0-9]*\).*/\1/p')
    BATCH_CONC_FAIL=$(printf '%s\n' "$out" | sed -n 's/.*conc_valid_fail_runs=\([0-9]*\).*/\1/p')
    BATCH_CONC_INV=$(printf '%s\n' "$out" | sed -n 's/.*conc_invalid_acc=\([0-9]*\).*/\1/p')
    BATCH_POST_INV=$(printf '%s\n' "$out" | sed -n 's/.*post_invalid_acc=\([0-9]*\).*/\1/p')
    [ -n "$BATCH_ABORTS" ] && [ -n "$BATCH_OTHER" ] && [ -n "$BATCH_POISONED" ] &&
    [ -n "$BATCH_CONC_FAIL" ] && [ -n "$BATCH_CONC_INV" ] && [ -n "$BATCH_POST_INV" ] ||
        bad "$label: unparseable summary '$out'"
}

# 2. Warm-up control on unmodified binary (3 runs x 8 threads)
run_batch "$tmp/drv_unpatched" warm 3 "warm_control_unpatched"
[ "$BATCH_ABORTS" -eq 0 ] && [ "$BATCH_OTHER" -eq 0 ] && [ "$BATCH_POISONED" -eq 0 ] &&
[ "$BATCH_CONC_FAIL" -eq 0 ] && [ "$BATCH_CONC_INV" -eq 0 ] && [ "$BATCH_POST_INV" -eq 0 ] ||
    bad "warm-up control failed unexpectedly"

# 3. Cold-start concurrent sig_verify on unmodified CEDRUSALPHA-160f (-O2, 25 runs x 8 threads)
run_batch "$tmp/drv_unpatched" cold 25 "cold_unpatched_O2"
[ "$BATCH_OTHER" -eq 0 ] || bad "unexpected non-SIGABRT failure ($BATCH_OTHER) in cold_unpatched_O2"
[ "$BATCH_CONC_INV" -eq 0 ] && [ "$BATCH_POST_INV" -eq 0 ] ||
    bad "unexpected invalid signature acceptance under race (conc=$BATCH_CONC_INV post=$BATCH_POST_INV)"
[ $((BATCH_ABORTS + BATCH_POISONED)) -gt 0 ] ||
    bad "cold-start race did not trigger SIGABRT or dp[][] poisoning in 25 runs"
UNPATCHED_ABORTS=$BATCH_ABORTS
UNPATCHED_POISONED=$BATCH_POISONED

# 4. Cold-start concurrent sig_verify on pthread_once-fixed control (10 runs x 8 threads)
run_batch "$tmp/drv_patched" cold 10 "cold_patched_pthread_once"
[ "$BATCH_ABORTS" -eq 0 ] && [ "$BATCH_OTHER" -eq 0 ] && [ "$BATCH_POISONED" -eq 0 ] &&
[ "$BATCH_CONC_FAIL" -eq 0 ] && [ "$BATCH_CONC_INV" -eq 0 ] && [ "$BATCH_POST_INV" -eq 0 ] ||
    bad "pthread_once-fixed cold-start control failed"

printf 'CONFIRMED %s: cold-start 8-thread CEDRUSALPHA-160f (-O2) hit %d/25 SIGABRT and %d/25 permanently poisoned dp[][] (0 invalid accepts), while warm-up (3/3) and pthread_once cold-start (10/10) controls ran cleanly\n' \
    "$ID" "$UNPATCHED_ABORTS" "$UNPATCHED_POISONED"
exit 0
