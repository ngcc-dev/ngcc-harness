/* sign-12 cold-start concurrency witness (Galas reference).
 * Built from the unmodified sources; this file includes ngcc/SIG_AlgorithmInstance.c so that the attacker
 * side can use its signature-layout helpers.  The ICCS DRBG is serialised (-Wl,--wrap=get_random_number).
 *
 *   sign <trials> <parallel> [serial]   each trial is a fresh child process whose first two library calls are
 *                                       sig_sign of two messages with one key, on two threads at once
 *                                       ("serial": one after the other).  Outputs are compared with the
 *                                       deterministic signatures.  For every returned signature that differs
 *                                       (rc = 0), the attacker combines it with the deterministic signature on
 *                                       the same message, solves for the key from the two VOLE openings, checks
 *                                       it against pk, and signs a new message with it.
 *   verify <trials> <parallel> [serial] first two calls are sig_verify of the two honest signatures; afterwards
 *                                       the child verifies them again and verifies sig0 on msg1.
 * Prints one summary line starting with S or V. */
#define _GNU_SOURCE
#include "SIG_AlgorithmInstance.c"
#include <pthread.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

int __real_get_random_number(DRNG_ctx *, unsigned char *, unsigned long long);
static pthread_mutex_t drbg_lock = PTHREAD_MUTEX_INITIALIZER;
int __wrap_get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long b)
{
    pthread_mutex_lock(&drbg_lock);
    int r = __real_get_random_number(d, o, b);
    pthread_mutex_unlock(&drbg_lock);
    return r;
}

#define MAXSN 70000
#define MAXDEV 8
typedef unsigned long long ull;
struct shared {
    unsigned char pk[128], sk[128], ref[2][MAXSN], msg[2][48];
    ull pkl, skl, refl[2];
    int setup_ok;
    long n_same, n_err, n_dev, n_mixed, n_after_bad, n_wrong_acc, n_rej, n_crash;
    int ndev, dev_t[MAXDEV];
    unsigned char dev[MAXDEV][MAXSN];
};
static struct shared *S;
static int vmode, serial;
static int rc[2];
static unsigned char *out[2];
static ull outl[2];
static pthread_barrier_t bar;

static void call(int t)
{
    if (vmode) rc[t] = sig_verify(S->pk, S->pkl, S->ref[t], S->refl[t], S->msg[t], 48);
    else { outl[t] = MAXSN; rc[t] = sig_sign(S->sk, S->skl, S->msg[t], 48, out[t], &outl[t]); }
}
static void *thr(void *a) { int t = (int)(long)a; pthread_barrier_wait(&bar); call(t); return NULL; }

static void trial(void)   /* runs in a fresh child; first library calls of the process */
{
    out[0] = malloc(MAXSN); out[1] = malloc(MAXSN);
    if (serial) { call(0); call(1); }
    else {
        pthread_t th[2];
        pthread_attr_t at;
        pthread_attr_init(&at);
        pthread_attr_setstacksize(&at, 64u << 20);
        pthread_barrier_init(&bar, NULL, 2);
        for (long t = 0; t < 2; t++) pthread_create(&th[t], &at, thr, (void *)t);
        for (int t = 0; t < 2; t++) pthread_join(th[t], NULL);
    }
    if (vmode) {
        int after = sig_verify(S->pk, S->pkl, S->ref[0], S->refl[0], S->msg[0], 48) |
                    sig_verify(S->pk, S->pkl, S->ref[1], S->refl[1], S->msg[1], 48);
        int wrong = sig_verify(S->pk, S->pkl, S->ref[0], S->refl[0], S->msg[1], 48) == 0;
        __atomic_fetch_add(rc[0] || rc[1] ? &S->n_rej : &S->n_same, 1, __ATOMIC_SEQ_CST);
        if ((rc[0] || rc[1]) && after) __atomic_fetch_add(&S->n_after_bad, 1, __ATOMIC_SEQ_CST);
        if (wrong) __atomic_fetch_add(&S->n_wrong_acc, 1, __ATOMIC_SEQ_CST);
        return;
    }
    int same = 0, err = 0, dev = 0;
    for (int t = 0; t < 2; t++) {
        if (rc[t]) { err++; continue; }
        if (outl[t] == S->refl[t] && !memcmp(out[t], S->ref[t], outl[t])) { same++; continue; }
        dev++;
        int k = __atomic_fetch_add(&S->ndev, 1, __ATOMIC_SEQ_CST);
        if (k < MAXDEV) { memcpy(S->dev[k], out[t], outl[t]); S->dev_t[k] = t; }
    }
    if (same == 2) __atomic_fetch_add(&S->n_same, 1, __ATOMIC_SEQ_CST);
    if (err) __atomic_fetch_add(&S->n_err, 1, __ATOMIC_SEQ_CST);
    if (dev) __atomic_fetch_add(&S->n_dev, 1, __ATOMIC_SEQ_CST);
    if (err) {   /* does the failure persist in this process? */
        ull l = MAXSN;
        if (sig_sign(S->sk, S->skl, S->msg[0], 48, out[0], &l) != 0) __atomic_fetch_add(&S->n_after_bad, 1, __ATOMIC_SEQ_CST);
    }
}

/* attacker: key from the deterministic signature and a differing signature on the same message */
static int recover(const unsigned char *s1, const unsigned char *s2, uint8_t *k)
{
    const galas_paramset_t *ps = active_ps();
    unsigned lambda = ps->p.lambda, lb = lambda / 8, eb = ell_hat_bytes(lambda);
    const galas_owf_params *P = galas_owf_params_for(lambda);
    gf_ctx ctx;
    gf_init(&ctx, lambda);
    uint8_t *qb[2];
    uint8_t **q[2];
    const unsigned char *s[2] = { s1, s2 };
    for (int j = 0; j < 2; j++) {
        uint8_t iv[GALAS_IV_SIZE], hcom[2 * GALAS_MAX_LAMBDA_BYTES];
        uint16_t id[GALAS_MAX_TAU];
        hash_iv_from_pre(iv, s[j] + sig_off_iv_pre(ps), lambda);
        if (!galas_decode_all_chall_3(id, s[j] + sig_off_delta(ps), ps)) return 0;
        qb[j] = calloc(lambda, eb);
        q[j] = malloc(lambda * sizeof(uint8_t *));
        for (unsigned i = 0; i < lambda; i++) q[j][i] = qb[j] + (size_t)i * eb;
        if (!galas_vole_reconstruct(hcom, q[j], iv, id, s[j] + sig_off_decom(ps), s[j], ell_hat_bits(lambda), ps))
            return 0;
    }
    const uint8_t *d = s1 + sig_off_d(ps);
    int ok = 0;
    for (unsigned i = 0; i < lambda && !ok; i++) {   /* q1_i ^ q2_i = u wherever the two deltas differ */
        uint8_t y[GALAS_MAX_LAMBDA_BYTES];
        for (unsigned b = 0; b < lb; b++) k[b] = d[b] ^ q[0][i][b] ^ q[1][i][b];
        ok = galas_owf_eval(P, &ctx, y, S->pk, k) == 0 && !memcmp(y, S->pk + lb, lb);
    }
    for (int j = 0; j < 2; j++) { free(qb[j]); free(q[j]); }
    return ok;
}

int main(int argc, char **argv)
{
    if (argc < 4) return 2;
    vmode = !strcmp(argv[1], "verify");
    int trials = atoi(argv[2]), par = atoi(argv[3]);
    serial = argc > 4 && !strcmp(argv[4], "serial");
    S = mmap(NULL, sizeof *S, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (S == MAP_FAILED) return 2;
    if (fork() == 0) {   /* setup in a child, so the parent never initialises the lazy tables */
        unsigned char seed[32] = "sign-12 cold-start witness key";
        galas_set_kat_seed(seed, sizeof seed);
        S->pkl = S->skl = 0;
        if (sig_keygen(S->pk, &S->pkl, S->sk, &S->skl)) _exit(1);
        for (int t = 0; t < 2; t++) {
            for (int i = 0; i < 48; i++) S->msg[t][i] = (unsigned char)(t * 77 + i);
            S->refl[t] = MAXSN;
            if (sig_sign(S->sk, S->skl, S->msg[t], 48, S->ref[t], &S->refl[t]) ||
                sig_verify(S->pk, S->pkl, S->ref[t], S->refl[t], S->msg[t], 48)) _exit(1);
        }
        S->setup_ok = 1;
        _exit(0);
    }
    wait(NULL);
    if (!S->setup_ok) { puts("setup failed"); return 3; }
    int running = 0;
    for (int i = 0; i < trials; i++) {
        if (running == par) {
            int st;
            wait(&st);
            running--;
            if (!WIFEXITED(st)) S->n_crash++;
        }
        if (fork() == 0) { trial(); _exit(0); }
        running++;
    }
    while (running--) { int st; wait(&st); if (!WIFEXITED(st)) S->n_crash++; }
    if (vmode) {
        printf("V %d %ld %ld %ld %ld %ld\n", trials, S->n_same, S->n_rej, S->n_after_bad, S->n_wrong_acc, S->n_crash);
        return 0;
    }
    /* attacker side, for each differing rc = 0 signature */
    int nd = S->ndev < MAXDEV ? S->ndev : MAXDEV, keys = 0, forged = 0, keq = 0;
    const galas_paramset_t *ps = active_ps();
    unsigned lb = ps->p.lambda / 8;
    for (int j = 0; j < nd; j++) {
        uint8_t k[GALAS_MAX_LAMBDA_BYTES];
        int t = S->dev_t[j];
        if (!recover(S->ref[t], S->dev[j], k)) continue;
        keys++;
        keq += !memcmp(k, S->sk + lb, lb);
        unsigned char sk2[128], m[48] = "sign-12 message the key owner never signed", *sg = malloc(MAXSN);
        ull l = MAXSN;
        memcpy(sk2, S->pk, lb);             /* sk = x || k, x is public */
        memcpy(sk2 + lb, k, lb);
        if (!sig_sign(sk2, S->skl, m, 48, sg, &l) && !sig_verify(S->pk, S->pkl, sg, l, m, 48)) forged++;
        free(sg);
    }
    printf("S %d %ld %ld %ld %ld %ld %d %d %d %d\n", trials, S->n_same, S->n_err, S->n_after_bad, S->n_dev, S->n_crash,
           S->ndev, keys, keq, forged);
    return 0;
}
