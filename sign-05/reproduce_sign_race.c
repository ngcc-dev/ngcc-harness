/* sign-05: concurrent Chinith signing through the ICCS API (sig_keygen/sig_sign/sig_verify).
 * Linked with one instance's unmodified sources; drng.c is compiled with
 * -Dget_random_number=ngcc_real_get_random_number so that the get_random_number below can
 * serialise the ICCS DRBG with a mutex (only candidate state is measured).
 * Usage: race <mode> <rounds>
 *   mode two    : thread 0 signs under key A, thread 1 under key B (different messages)
 *        same   : both threads sign different messages under key A
 *        serial : the "two" jobs, one after the other in one thread (control)
 * Each round both threads pass a barrier and call sig_sign once. Afterwards, in one thread:
 * every output is verified for its own request, for the other key, and for the other thread's
 * request. For "two"/"serial" it also plays the holder of key A: with its own witness w_A and
 * its own signature, x = d_A ^ w_A is the mask that A's signature used; d_B ^ x is compared
 * with B's witness (w[0..15] = SM4 round keys K0..K3, which give B's SM4 key).
 * The witness is obtained from the instance's own unpack_private_key (test oracle only). */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "params.h"
#include "sig_impl_internal.h"
#include INSTANCE_HEADER
#ifdef NON_EM
#include "owf.h"
/* the attacker's public test: does K0..K3 candidate c give the SM4 key with SM4_key(pk input) = pk output? */
static const uint32_t fk[4] = {0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc};
static int pub_check(const unsigned char *pkv, const unsigned char *c, unsigned char *key)
{
    unsigned char o[16];
    for (int i = 0; i < 16; i++) key[i] = (unsigned char)(c[i] ^ (fk[i / 4] >> (24 - 8 * (i % 4))));
    owf_sm4_128(key, pkv, o);
    return !memcmp(o, pkv + 16, 16);
}
#endif

unsigned long long sig_get_pk_len_bytes(void);
unsigned long long sig_get_sk_len_bytes(void);
unsigned long long sig_get_sn_len_bytes(void);
int sig_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int sig_sign(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
int sig_verify(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long);

DRNG_ctx drng_algorithm;
static pthread_mutex_t drng_mu = PTHREAD_MUTEX_INITIALIZER;
int ngcc_real_get_random_number(DRNG_ctx *, unsigned char *, unsigned long long);
int get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long bits)
{
    pthread_mutex_lock(&drng_mu);
    int r = ngcc_real_get_random_number(d, o, bits);
    pthread_mutex_unlock(&drng_mu);
    return r;
}

#define MLEN 48
static unsigned long long PK, SK, SN;
static unsigned char *pk[2], *sk[2], *wit[2];
static unsigned char **out[2], **msg[2];
static unsigned long long *outl[2];
static int *rc[2];
static long N;
static int same, signver, oracle;
/* oracle mode only: a copy of vole.c calls this after each convert_to_vole in vole_reconstruct */
void (*ngcc_oracle_hook)(const uint8_t *, size_t, const uint8_t *, size_t) = 0;
static uint8_t *snap; static size_t snap_len, snap_cap;
static void hook(const uint8_t *r, size_t rl, const uint8_t *q, size_t ql)
{
    if (snap_len + rl + ql > snap_cap) { snap_cap = 2 * (snap_len + rl + ql); snap = realloc(snap, snap_cap); }
    memcpy(snap + snap_len, r, rl); snap_len += rl;
    memcpy(snap + snap_len, q, ql); snap_len += ql;
}
static unsigned char *vsig, *vmsg;
static unsigned long long vsigl;
static int *vrc;
static pthread_barrier_t bar;

static int key_of(int t) { return same ? 0 : t; }
static void job(int t, long it)
{
    if (signver && t == 1) {   /* verify a fixed honest key-B signature (the attacker's own) */
        vrc[it] = sig_verify(pk[1], PK, vsig, vsigl, vmsg, MLEN);
        return;
    }
    outl[t][it] = SN;
    rc[t][it] = sig_sign(sk[key_of(t)], SK, msg[t][it], MLEN, out[t][it], &outl[t][it]);
}
static void *thr(void *a)
{
    int t = (int)(long)a;
    for (long it = 0; it < N; it++) { pthread_barrier_wait(&bar); job(t, it); }
    return NULL;
}
static int ver(int k, unsigned char *s, unsigned long long sl, unsigned char *m)
{
    unsigned char *pc = malloc(PK), *sc = malloc(SN), *mc = malloc(MLEN);
    memcpy(pc, pk[k], PK); memcpy(sc, s, SN); memcpy(mc, m, MLEN);
    int r = sig_verify(pc, PK, sc, sl, mc, MLEN);
    free(pc); free(sc); free(mc);
    return r;
}

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: %s two|same|serial|signver rounds\n", argv[0]); return 2; }
    const char *mode = argv[1];
    N = atol(argv[2]);
    same = !strcmp(mode, "same");
    int serial = !strcmp(mode, "serial");
    oracle = !strcmp(mode, "oracle");
    signver = !strcmp(mode, "signver") || oracle;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(7 * i + 3);
    init_random_number(&drng_algorithm, seed, 48);
    PK = sig_get_pk_len_bytes(); SK = sig_get_sk_len_bytes(); SN = sig_get_sn_len_bytes();
    const params_t *P = PARAMS_FN();
    const unsigned wl = P->ell_bytes;
    for (int k = 0; k < 2; k++) {
        unsigned long long a = PK, b = SK;
        pk[k] = calloc(1, PK); sk[k] = calloc(1, SK);
        if (sig_keygen(pk[k], &a, sk[k], &b)) { puts("keygen failed"); return 1; }
        UNPACKED_T u;
        if (UNPACK_FN(&u, sk[k])) { puts("unpack failed"); return 1; }
        wit[k] = malloc(wl); memcpy(wit[k], u.witness, wl);
    }
    for (int t = 0; t < 2; t++) {
        out[t] = malloc(N * sizeof *out[t]); msg[t] = malloc(N * sizeof *msg[t]);
        outl[t] = malloc(N * sizeof *outl[t]); rc[t] = malloc(N * sizeof *rc[t]);
        for (long it = 0; it < N; it++) {
            out[t][it] = calloc(1, SN); msg[t][it] = malloc(MLEN);
            for (int j = 0; j < MLEN; j++) msg[t][it][j] = (unsigned char)(t * 97 + it * 13 + j);
        }
    }
    vrc = calloc(N, sizeof *vrc);
    if (signver) {
        vsig = calloc(1, SN); vmsg = malloc(MLEN); vsigl = SN;
        memset(vmsg, 0x5a, MLEN);
        if (sig_sign(sk[1], SK, vmsg, MLEN, vsig, &vsigl) || ver(1, vsig, vsigl, vmsg)) { puts("setup failed"); return 1; }
    }
    if (oracle) {
        /* attacker's view: run the verifier on its own submitted signature, single-threaded, and keep every
           r_workspace/qtmp state; then test d_victim ^ state against the victim's key */
        FILE *f = fopen(argv[3], "rb");
        if (!f) { puts("no dump"); return 2; }
        ngcc_oracle_hook = hook;
        if (ver(1, vsig, vsigl, vmsg)) { puts("oracle verify failed"); return 2; }
        ngcc_oracle_hook = 0;
        const size_t ob = P->ell_hat_bytes;
        long nd = 0, hit = 0, first = -1;
        unsigned char *d = malloc(wl), keyd[16] = {0};
        while (fread(d, 1, wl, f) == wl) {
            int found = 0;
            for (size_t off = 0; off + 16 <= snap_len && !found; off += ob) {
                unsigned char c[16], key[16];
                for (int j = 0; j < 16; j++) c[j] = d[j] ^ snap[off + j];
#ifdef NON_EM
                found = pub_check(pk[0], c, key);
                if (found && first < 0) { first = nd; memcpy(keyd, key, 16); }
#else
                (void)key; found = !memcmp(c, wit[0], 16);
#endif
            }
            hit += found; nd++;
        }
        fclose(f);
        printf("ORACLE: %ld invalid victim signatures; %ld have d[0..15] = K0..K3 of the victim XOR a row the verifier "
               "computed from the attacker's signature (%zu rows; public-key test)\n", nd, hit, snap_len / ob);
#ifdef NON_EM
        if (first >= 0) {
            unsigned char *skr = calloc(1, SK), *sg = calloc(1, SN), m3[MLEN];
            memcpy(skr, pk[0], 16);
            memcpy(skr + 16, keyd, 16);
            unsigned long long sgl = SN; memset(m3, 0x44, MLEN);
            int r1 = sig_sign(skr, SK, m3, MLEN, sg, &sgl), r2 = ver(0, sg, sgl, m3);
            printf("FORGERY: key from victim signature %ld %s the victim's sk; new message signed rc=%d, verify under the victim's pk rc=%d\n",
                   first, memcmp(skr, sk[0], SK) ? "differs from" : "equals", r1, r2);
        }
#endif
        return 0;
    }
    if (serial) {
        for (long it = 0; it < N; it++) { job(0, it); job(1, it); }
    } else {
        pthread_t th[2]; pthread_attr_t at;
        pthread_attr_init(&at); pthread_attr_setstacksize(&at, 64u << 20);
        pthread_barrier_init(&bar, NULL, 2);
        for (long t = 0; t < 2; t++) pthread_create(&th[t], &at, thr, (void *)t);
        for (int t = 0; t < 2; t++) pthread_join(th[t], NULL);
    }
    long rcbad = 0, invalid[2] = {0}, otherkey = 0, otherreq = 0, otherreq_copy = 0, ownkey_othermsg = 0;
    long recov16 = 0, recov_full = 0, recov16_validB = 0, both_bad = 0;
    if (signver) {
        long inv = 0, vrej = 0, rep = 0;
        for (long it = 0; it < N; it++) {
            vrej += vrc[it] != 0;
            if (rc[0][it]) { rcbad++; continue; }
            if (ver(0, out[0][it], outl[0][it], msg[0][it]) == 0) continue;
            inv++;
            if (argc > 3) { FILE *f = fopen(argv[3], "ab"); fwrite(dsignature_d(P, out[0][it]), 1, wl, f); fclose(f); }
            if (ver(1, out[0][it], outl[0][it], msg[0][it]) == 0) otherkey++;
            if (ver(0, out[0][it], outl[0][it], vmsg) == 0 || ver(1, out[0][it], outl[0][it], vmsg) == 0) otherreq++;
            /* does the mask d ^ w_A repeat across rounds (a value fixed by the verified input)? */
            const uint8_t *d = dsignature_d(P, out[0][it]);
            for (long j = 0; j < it; j++) {
                if (rc[0][j]) continue;
                const uint8_t *e = dsignature_d(P, out[0][j]);
                if (!memcmp(d, e, 16)) { rep++; break; }
            }
        }
        printf("RESULT mode=signver rounds=%ld sign_rc_nonzero=%ld rc0_but_invalid=%ld honest_verify_rejected=%ld "
               "invalid_valid_under_key_B_or_for_verified_message=%ld/%ld invalid_whose_d[0..15]_repeats_an_earlier_round=%ld\n",
               N, rcbad, inv, vrej, otherkey, otherreq, rep);
        return 0;
    }
    long first_rec = -1;
    for (long it = 0; it < N; it++) {
        int okv[2] = {0, 0};
        for (int t = 0; t < 2; t++) {
            int k = key_of(t), o = 1 - t, ko = key_of(o);
            if (rc[t][it]) { rcbad++; continue; }
            if (ver(k, out[t][it], outl[t][it], msg[t][it]) == 0) { okv[t] = 1; continue; }
            invalid[t]++;
            if (!same && ver(1 - k, out[t][it], outl[t][it], msg[t][it]) == 0) otherkey++;
            if (ver(ko, out[t][it], outl[t][it], msg[o][it]) == 0) {
                otherreq++;
                if (!memcmp(out[t][it], out[o][it], SN)) otherreq_copy++;
            }
            if (!same && ver(k, out[t][it], outl[t][it], msg[o][it]) == 0) ownkey_othermsg++;
        }
        if (!okv[0] && !okv[1]) both_bad++;
        if (!same) {
            /* holder of key A: x = d_A ^ w_A; guess w_B = d_B ^ x */
            const uint8_t *dA = dsignature_d(P, out[0][it]), *dB = dsignature_d(P, out[1][it]);
            unsigned eq = 0, eq16 = 1;
            for (unsigned j = 0; j < wl; j++) {
                int e = (uint8_t)(dB[j] ^ dA[j] ^ wit[0][j]) == wit[1][j];
                eq += e;
                if (j < 16 && !e) eq16 = 0;
            }
            recov16 += eq16;
            recov_full += eq == wl;
            if (eq16 && first_rec < 0) first_rec = it;
            if (eq16 && okv[1]) recov16_validB++;
        }
    }
    printf("RESULT mode=%s rounds=%ld sign_rc_nonzero=%ld rc0_but_invalid=%ld/%ld rounds_both_invalid=%ld "
           "valid_under_other_key=%ld valid_for_other_request=%ld (byte-identical copy %ld) own_key_other_message=%ld",
           mode, N, rcbad, invalid[0], invalid[1], both_bad, otherkey, otherreq, otherreq_copy, ownkey_othermsg);
    if (!same)
        printf(" A_recovers_B_K0..K3=%ld A_recovers_B_whole_witness=%ld (with B's signature valid: %ld)", recov16,
               recov_full, recov16_validB);
    printf("\n");
#ifdef NON_EM
    if (first_rec >= 0) {
        /* A's holder: K0..K3 = d_B ^ d_A ^ w_A (first 16 bytes); SM4 key word i = K_i ^ FK_i (big-endian);
           sk_B' = owf input (pk_B[0..15]) || key. Sign a new message with it and verify under pk_B. */
        const uint8_t *dA = dsignature_d(P, out[0][first_rec]), *dB = dsignature_d(P, out[1][first_rec]);
        unsigned char *skr = calloc(1, SK), *sg = calloc(1, SN), m3[MLEN];
        unsigned char c[16];
        memcpy(skr, pk[1], 16);
        for (int i = 0; i < 16; i++) c[i] = (unsigned char)(dB[i] ^ dA[i] ^ wit[0][i]);
        int pc = pub_check(pk[1], c, skr + 16);
        printf("public-key test on the round-%ld candidate: %s\n", first_rec, pc ? "passes" : "fails");
        unsigned long long sgl = SN;
        memset(m3, 0x33, MLEN);
        int r1 = sig_sign(skr, SK, m3, MLEN, sg, &sgl);
        int r2 = ver(1, sg, sgl, m3);
        printf("FORGERY round %ld: key built from signatures A and B of that round %s sk_B; new message signed rc=%d, "
               "verify under pk_B rc=%d\n", first_rec, memcmp(skr, sk[1], SK) ? "differs from" : "equals", r1, r2);
    }
#endif
    return 0;
}
