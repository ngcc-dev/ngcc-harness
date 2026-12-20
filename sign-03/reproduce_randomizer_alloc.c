/* CEDRUS+C (sign-03) and CEDRUS-alpha (sign-04, built with -DALPHA): the message-hash helpers ignore failed
 * allocations. gen_message_random returns without writing R when its own buffer (all n) or, at n > 32, the
 * contest pseudoXOF cannot allocate; the signer has passed it the signature buffer, so R keeps what the
 * caller's buffer held, and the verifier, which reads R from the signature, accepts. hash_message also drops
 * the pseudoXOF status at every n.
 * Links the unmodified reference sources with -Wl,--wrap=malloc. The allocations are told apart by size
 * (the message length is 1000 bytes); the driver checks that each size occurs as expected in an honest
 * signature. Each faulted signature starts from the same DRNG state as the honest one.
 * Usage: prog [N]: fail each of the first N digest pseudoXOF calls in turn (default 64, or 2 at n > 32). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "api.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
#define MLEN 1000
#define SZ_GMR ((size_t)(2 * SPX_N + MLEN))            /* gen_message_random: malloc(2n + mlen) */
#define SZ_GMR_XOF (SZ_GMR + 4)                        /* its pseudoXOF input copy (n > 32) */
#ifdef ALPHA
#define SZ_HM ((size_t)(SPX_N + SPX_PK_BYTES + MLEN))  /* hash_message: malloc(n + pk + mlen) */
#define CAND "CEDRUS-alpha"
#else
#define SZ_HM ((size_t)(SPX_N + SPX_PK_BYTES + MLEN + COUNTER_SIZE)) /* hash_message: malloc(n + pk + mlen + 4) */
#define CAND "CEDRUS+C"
#endif
#define SZ_HM_XOF (SZ_HM + 4)                          /* its pseudoXOF input copy (every n) */
static const size_t SIZES[4] = { SZ_GMR, SZ_GMR_XOF, SZ_HM, SZ_HM_XOF };
static int armed = 0; static long seen[4], fail_nth[4], fails;
void *__wrap_malloc(size_t n) {
    if (armed) for (int i = 0; i < 4; i++) if (n == SIZES[i]) { seen[i]++; if (fail_nth[i] < 0 || seen[i] == fail_nth[i]) { fails++; return NULL; } }
    return __real_malloc(n);
}
static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], msg[MLEN], other[MLEN];
static void seed(int tag) { unsigned char s[48]; for (int i = 0; i < 48; i++) s[i] = (unsigned char)(tag * 131 + i * 7 + 1); init_random_number(&drng_algorithm, s, 48); }
/* sign with the given allocations failing (0 = none, n = n-th, -1 = all of that size) and a prefilled buffer */
static int sign_f(unsigned char *sig, int fill, long f0, long f1, long f2, long f3) {
    size_t sl = 0; memset(sig, fill, CRYPTO_BYTES); memset(seen, 0, sizeof seen);
    fail_nth[0] = f0; fail_nth[1] = f1; fail_nth[2] = f2; fail_nth[3] = f3; fails = 0;
    seed(5); armed = 1; int rc = crypto_sign_signature(sig, &sl, msg, MLEN, sk); armed = 0; return rc;
}
static int allfill(const unsigned char *p, int v) { for (int i = 0; i < SPX_N; i++) if (p[i] != v) return 0; return 1; }
int main(int argc, char **argv) {
    unsigned char *h = malloc(CRYPTO_BYTES), *f = malloc(CRYPTO_BYTES);
    if (!h || !f) return 2;
    for (int i = 0; i < MLEN; i++) { msg[i] = (unsigned char)(i * 37 + 11); other[i] = msg[i]; } other[MLEN - 1] ^= 1;
    seed(1); crypto_sign_keypair(pk, sk);
    int rc = sign_f(h, 0xCC, 0, 0, 0, 0);
    long n_gmr = seen[0], n_gmrx = seen[1], n_hm = seen[2], n_hmx = seen[3];
    int vh = crypto_sign_verify(h, CRYPTO_BYTES, msg, MLEN, pk);
    printf("%s n=%d: honest sign rc=%d verify=%d; allocations: randomizer buffer %ld, its XOF copy %ld, digest buffer %ld, digest XOF copies %ld\n",
           CAND, SPX_N, rc, vh, n_gmr, n_gmrx, n_hm, n_hmx);
    if (rc || vh || n_gmr != 1 || n_hm != 1 || n_gmrx != (SPX_N > 32) || n_hmx < 1) { printf("RESULT=SETUP_FAIL\n"); return 1; }
    int ok = 1;
    /* B, C: only the randomizer buffer fails */
    for (int fill = 0xCC; ; fill = 0x00) {
        rc = sign_f(f, fill, 1, 0, 0, 0);
        int v = rc == 0 ? crypto_sign_verify(f, CRYPTO_BYTES, msg, MLEN, pk) : -99;
        int vo = rc == 0 ? crypto_sign_verify(f, CRYPTO_BYTES, other, MLEN, pk) : -99;
        int keep = allfill(f, fill);
        printf("randomizer buffer fails, buffer prefilled 0x%02X: sign rc=%d, R = prefill: %s, verify=%d, verify on another message=%d\n",
               fill, rc, keep ? "yes" : "no", v, vo);
        if (!(rc == 0 && keep && v == 0 && vo != 0)) ok = 0;
        if (fill == 0x00) break;
    }
    /* D: n > 32, only the randomizer's pseudoXOF input copy fails */
    if (SPX_N > 32) {
        rc = sign_f(f, 0xCC, 0, 1, 0, 0);
        int v = rc == 0 ? crypto_sign_verify(f, CRYPTO_BYTES, msg, MLEN, pk) : -99;
        printf("randomizer pseudoXOF copy fails: sign rc=%d, R = prefill: %s, verify=%d\n", rc, allfill(f, 0xCC) ? "yes" : "no", v);
        if (!(rc == 0 && allfill(f, 0xCC) && v == 0)) ok = 0;
    }
    /* E: a message-length-driven failure fails both mlen-sized buffers */
    rc = sign_f(f, 0xCC, -1, -1, -1, -1);
    {   int v = rc == 0 ? crypto_sign_verify(f, CRYPTO_BYTES, msg, MLEN, pk) : -99;
        printf("both message-sized buffers fail: sign rc=%d (%ld allocations failed), verify=%d\n", rc, fails, v); }
    /* F: each digest pseudoXOF call fails in turn (CEDRUS+C: the counter search; CEDRUS-alpha: one call) */
    long cap = argc > 1 ? atol(argv[1]) : (SPX_N > 32 ? 2 : 64), lim = n_hmx < cap ? n_hmx : cap, err = 0, valid = 0, invalid = 0;
    for (long j = 1; j <= lim; j++) {
        rc = sign_f(f, 0xCC, 0, 0, 0, j);
        if (rc) { err++; continue; }
        if (crypto_sign_verify(f, CRYPTO_BYTES, msg, MLEN, pk) == 0) valid++; else invalid++;
    }
    printf("digest pseudoXOF copy fails (each of the first %ld calls in turn): error return %ld, success with a valid signature %ld, success with an invalid signature %ld\n",
           lim, err, valid, invalid);
    printf("RESULT=%s\n", ok ? "OK" : "FAIL");
    free(h); free(f);
    return ok ? 0 : 1;
}
