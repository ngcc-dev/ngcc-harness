/* sign-26: per-call live heap after sig_keygen, sig_sign and sig_verify (SQIsign2D-push).
 * theta_chain_comput_balanced mallocs the chain step array (theta_isogenies.c:1643); protocols_verif and
 * push_rand_iso never free it. Linked with -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free to count
 * the candidate's own allocations;
 * GMP's allocations counted through mp_set_memory_functions. One warm-up call, then REPS calls each. */
#include <gmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#ifndef REPS
#define REPS 4
#endif
DRNG_ctx drng_algorithm;
unsigned long long sig_get_pk_len_bytes(void), sig_get_sk_len_bytes(void), sig_get_sn_len_bytes(void);
int sig_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int sig_sign(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
int sig_verify(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long);
#define SLOTS (1 << 20)
static void **key; static size_t *val;
static long cb; static long long cy, cmax; static long gb; static long long gy;
void *__real_malloc(size_t), *__real_calloc(size_t, size_t), *__real_realloc(void *, size_t);
void __real_free(void *);
static void put(void *p, size_t n) { size_t h = ((uintptr_t)p >> 4) & (SLOTS - 1); while (key[h]) h = (h + 1) & (SLOTS - 1); key[h] = p; val[h] = n; cb++; cy += n; }
static void del(void *p) {
    size_t h = ((uintptr_t)p >> 4) & (SLOTS - 1);
    while (key[h] != p) { if (!key[h]) return; h = (h + 1) & (SLOTS - 1); }
    cb--; cy -= val[h]; key[h] = NULL;
    for (size_t j = (h + 1) & (SLOTS - 1); key[j]; j = (j + 1) & (SLOTS - 1)) { void *k = key[j]; size_t v = val[j]; key[j] = NULL; cb--; cy -= v; put(k, v); }
}
void *__wrap_malloc(size_t n) { void *p = __real_malloc(n); if (p && key) { put(p, n); if ((long long)n > cmax) cmax = n; } return p; }
void *__wrap_calloc(size_t a, size_t b) { void *p = __real_calloc(a, b); if (p && key) put(p, a * b); return p; }
void *__wrap_realloc(void *q, size_t n) { if (q && key) del(q); void *p = __real_realloc(q, n); if (p && key) put(p, n); return p; }
void __wrap_free(void *p) { if (p && key) del(p); __real_free(p); }
static void *gm(size_t n) { gb++; gy += n; return __real_malloc(n); }
static void *gr(void *p, size_t o, size_t n) { gy += (long long)n - (long long)o; return __real_realloc(p, n); }
static void gf(void *p, size_t n) { (void)n; gb--; gy -= n; __real_free(p); }
static long b0, g0; static long long y0, z0;
static void mark(void) { b0 = cb; y0 = cy; g0 = gb; z0 = gy; cmax = 0; }
static void report(const char *what, int ok) {
    printf("R %s: per call +%ld/+%ld blocks, +%lld/+%lld bytes (candidate/GMP); largest candidate block %lld; %d/%d as expected\n",
           what, (cb - b0) / REPS, (gb - g0) / REPS, (cy - y0) / REPS, (gy - z0) / REPS, cmax, ok, REPS);
}
int main(void) {
    key = __real_calloc(SLOTS, sizeof *key); val = __real_calloc(SLOTS, sizeof *val);
    mp_set_memory_functions(gm, gr, gf);
    unsigned long long PL = sig_get_pk_len_bytes(), SL = sig_get_sk_len_bytes(), NL = sig_get_sn_len_bytes(), a, b, n;
    unsigned char *pk = __real_malloc(PL), *sk = __real_malloc(SL), *sig = __real_malloc(NL);
    unsigned char m[32], m2[32], seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(17 * i + 3);
    for (int i = 0; i < 32; i++) m[i] = m2[i] = (unsigned char)i;
    m2[0] ^= 1;
    init_random_number(&drng_algorithm, seed, 48);
    int ok;
    if (sig_keygen(pk, &a, sk, &b)) { puts("keygen failed"); return 2; }
    mark(); ok = 0; for (int r = 0; r < REPS; r++) ok += sig_keygen(pk, &a, sk, &b) == 0; report("sig_keygen", ok);
    n = NL; if (sig_sign(sk, SL, m, sizeof m, sig, &n)) { puts("sign failed"); return 2; }
    mark(); ok = 0; for (int r = 0; r < REPS; r++) { n = NL; ok += sig_sign(sk, SL, m, sizeof m, sig, &n) == 0; } report("sig_sign", ok);
    sig_verify(pk, PL, sig, NL, m, sizeof m);
    mark(); ok = 0; for (int r = 0; r < REPS; r++) ok += sig_verify(pk, PL, sig, NL, m, sizeof m) == 0; report("sig_verify accept", ok);
    sig_verify(pk, PL, sig, NL, m2, sizeof m2);
    mark(); ok = 0; for (int r = 0; r < REPS; r++) ok += sig_verify(pk, PL, sig, NL, m2, sizeof m2) != 0; report("sig_verify reject (changed message)", ok);
    return 0;
}
