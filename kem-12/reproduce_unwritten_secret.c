/* kem-12 witness driver: CTL's EXPAND (api.c:56-68) returns without writing its output when its own
 * malloc(16 + seed_len) fails, and make_secret, the last step of encapsulation and decapsulation, has
 * no way to report it, so kem_enc and kem_dec return 0 with the shared-secret buffer unwritten.
 *
 * Linked with the unmodified reference sources and -Wl,--wrap=malloc. A clean call records the index
 * of the last malloc of 16 + LVLBYTES bytes (make_secret's EXPAND buffer, followed only by the two
 * pseudoXOF buffers); the faulted call makes exactly that malloc return NULL. The shared-secret buffer
 * is pre-filled with 0x5A or 0x00; "unwritten" means it still holds the fill after the call.
 * Controls: no fault; and failing the wrapper's own first malloc, which returns -1.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"

DRNG_ctx drng_algorithm;
typedef unsigned long long ull;
unsigned long long kem_get_pk_len_bytes(void), kem_get_sk_len_bytes(void), kem_get_ss_len_bytes(void),
    kem_get_ct_len_bytes(void);
int kem_keygen(unsigned char *, ull *, unsigned char *, ull *);
int kem_enc(unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
int kem_dec(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *);

static int counting;
static long cnt, fail_at = -1, last_target;
static size_t target_size, failed_size;
void *__real_malloc(size_t);
void *__wrap_malloc(size_t n) {
    if (counting) {
        long c = cnt++;
        if (n == target_size) last_target = c;
        if (c == fail_at) { failed_size = n; return NULL; }
    }
    return __real_malloc(n);
}
static void start(long f) { cnt = 0; fail_at = f; failed_size = 0; last_target = -1; counting = 1; }
static void stop(void) { counting = 0; fail_at = -1; }
static int all(const unsigned char *p, ull n, unsigned char v) { for (ull i = 0; i < n; i++) if (p[i] != v) return 0; return 1; }

int main(void) {
    ull PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes(), CT = kem_get_ct_len_bytes(),
        SS = kem_get_ss_len_bytes(), a, b;
    unsigned char *pk = calloc(PK, 1), *sk = calloc(SK, 1), *ct = calloc(CT, 1), *ct2 = calloc(CT, 1);
    unsigned char *ss = calloc(SS, 1), *ssd = calloc(SS, 1), *rej = calloc(SS, 1), *x = calloc(SS, 1);
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(5 * i + 2);
    init_random_number(&drng_algorithm, seed, 48);
    target_size = 16 + SS; /* EXPAND(secret, ..., m, LVLBYTES): LVLBYTES equals the shared-secret length */
    if (kem_keygen(pk, &a, sk, &b) != 0) { puts("keygen failed"); return 2; }

    /* Clean runs: round trip, allocation counts, index of make_secret's EXPAND buffer. */
    start(-1); int re = kem_enc(pk, PK, ss, &a, ct, &b); long ne = cnt, te = last_target; stop();
    start(-1); int rd = kem_dec(sk, SK, ct, CT, ssd, &a); long nd = cnt, td = last_target; stop();
    memcpy(ct2, ct, CT); ct2[CT / 2] ^= 1;
    start(-1); int rr = kem_dec(sk, SK, ct2, CT, rej, &a); long nr = cnt, tr = last_target; stop();
    printf("ss=%lluB target_size=%zu clean: enc rc=%d mallocs=%ld target=#%ld; dec rc=%d mallocs=%ld target=#%ld; "
           "keys_agree=%d; tampered dec rc=%d mallocs=%ld target=#%ld rejection_key_differs=%d\n",
           SS, target_size, re, ne, te, rd, nd, td, !memcmp(ss, ssd, SS), rr, nr, tr, memcmp(rej, ss, SS) != 0);

    struct { const char *what; int op; long idx; } t[] = {
        {"enc, wrapper's own first malloc (control)", 0, 0},
        {"enc, EXPAND malloc in make_secret", 0, te},
        {"dec, wrapper's own first malloc (control)", 1, 0},
        {"dec, EXPAND malloc in make_secret", 1, td},
        {"dec tampered ct, EXPAND malloc in make_secret", 2, tr},
    };
    for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) {
        for (int f = 0; f < 2; f++) {
            unsigned char fill = f ? 0x00 : 0x5A;
            memset(x, fill, SS);
            start(t[i].idx);
            int rc = t[i].op == 0 ? kem_enc(pk, PK, x, &a, ct, &b)
                   : kem_dec(sk, SK, t[i].op == 1 ? ct : ct2, CT, x, &a);
            long n = cnt; stop();
            printf("fault=%s #%ld/%ld size=%zu fill=0x%02X: rc=%d ss_unwritten=%d\n", t[i].what, t[i].idx, n,
                   failed_size, fill, rc, all(x, SS, fill));
        }
    }
    return 0;
}
