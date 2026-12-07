/* kex-05 Loom: the KEX wrappers discard m1_len_bytes, m2_len_bytes,
 * m3_len_bytes, the peer public-key lengths and the own secret-key lengths,
 * and parse fixed-size fields.
 * Calls the unmodified KEX API only; own keys, no network.
 *
 *   short <what> <k>  one session; the input <what> (m1, m2, m3, pka, pkb,
 *                     and ska in pass 3 or skb in pass 4) is
 *                     handed over in a heap buffer of exactly len-k bytes and
 *                     declared len-k. Built with AddressSanitizer.
 *   canary            m2 declared one byte short inside a full-size buffer
 *                     whose next byte is 0x11 or 0x22, and a full m2 whose
 *                     last byte is set to 0x11; pass 3 runs from the same
 *                     DRBG state each time. Prints which m3 bytes differ. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"

typedef unsigned long long U;
int kex_init_a(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_init_b(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass1_msg_a(unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass2_msg_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass3_msg_a(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass4_msg_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_derive_ss_a(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *);
int kex_derive_ss_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *);
U kex_get_pk_len_bytes(void), kex_get_sk_len_bytes(void), kex_get_sta_len_bytes(void),
  kex_get_stb_len_bytes(void), kex_get_ss_len_bytes(void), kex_get_total_msg_len_bytes(void);
DRNG_ctx drng_algorithm;

static void seed(int s)
{
    unsigned char b[48];
    for (int i = 0; i < 48; i++) b[i] = (unsigned char)(3 * i + 5 + s);
    init_random_number(&drng_algorithm, b, 48);
}
static unsigned char *dup(const unsigned char *p, U n)
{
    unsigned char *q = malloc(n ? n : 1);
    memcpy(q, p, n);
    return q;
}

static U PK, SK, STA, STB, SS, ML, lA, lB, sal, sbl, ml[5];
static unsigned char *pka, *ska, *pkb, *skb, *sta, *stb, *m[5], *ka, *kb;

int main(int argc, char **argv)
{
    PK = kex_get_pk_len_bytes(); SK = kex_get_sk_len_bytes(); STA = kex_get_sta_len_bytes();
    STB = kex_get_stb_len_bytes(); SS = kex_get_ss_len_bytes(); ML = kex_get_total_msg_len_bytes() + 64;
    pka = calloc(PK, 1); ska = calloc(SK, 1); pkb = calloc(PK, 1); skb = calloc(SK, 1);
    sta = calloc(STA, 1); stb = calloc(STB, 1); ka = calloc(SS, 1); kb = calloc(SS, 1);
    for (int i = 0; i < 5; i++) m[i] = calloc(ML, 1);
    U a = PK, b = SK, kal = SS, kbl = SS;
    seed(0);
    lA = STA; kex_init_a(pka, &a, ska, &b, sta, &lA);
    a = PK; b = SK; lB = STB; kex_init_b(pkb, &a, skb, &b, stb, &lB);
    sal = lA; sbl = lB;
    int r1 = kex_generate_pass1_msg_a(ska, SK, pkb, PK, sta, &sal, m[1], &ml[1]);
    if (argc > 1 && !strcmp(argv[1], "canary")) {
        int r2 = kex_generate_pass2_msg_b(skb, SK, pka, PK, m[1], ml[1], stb, &sbl, m[2], &ml[2]);
        unsigned char *sta1 = dup(sta, STA), *m3v[3];
        U s1 = sal, l3[3];
        int r3[3];
        unsigned char last = m[2][ml[2] - 1];
        for (int v = 0; v < 3; v++) {
            unsigned char *buf = dup(m[2], ml[2]);
            U decl = ml[2] - 1;
            if (v == 0) buf[ml[2] - 1] = 0x11;                 /* declared short, next byte 0x11 */
            if (v == 1) buf[ml[2] - 1] = 0x22;                 /* declared short, next byte 0x22 */
            if (v == 2) { buf[ml[2] - 1] = 0x11; decl = ml[2]; } /* full length, last byte 0x11 */
            memcpy(sta, sta1, STA); sal = s1; seed(7);
            m3v[v] = calloc(ML, 1); l3[v] = 0;
            r3[v] = kex_generate_pass3_msg_a(ska, SK, pkb, PK, buf, decl, sta, &sal, m3v[v], &l3[v]);
        }
        int lo = -1, hi = -1, nd = 0;
        for (U i = 0; i < l3[0]; i++)
            if (m3v[0][i] != m3v[1][i]) { nd++; if (lo < 0) lo = (int)i; hi = (int)i; }
        printf("pass1=%d pass2=%d m2=%llu true_last_byte=%02x pass3 rc %d %d %d m3=%llu\n",
               r1, r2, ml[2], last, r3[0], r3[1], r3[2], l3[0]);
        printf("short m2, next byte 0x11 vs 0x22: %d m3 bytes differ, range [%d, %d]\n", nd, lo, hi);
        printf("short m2 with next byte 0x11 == full m2 with last byte 0x11: %d\n",
               l3[0] == l3[2] && !memcmp(m3v[0], m3v[2], l3[0]));
        return 0;
    }
    if (argc < 3) { fprintf(stderr, "usage: %s short <m1|m2|m3|pka|pkb|ska|skb> <k> | canary\n", argv[0]); return 2; }
    const char *w = argv[2];
    U k = argc > 3 ? strtoull(argv[3], 0, 10) : 0;
#define IN(x, n, name) (!strcmp(w, name) ? dup(x, (n) - k) : x), (!strcmp(w, name) ? (n) - k : (n))
    int r2 = kex_generate_pass2_msg_b(skb, SK, pka, PK, IN(m[1], ml[1], "m1"), stb, &sbl, m[2], &ml[2]);
    printf("pass2=%d\n", r2); fflush(stdout);
    int r3 = kex_generate_pass3_msg_a(IN(ska, SK, "ska"), pkb, PK, IN(m[2], ml[2], "m2"), sta, &sal, m[3], &ml[3]);
    printf("pass3=%d\n", r3); fflush(stdout);
    int r4 = kex_generate_pass4_msg_b(IN(skb, SK, "skb"), IN(pka, PK, "pka"), IN(m[3], ml[3], "m3"), stb, &sbl, m[4], &ml[4]);
    printf("pass4=%d\n", r4); fflush(stdout);
    int da = kex_derive_ss_a(ska, SK, IN(pkb, PK, "pkb"), m[4], ml[4], sta, sal, ka, &kal);
    int db = kex_derive_ss_b(skb, SK, pka, PK, m[3], ml[3], stb, sbl, kb, &kbl);
    printf("pass1=%d derive_a=%d derive_b=%d keys agree %d\n", r1, da, db, kal == kbl && !memcmp(ka, kb, SS));
    return 0;
}
