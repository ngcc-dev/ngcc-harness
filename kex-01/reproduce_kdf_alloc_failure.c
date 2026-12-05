/* kex-01 ADKEX: ADKEX_derive_ss_a/_b are void and drop the status of the
 * session-key KDF (pseudoXOF at ADKEX-512); kex_derive_ss_a/_b return 0.
 * Link with -Wl,--wrap=malloc. While armed, the wrapper fails the k-th
 * allocation of one exact size and counts the failures; it also counts the
 * allocations made inside each derive call. Only the unmodified KEX API is
 * called. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "KEX_AlgorithmInstance.h"
#include "ADKEX_parameters.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static size_t fsize;
static long fnth = -1, fseen, fhits;
static int counting, nalloc;
void *__wrap_malloc(size_t n)
{
    if (counting) nalloc++;
    if (fnth >= 0 && n == fsize && fseen++ == fnth) { fhits++; return NULL; }
    return __real_malloc(n);
}
static void arm(size_t s, long k) { fsize = s; fnth = k; fseen = 0; fhits = 0; }
static long disarm(void) { fnth = -1; return fhits; }

#define PK (ADKEX_PKBITS / 8)
#define SK (ADKEX_SKBITS / 8)
#define SS (ADKEX_SSBITS / 8)
static uint8_t pk[PK], sk[SK], m1[ADKEX_M1_BITS / 8], m2[ADKEX_M2_BITS / 8];
static uint8_t sta[ADKEX_STA_MAX_BITS / 8], stb[ADKEX_STB_MAX_BITS / 8];
static uint8_t ssa[SS], ssb[SS], good[SS];
static unsigned long long L;

static void seed(int t)
{
    uint8_t s[48];
    for (int i = 0; i < 48; i++) s[i] = (uint8_t)(t * 41 + i * 3 + 7);
    init_random_number(&drng_algorithm, s, 48);
}
static int all(const uint8_t *p, size_t n, uint8_t v) { while (n--) if (*p++ != v) return 0; return 1; }

static int der_a(uint8_t *out) { return kex_derive_ss_a(NULL, 0, pk, PK, m2, sizeof m2, sta, sizeof sta, out, &L); }
static int der_b(uint8_t *out) { return kex_derive_ss_b(sk, SK, NULL, 0, m1, sizeof m1, stb, sizeof stb, out, &L); }

int main(void)
{
    const size_t msg = 3 * SS + 4;                          /* pseudoXOF message copy: ss_e || ss_s || T || ct */
    const size_t obuf = (ADKEX_KDF_OUTBITS + 255) / 8;      /* pseudoXOF output buffer */
    int ra, rb;

    seed(1);
    kex_init_b(pk, &L, sk, &L, stb, &L);
    kex_generate_pass1_msg_a(NULL, 0, pk, PK, sta, &L, m1, &L);
    kex_generate_pass2_msg_b(sk, SK, NULL, 0, m1, sizeof m1, stb, &L, m2, &L);

    memset(ssa, 0xA5, SS); memset(ssb, 0xA5, SS);
    counting = 1; nalloc = 0; ra = der_a(ssa); int na = nalloc;
    nalloc = 0; rb = der_b(ssb); int nb = nalloc; counting = 0;
    memcpy(good, ssb, SS);
    printf("%s: SS=%d bytes, allocations in derive_ss_a=%d derive_ss_b=%d\n", ADKEX_LABEL, SS, na, nb);
    printf("control: rc_a=%d rc_b=%d ss_a==ss_b:%d ss==prefill:%d\n", ra, rb, !memcmp(ssa, ssb, SS), all(ssb, SS, 0xA5));
    if (SS <= 32) return 0;                                 /* sm3hash KDF: nothing to fail */

    const uint8_t fills[2] = {0xA5, 0x00};
    for (int f = 0; f < 2; f++) {
        long h;
        memset(ssb, fills[f], SS); arm(msg, 0); rb = der_b(ssb); h = disarm();
        printf("B KDF message buffer fails, prefill %02X: hits=%ld rc=%d len=%llu ss==prefill:%d ss==control:%d\n",
               fills[f], h, rb, L, all(ssb, SS, fills[f]), !memcmp(ssb, good, SS));
        memset(ssa, fills[f], SS); arm(msg, 0); ra = der_a(ssa); h = disarm();
        printf("A KDF message buffer fails, prefill %02X: hits=%ld rc=%d len=%llu ss==prefill:%d ss==control:%d\n",
               fills[f], h, ra, L, all(ssa, SS, fills[f]), !memcmp(ssa, good, SS));
    }
    {   /* second helper allocation; in derive_ss_a the first buffer of this size is the transcript's */
        long h;
        memset(ssb, 0x00, SS); arm(obuf, 0); rb = der_b(ssb); h = disarm();
        printf("B KDF output buffer fails, prefill 00: hits=%ld rc=%d ss==prefill:%d\n", h, rb, all(ssb, SS, 0));
        memset(ssa, 0x00, SS); arm(obuf, 1); ra = der_a(ssa); h = disarm();
        printf("A KDF output buffer fails, prefill 00: hits=%ld rc=%d ss==prefill:%d\n", h, ra, all(ssa, SS, 0));
    }
    memset(ssb, 0, SS); rb = der_b(ssb);
    printf("unfaulted again: rc=%d ss==control:%d\n", rb, !memcmp(ssb, good, SS));
    return 0;
}
