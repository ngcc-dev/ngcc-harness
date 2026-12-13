/* sign-15: MORNING-ATLAS hint decoding accepts reordered and duplicated hint positions.
 * Built inside one tree directory (reference or optimized) with that tree's sources.
 * For each of <nsig> honest signatures (one key, ICCS DRBG seeded with a fixed string) it makes
 * byte-distinct variants of the signature and verifies each for the signed message:
 *   T  bit 7 of the last unused position slot flipped (the sign-15-2 trigger)
 *   P  two adjacent used positions of one polynomial swapped (no unused byte changes)
 *   W  the last used position repeated in the next slot and the cumulative counts of the last
 *      non-empty polynomial and of every later polynomial raised by one
 *   X  control: a used position replaced by a position that polynomial does not use (must reject)
 * Every variant is also verified for another message (must reject).
 * Detached verification copies sn[CRYPTO_BYTES..] into m (sign-15-14), so every call passes
 * sn = signature || message and a fresh copy of the message. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "params.h"
#include "drng.h"
#include "SIG_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
#define HOFF (L * POLZ_SIZE_PACKED)
#if N > 256
#define CNTOFF (9 * (OMEGA >> 3))
static unsigned getpos(const unsigned char *h, unsigned j)
{
    unsigned bit = 9 * j, v = 0;
    for (unsigned b = 0; b < 9; b++, bit++) v |= ((h[bit >> 3] >> (bit & 7)) & 1u) << b;
    return v;
}
static void setpos(unsigned char *h, unsigned j, unsigned v)
{
    unsigned bit = 9 * j;
    for (unsigned b = 0; b < 9; b++, bit++) {
        h[bit >> 3] &= (unsigned char)~(1u << (bit & 7));
        h[bit >> 3] |= (unsigned char)(((v >> b) & 1u) << (bit & 7));
    }
}
#define LASTSLOT_BYTE (CNTOFF - 1)
#else
#define CNTOFF OMEGA
static unsigned getpos(const unsigned char *h, unsigned j) { return h[j]; }
static void setpos(unsigned char *h, unsigned j, unsigned v) { h[j] = (unsigned char)v; }
#define LASTSLOT_BYTE (OMEGA - 1)
#endif
#define MLEN 33
static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];

static int ver(const unsigned char *sig, const unsigned char *msg)
{
    static unsigned char sn[CRYPTO_BYTES + MLEN], m[MLEN], p[CRYPTO_PUBLICKEYBYTES];
    memcpy(sn, sig, CRYPTO_BYTES); memcpy(sn + CRYPTO_BYTES, msg, MLEN);
    memcpy(m, msg, MLEN); memcpy(p, pk, sizeof p);
    return sig_verify(p, sizeof p, sn, CRYPTO_BYTES, m, MLEN);
}

int main(int argc, char **argv)
{
    int nsig = argc > 1 ? atoi(argv[1]) : 20;
    unsigned long long pl, sl, snl;
    static unsigned char sig[CRYPTO_BYTES + MLEN + 64], v[CRYPTO_BYTES];
    unsigned char seed[48], m0[MLEN], m1[MLEN];
    long tried[4] = {0}, acc[4] = {0}, other[4] = {0}, distinct[4] = {0};
    const char *nm[4] = {"T unused-slot bit (sign-15-2)", "P swapped positions", "W duplicate + counts", "X control"};
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(3 * i + 1);
    init_random_number(&drng_algorithm, seed, 48);
    if (sig_keygen(pk, &pl, sk, &sl)) { puts("keygen failed"); return 2; }
    for (int s = 0; s < nsig; s++) {
        unsigned char mm[MLEN];
        for (int i = 0; i < MLEN; i++) { m0[i] = (unsigned char)(s * 7 + i); m1[i] = m0[i] ^ (i == 0); }
        memcpy(mm, m0, MLEN);
        if (sig_sign(sk, sl, mm, MLEN, sig, &snl)) { puts("sign failed"); return 2; }
        if (ver(sig, m0)) { printf("signature %d: honest signature rejected\n", s); return 2; }
        const unsigned char *hp = sig + HOFF, *cn = hp + CNTOFF;
        unsigned tot = cn[K - 1];
        for (int kind = 0; kind < 4; kind++) {
            memcpy(v, sig, CRYPTO_BYTES);
            int made = 0;
            if (kind == 0 && tot < OMEGA) {
                v[HOFF + LASTSLOT_BYTE] ^= 0x80; made = 1;
            } else if (kind == 1) {
                unsigned k = 0;
                for (unsigned i = 0; i < K && !made; i++) {
                    if (cn[i] >= k + 2) {
                        unsigned a = getpos(hp, k), b = getpos(hp, k + 1);
                        setpos(v + HOFF, k, b); setpos(v + HOFF, k + 1, a); made = 1;
                    }
                    k = cn[i];
                }
            } else if (kind == 2 && tot >= 1 && tot < OMEGA) {
                int last = -1; unsigned prev = 0;
                for (unsigned i = 0; i < K; i++) { if (cn[i] > prev) last = (int)i; prev = cn[i]; }
                setpos(v + HOFF, tot, getpos(hp, tot - 1));
                for (unsigned i = (unsigned)last; i < K; i++) v[HOFF + CNTOFF + i]++;
                made = 1;
            } else if (kind == 3 && cn[0] >= 1) {
                unsigned char used[512] = {0};
                for (unsigned j = 0; j < cn[0]; j++) used[getpos(hp, j) % 512] = 1;
                unsigned np = 0;
                while (np < N && used[np]) np++;
                setpos(v + HOFF, 0, np); made = 1;
            }
            if (!made) continue;
            tried[kind]++;
            distinct[kind] += memcmp(v, sig, CRYPTO_BYTES) != 0;
            acc[kind] += ver(v, m0) == 0;
            other[kind] += ver(v, m1) == 0;
        }
    }
    printf("%s (%s): N=%u K=%u OMEGA=%u, %d honest signatures verified\n", ALGORITHM_INSTANCE, TREE, N, K, OMEGA, nsig);
    for (int i = 0; i < 4; i++)
        printf("  %-30s made=%ld byte-distinct=%ld ACCEPTED=%ld accepted-for-another-message=%ld\n", nm[i], tried[i],
               distinct[i], acc[i], other[i]);
    int ok = acc[1] == tried[1] && tried[1] > 0 && acc[2] == tried[2] && tried[2] > 0 && acc[3] == 0 &&
             distinct[1] == tried[1] && distinct[2] == tried[2] && !other[0] && !other[1] && !other[2] && !other[3];
    return ok ? 0 : 1;
}
