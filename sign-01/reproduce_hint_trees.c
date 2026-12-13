/* sign-01: Aigis-Sig+ hint decoding in one implementation tree (AVX2 or reference).
 * Built inside a tree directory with -DPARAMS=n -DUSE_ICCS and the tree's sources.
 *   flip <nseeds>  For each seed: one key, one honest signature on a 33-byte message.
 *                  Flip every bit of the packed hint (declared length unchanged) and verify each
 *                  mutant in a forked child. Prints the accepted positions and whether they are
 *                  exactly the predicted padding bits: the high nibble of the last count byte when
 *                  the count field "max" is odd, and the bits above 6k in the last position byte.
 *                  Every accepted mutant is also verified on another message (must reject).
 *   max            Honest signature; set the first hint byte (max) to 0xff; verify in-process.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include "params.h"
#include "api.h"
#include "drng.h"
#include "SIG_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
#define HOFF (PARAM_L * POLZ_SIZE_PACKED + SEEDBYTES)

static unsigned char pk[SIG_PUBLICKEYBYTES + 64], sk[SIG_SECRETKEYBYTES + 64];
static unsigned char sn[SIG_BYTES + 64], mut[SIG_BYTES + 64];

static int verify_forked(unsigned char *s, unsigned long long sl, unsigned char *m, unsigned long long ml)
{
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        FILE *nul = freopen("/dev/null", "w", stderr); (void)nul;
        prctl(PR_SET_DUMPABLE, 0);   /* no core dump (or crash reporter) for the expected sign-01-2 aborts */
        unsigned char pc[SIG_PUBLICKEYBYTES + 64], sc[SIG_BYTES + 64], mc[64];
        memcpy(pc, pk, sizeof pc); memcpy(sc, s, sizeof sc); memcpy(mc, m, ml);
        _exit(sig_verify(pc, SIG_PUBLICKEYBYTES, sc, sl, mc, ml) == 0 ? 0 : 1);
    }
    int st;
    if (p < 0 || waitpid(p, &st, 0) != p) return 3;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 2;   /* 0 accept, 1 reject, 2 abnormal end */
}

static void setup(int s, unsigned char *m, unsigned long long *snl)
{
    unsigned char seed[48];
    unsigned long long a = 0, b = 0;
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(s * 31 + i);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    for (int i = 0; i < 33; i++) m[i] = (unsigned char)(0xA0 + i);
    if (sig_keygen(pk, &a, sk, &b) || sig_sign(sk, SIG_SECRETKEYBYTES, m, 33, sn, snl)) {
        puts("setup failed"); exit(3);
    }
}

int main(int argc, char **argv)
{
    unsigned char m[33], m2[33];
    unsigned long long snl = 0;
    if (argc > 1 && !strcmp(argv[1], "max")) {
        prctl(PR_SET_DUMPABLE, 0);   /* the expected abort needs no core dump */
        setup(0, m, &snl);
        unsigned char pc[SIG_PUBLICKEYBYTES + 64], mc[33];
        memcpy(pc, pk, sizeof pc); memcpy(mc, m, 33);
        printf("%s honest verify rc=%d\n", ALGORITHM_INSTANCE, sig_verify(pc, SIG_PUBLICKEYBYTES, sn, snl, mc, 33));
        printf("hint count byte at offset %d: honest %u, set to 255\n", HOFF, sn[HOFF]);
        sn[HOFF] = 0xff;
        printf("verifying the malformed signature\n");
        fflush(stdout);
        memcpy(pc, pk, sizeof pc); memcpy(mc, m, 33);
        int rc = sig_verify(pc, SIG_PUBLICKEYBYTES, sn, snl, mc, 33);
        printf("malformed verify returned rc=%d\n", rc);
        return 0;
    }
    int nseeds = argc > 2 ? atoi(argv[2]) : 4, bad = 0;
    long total = 0, flips = 0;
    for (int s = 0; s < nseeds; s++) {
        setup(s, m, &snl);
        memcpy(m2, m, 33); m2[0] ^= 1;
        if (verify_forked(sn, snl, m, 33) != 0) { printf("seed %d: honest signature rejected\n", s); return 4; }
        const unsigned char *h = sn + HOFF;
        int max = h[0], cnt = (max + 1) / 2, k = 0;
        for (int i = 0; i < max; i++) k += (h[1 + i / 2] >> (4 * (i & 1))) & 15;
        long cend = HOFF + 1 + cnt, end = cend + (6 * k + 7) / 8;
        unsigned char pad[SIG_BYTES * 8 / 8 + 8] = {0};   /* predicted padding bit mask per byte */
        if (max & 1) pad[cend - 1 - HOFF] |= 0xf0;
        if ((6 * k) % 8) pad[end - 1 - HOFF] |= (unsigned char)(0xff << ((6 * k) % 8));
        int npad = 0;
        for (long i = HOFF; i < end; i++) npad += __builtin_popcount(pad[i - HOFF]);
        printf("seed %d: sig %llu bytes, hint at %d, max=%d k=%d, decoded end %ld%s, predicted padding bits %d\n",
               s, snl, HOFF, max, k, end, end == (long)snl ? " (= length)" : " (!= length)", npad);
        int acc = 0, match = 1, crash = 0;
        for (long i = HOFF; i < (long)snl; i++)
            for (int bit = 0; bit < 8; bit++) {
                memcpy(mut, sn, snl); mut[i] ^= (unsigned char)(1u << bit); flips++;
                int r = verify_forked(mut, snl, m, 33);
                int want = (pad[i - HOFF] >> bit) & 1;
                crash += r == 2;
                if (r == 0) {
                    acc++;
                    int other = verify_forked(mut, snl, m2, 33);
                    printf("  ACCEPTED byte %ld bit %d (0x%02x -> 0x%02x)%s; on another message: %s\n", i, bit,
                           sn[i], mut[i], want ? " [padding]" : " [NOT predicted]", other == 0 ? "ACCEPTED" : "rejected");
                    if (other == 0) bad = 1;
                }
                if ((r == 0) != want) match = 0;
            }
        total += acc;
        printf("  seed %d: %d accepted of %ld hint-bit flips (%d ended abnormally); accepted set %s the predicted padding\n",
               s, acc, (long)(snl - HOFF) * 8, crash, match ? "equals" : "DIFFERS FROM");
        if (!match) bad = 1;
    }
    printf("TOTAL %s: %ld hint-bit flips, %ld accepted byte-distinct signatures%s\n", ALGORITHM_INSTANCE, flips, total,
           bad ? " MISMATCH" : "");
    return bad ? 5 : 0;
}
