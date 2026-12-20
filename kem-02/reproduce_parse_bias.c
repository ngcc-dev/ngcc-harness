/* kem-02 Amoeba: Parse (backend/cpapke.c:97-127) forms its second 12-bit candidate as
 * (arr[j+1] >> 4) + (arr[j+2] << 8), so bits 4-7 of x2 are always zero. Only the 224 residues
 * h*256 + l (h <= 13, l <= 15) pass x2 < q = 3457, and each is drawn twice as often as the others.
 * Driver for reproduce_parse_bias.sh. It includes the unmodified cpapke.c to reach the static Parse
 * and expands <seeds> public seeds of RLWE_SEED_LEN bytes, counting every coefficient of a-hat.
 * Output: one line "R <set> n=<coeffs> seeds=<seeds> xof=<calls> S=<count in S> notS=<count>
 * maxS=... minS=... maxN=... minN=... chi2=<vs the predicted law> chi2u=<vs uniform>". */
#include <stdio.h>
#include <stdlib.h>

#include "backend/cpapke.c"

static unsigned long long xof_calls;

/* pseudoXOF is the contest helper; count calls through the linker's --wrap */
int __real_pseudoXOF(unsigned long long ol, const unsigned char *m, unsigned long long ml, unsigned char *o);
int __wrap_pseudoXOF(unsigned long long ol, const unsigned char *m, unsigned long long ml, unsigned char *o)
{
    xof_calls++;
    return __real_pseudoXOF(ol, m, ml, o);
}

static int inS(unsigned v) { return v < 3344 && (v & 0xF0) == 0; }

int main(int argc, char **argv)
{
    int seeds = argc > 1 ? atoi(argv[1]) : 1000;
    static unsigned long long hist[RLWE_Q];
    POLY a;
    SEED seed;
    for (int s = 0; s < seeds; s++) {
        for (int k = 0; k < RLWE_SEED_LEN; k++) seed[k] = (uint8_t)(k * 29 + 7);
        seed[0] = (uint8_t)s; seed[1] = (uint8_t)(s >> 8); seed[2] = (uint8_t)(s >> 16);
        Parse(a, seed);
        for (int i = 0; i < RLWE_N * RLWE_K; i++) {
            if (a[i] >= RLWE_Q) { printf("R out-of-range coefficient %u\n", a[i]); return 1; }
            hist[a[i]]++;
        }
    }
    unsigned long long n = (unsigned long long)seeds * RLWE_N * RLWE_K, cs = 0, cn = 0;
    unsigned long long maxS = 0, minS = ~0ULL, maxN = 0, minN = ~0ULL;
    int sizeS = 0;
    double chi2 = 0, chi2u = 0;
    for (unsigned v = 0; v < RLWE_Q; v++) {
        double e = (double)n * (inS(v) ? 2.0 : 1.0) / 3681.0, eu = (double)n / RLWE_Q;
        chi2 += (hist[v] - e) * (hist[v] - e) / e;
        chi2u += (hist[v] - eu) * (hist[v] - eu) / eu;
        if (inS(v)) {
            sizeS++; cs += hist[v];
            if (hist[v] > maxS) maxS = hist[v];
            if (hist[v] < minS) minS = hist[v];
        } else {
            cn += hist[v];
            if (hist[v] > maxN) maxN = hist[v];
            if (hist[v] < minN) minN = hist[v];
        }
    }
    printf("R %s n=%llu seeds=%d xof=%llu sizeS=%d S=%llu notS=%llu maxS=%llu minS=%llu maxN=%llu minN=%llu "
           "chi2=%.1f chi2u=%.1f\n", argc > 2 ? argv[2] : "?", n, seeds, xof_calls, sizeS, cs, cn,
           maxS, minS, maxN, minN, chi2, chi2u);
    return 0;
}
