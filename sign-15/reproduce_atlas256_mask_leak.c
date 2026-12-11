/* sign-15-7, ATLAS-256 and -512: census of the submitted reference signer.
 * Counts accepted, verifying signatures whose challenge gives ||c*s1||_inf > BETA1
 * (physical p. 21 chooses beta1 so that ||c s1||_inf < beta1), using the package's
 * own unpack_sk/unpack_sig and a negacyclic product.  The secret key is used only
 * to evaluate the statistic.  Control: changed messages must reject.
 * usage: census keys sigs_per_key tag                                            */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "packing.h"
#include "drng.h"
#include "SIG_AlgorithmInstance.h"
DRNG_ctx drng_algorithm;
static int64_t ctr(int64_t x, int64_t m) { x %= m; if (x < 0) x += m; if (x > m / 2) x -= m; return x; }
int main(int argc, char **argv)
{
    if (argc < 4) return 2;
    int nk = atoi(argv[1]), ns = atoi(argv[2]);
    const char *tag = argv[3];
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(tag[i % strlen(tag)] ^ (i * 29));
    if (init_random_number(&drng_algorithm, seed, 48)) return 2;
    unsigned long long lpk = sig_get_pk_len_bytes(), lsk = sig_get_sk_len_bytes(), lsn = sig_get_sn_len_bytes(), a, b, l;
    unsigned char *pk = calloc(lpk, 1), *sk = calloc(lsk, 1), *sn = calloc(lsn + 64, 1);
    long long sigs = 0, bad = 0, chg = 0, coef = 0, over = 0, sigover = 0, maxv = 0;
    static polyvecl s1, z; static polyveck t0, h; static poly c; static int64_t S[L][N], t[2 * N];
    for (int k = 0; k < nk; k++) {
        if (sig_keygen(pk, &a, sk, &b)) { puts("keygen failed"); return 2; }
        unsigned char rho[SEEDBYTES], key[SEEDBYTES], tr[CRHBYTES];
        unpack_sk(rho, key, tr, &s1, &t0, sk);
        for (int i = 0; i < (int)L; i++) for (int j = 0; j < (int)N; j++) S[i][j] = ctr(s1.vec[i].coeffs[j], Q);
        for (int q = 0; q < ns; q++) {
            unsigned char m[40];
            int ml = snprintf((char *)m, sizeof m, "sign-15-7-%s-%d-%d", tag, k, q);
            if (sig_sign(sk, lsk, m, ml, sn, &l)) { puts("sign failed"); return 2; }
            if (sig_verify(pk, lpk, sn, lsn, m, ml) != 0) bad++;
            m[0] ^= 1; if (sig_verify(pk, lpk, sn, lsn, m, ml) == 0) chg++; m[0] ^= 1;
            unpack_sig(&z, &h, &c, sn);
            int64_t cc[N]; int wt = 0, o = 0;
            for (int j = 0; j < (int)N; j++) { cc[j] = ctr(c.coeffs[j], Q); wt += cc[j] != 0; }
            if (wt != (int)KAPPA) { printf("challenge weight %d\n", wt); return 2; }
            sigs++;
            for (int i = 0; i < (int)L; i++) {
                memset(t, 0, sizeof t);
                for (int x = 0; x < (int)N; x++) if (cc[x]) for (int y = 0; y < (int)N; y++) t[x + y] += cc[x] * S[i][y];
                for (int j = 0; j < (int)N; j++) {
                    int64_t v = t[j] - t[j + N]; if (v < 0) v = -v;
                    coef++; if (v > maxv) maxv = v; if (v > (int64_t)BETA1) { over++; o = 1; }
                }
            }
            sigover += o;
        }
    }
    printf("CENSUS N=%u BETA1=%u KAPPA=%u ETA=%u sigs=%lld verify_fail=%lld changed_msg_accepted=%lld coeffs_over=%lld/%lld max=%lld sigs_over=%lld frac=%.4f\n",
           N, BETA1, KAPPA, ETA, sigs, bad, chg, over, coef, maxv, sigover, (double)sigover / sigs);
    return 0;
}
