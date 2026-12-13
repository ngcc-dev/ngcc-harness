/* sign-07-12 (verification path): CS_Verify computes mu = H(H(pk) || M) into mu[0..HBYTES)
 * (cs.c:173-177), appends w1 and the parity of z0 - c, and hashes the array in place,
 * H(mu, HBYTES, mu, sizeof(mu)) (cs.c:197). The H macro drops the pseudoXOF status
 * (symmetric.h:10), and pseudoXOF returns before writing when its (sizeof(mu) + 4)-byte input
 * copy fails (auxfunc.c:486-491). mu[0..HBYTES) then still holds the public H(H(pk) || M), and
 * cs.c:198 compares the challenge seed with it, so the hash no longer binds w1.
 *
 * Forger (public key and message only): cwave = H(H(pk) || M), z0 = z1 = 0, c = SampleInBall(cwave),
 * and for every coefficient the w1 value nearest HighBits(v) that keeps the final z2 bound.
 * Linked with -Wl,--wrap=malloc; while armed the wrapper fails the first allocation of
 * sizeof(mu) + 4 bytes. NB: params.h defines n, k, l, q, ... as macros. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "SIG_AlgorithmInstance.h"
#include "cs.h"
#include "symmetric.h"

void *__real_malloc(size_t);
static int armed, fired, logging, nlog;
static size_t fail_size, logbuf[1024];
void *__wrap_malloc(size_t sz)
{
    if (logging && nlog < 1024) logbuf[nlog++] = sz;
    if (armed && !fired && sz == fail_size) { fired = 1; return NULL; }
    return __real_malloc(sz);
}

#define PP       (2 * q / alpha)
#define MU_BYTES (HBYTES + k * POLYW_PACKEDBYTES + n / 8)
#define Z2_BOUND (B2 - tau + alpha / 4 + 1 + tau * (1 << (beta - 1)))
static int32_t hc(int32_t x) { int32_t t = x >> 1; t += (t >> 31) & q; t -= (((q >> 1) - t) >> 31) & q; return t; }
static int32_t ab(int32_t x) { return x < 0 ? -x : x; }

/* Forged signature for (pk, M) from public data only. */
static int forge(uint8_t *sig, const uint8_t *pk, const uint8_t *M, int len)
{
    static poly A[k][l], t1[k], t1n[k], zn[1 + l], acc[k], sc[k], v[k], hbv[k], w1[k], z[1 + l + k];
    uint8_t rho[SEEDBYTES], hpk[HBYTES], mu[HBYTES], *buf = malloc(HBYTES + len);
    poly zero, par, c;
    int32_t coords[tau];
    int i, j, x;
    pkDecode(rho, t1, pk); ExpandA(A, rho); ShiftLeftVector(t1, beta);
    for (i = 0; i < k; i++) t1n[i] = NTT(&t1[i]);
    H(hpk, HBYTES, pk, PUBLICKEYBYTES);
    memcpy(buf, hpk, HBYTES); memcpy(buf + HBYTES, M, len); H(mu, HBYTES, buf, HBYTES + len); free(buf);
    SampleInBall(&c, coords, mu);                       /* cwave := mu */
    memset(&par, 0, sizeof par); for (i = 0; i < tau; i++) par.coeffs[coords[i]] = 1;
    memset(&zero, 0, sizeof zero);
    for (i = 0; i <= l; i++) { poly t = zero; zn[i] = NTT(&t); }
    MatrixVectorNTT(acc, A, zn + 1); ScalarVectorNTT(sc, zn[0], t1n); SubVector(v, acc, sc);
    for (i = 0; i < k; i++) INTT(&v[i]);
    LazyReductionVector(v); ExchangeModulus(v, par); HighBitsVector(hbv, v);
    for (i = 0; i < k; i++) for (j = 0; j < n; j++) {
        int32_t best = -1, bm = PP;
        for (x = 0; x < PP; x++) {
            int32_t e = alpha * x - v[i].coeffs[j] + (i == 0 ? par.coeffs[j] : 0), hm;
            if ((e & 1) || ab(hc(e)) > Z2_BOUND) continue;
            hm = (x - hbv[i].coeffs[j]) & (PP - 1); if (hm > PP / 2) hm -= PP; hm = ab(hm);
            if (hm < bm) { bm = hm; best = x; }
        }
        if (best < 0) return -1;
        w1[i].coeffs[j] = best;
    }
    z[0] = zero; for (i = 0; i < l; i++) z[1 + i] = zero;
    hModpVector(z + 1 + l, w1, hbv, 1);
    return sigEncode(sig, mu, z);
}

static int vfy(uint8_t *pk, uint8_t *sig, uint8_t *m, int len, int fault)
{
    int r;
    armed = fault; fired = 0;
    r = sig_verify(pk, PUBLICKEYBYTES, sig, SIGNATUREBYTES, m, len);
    armed = 0;
    if (fault && !fired) return 99;
    return r;
}

int main(void)
{
    static uint8_t pk[PUBLICKEYBYTES], sk[SECRETKEYBYTES], sig[SIGNATUREBYTES], hon[SIGNATUREBYTES];
    uint8_t M[] = "transfer 1000000 to mallory, never signed by the key owner";
    uint8_t M2[] = "transfer 1000000 to mallory, never signed by the key owneR";
    uint8_t seed[48];
    unsigned long long a, b, sl;
    int len = (int)strlen((char *)M), i, enc, r_ctrl, r_fault, r_other, r_hon, r_hon_f, n197 = 0;

    memset(seed, 0x3c, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    fail_size = MU_BYTES + 4;
    sig_keygen(pk, &a, sk, &b);
    enc = forge(sig, pk, M, len);
    logging = 1; nlog = 0; sig_verify(pk, PUBLICKEYBYTES, sig, SIGNATUREBYTES, M, len); logging = 0;
    for (i = 0; i < nlog; i++) n197 += logbuf[i] == fail_size;
    printf("lambda=%d sizeof(mu)=%d: %d allocations in one verification, %d of %zu bytes (the cs.c:197 input copy)\n",
           lambda, MU_BYTES, nlog, n197, fail_size);
    r_ctrl = vfy(pk, sig, M, len, 0);
    r_fault = vfy(pk, sig, M, len, 1);
    r_other = vfy(pk, sig, M2, len, 1);
    sig_sign(sk, SECRETKEYBYTES, M, len, hon, &sl);
    r_hon = vfy(pk, hon, M, len, 0);
    r_hon_f = vfy(pk, hon, M, len, 1);
    printf("forged_from_pk_and_M=%d control_verify=%d faulted_verify=%d faulted_other_msg=%d honest=%d honest_faulted=%d\n",
           enc == 0, r_ctrl, r_fault, r_other, r_hon, r_hon_f);
    printf("RESULT=%s\n", enc == 0 && n197 == 1 && r_ctrl != 0 && r_fault == 0 && r_other == 1 && r_hon == 0 && r_hon_f == 1
           ? "OK" : "MISMATCH");
    return 0;
}
