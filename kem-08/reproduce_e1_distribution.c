/* kem-08-4: which noise sampler does BW-KEM-c128 indcpa_enc use for e1?
 * Fig. 2 (BW-PKE.Enc line 3) draws (e1, e2) from B_eta2; Table 2 gives eta2 = 5 for c128.
 * The driver encrypts with the unmodified indcpa_enc, then rebuilds u = Compress(A^T r + e1)
 * and v with the library's own primitives, drawing e1 either with poly_getnoise_eta1 (as the
 * code does) or with poly_getnoise_eta2 (as Fig. 2 does), and compares the bytes of u and v.
 * It also measures the two library samplers (support and variance) and honest decryption. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "indcpa.h"
#include "poly.h"
#include "polyvec.h"

static unsigned long long st = 0x9e3779b97f4a7c15ULL;
static uint8_t rb(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return (uint8_t)(st >> 32); }

static void rebuild(uint8_t c[KYBER_INDCPA_BYTES], const uint8_t m[KYBER_INDCPA_MSGBYTES],
                    const uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], const uint8_t coins[KYBER_SYMBYTES],
                    int e1_eta2)
{
  polyvec t, sp, ep, b, at[KYBER_K];
  poly v, k, epp;
  uint8_t seed[KYBER_SYMBYTES] = {0};
  uint8_t nonce = 0;
  int i;
  polyvec_frombytes(&t, pk);
  memcpy(seed, pk + KYBER_POLYVECBYTES, BWKEM128_PUBLICSEEDBYTES);
  gen_matrix(at, seed, 1);
  poly_frommsg(&k, m);
  for (i = 0; i < KYBER_K; i++) poly_getnoise_eta1(&sp.vec[i], coins, nonce++);
  for (i = 0; i < KYBER_K; i++) {
    if (e1_eta2) poly_getnoise_eta2(&ep.vec[i], coins, nonce++);
    else         poly_getnoise_eta1(&ep.vec[i], coins, nonce++);
  }
  poly_getnoise_eta2(&epp, coins, nonce++);
  polyvec_ntt(&sp);
  for (i = 0; i < KYBER_K; i++) polyvec_basemul_acc_montgomery(&b.vec[i], &at[i], &sp);
  polyvec_basemul_acc_montgomery(&v, &t, &sp);
  polyvec_invntt_tomont(&b);
  poly_invntt_tomont(&v);
  polyvec_add(&b, &b, &ep);
  poly_add(&v, &v, &epp);
  poly_add(&v, &v, &k);
  polyvec_reduce(&b);
  poly_reduce(&v);
  polyvec_compress(c, &b);
  poly_compress(c + KYBER_POLYVECCOMPRESSEDBYTES, &v);
}

static void sampler_stats(int which, int *maxabs, double *var)
{
  uint8_t seed[KYBER_SYMBYTES];
  long n = 0; double s2 = 0; int mx = 0;
  for (int t = 0; t < 400; t++) {
    poly p;
    for (int i = 0; i < KYBER_SYMBYTES; i++) seed[i] = rb();
    if (which == 1) poly_getnoise_eta1(&p, seed, (uint8_t)t);
    else            poly_getnoise_eta2(&p, seed, (uint8_t)t);
    for (int i = 0; i < KYBER_N; i++) {
      int x = p.coeffs[i];
      if (abs(x) > mx) mx = abs(x);
      s2 += (double)x * x; n++;
    }
  }
  *maxabs = mx; *var = s2 / n;
}

int main(int argc, char **argv)
{
  int T = argc > 1 ? atoi(argv[1]) : 2000;
  static uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], sk[KYBER_INDCPA_SECRETKEYBYTES];
  long ucode = 0, vcode = 0, ufig = 0, vfig = 0, dec = 0, total = 0;
  int mx1, mx2; double v1, v2;

  sampler_stats(1, &mx1, &v1);
  sampler_stats(2, &mx2, &v2);
  printf("KYBER_K=%d KYBER_ETA1=%d KYBER_ETA2=%d\n", KYBER_K, KYBER_ETA1, KYBER_ETA2);
  printf("poly_getnoise_eta1: max|x|=%d variance=%.3f (B_6: 6, 3.000)\n", mx1, v1);
  printf("poly_getnoise_eta2: max|x|=%d variance=%.3f (B_5: 5, 2.500)\n", mx2, v2);

  for (int key = 0; key < 3; key++) {
    uint8_t kc[KYBER_SYMBYTES];
    for (int i = 0; i < KYBER_SYMBYTES; i++) kc[i] = rb();
    indcpa_keypair_derand(pk, sk, kc);
    for (int t = 0; t < T; t++) {
      uint8_t m[KYBER_INDCPA_MSGBYTES], m2[KYBER_INDCPA_MSGBYTES], co[KYBER_SYMBYTES];
      uint8_t c[KYBER_INDCPA_BYTES], c2[KYBER_INDCPA_BYTES];
      for (size_t i = 0; i < sizeof m; i++) m[i] = rb();
      for (size_t i = 0; i < sizeof co; i++) co[i] = rb();
      indcpa_enc(c, m, pk, co);
      rebuild(c2, m, pk, co, 0);
      ucode += !memcmp(c, c2, KYBER_POLYVECCOMPRESSEDBYTES);
      vcode += !memcmp(c + KYBER_POLYVECCOMPRESSEDBYTES, c2 + KYBER_POLYVECCOMPRESSEDBYTES, KYBER_POLYCOMPRESSEDBYTES);
      rebuild(c2, m, pk, co, 1);
      ufig += !memcmp(c, c2, KYBER_POLYVECCOMPRESSEDBYTES);
      vfig += !memcmp(c + KYBER_POLYVECCOMPRESSEDBYTES, c2 + KYBER_POLYVECCOMPRESSEDBYTES, KYBER_POLYCOMPRESSEDBYTES);
      indcpa_dec(m2, c, sk);
      dec += !memcmp(m, m2, sizeof m);
      total++;
    }
  }
  printf("e1 with poly_getnoise_eta1 (code, B_%d): u identical %ld/%ld, v identical %ld/%ld\n",
         KYBER_ETA1, ucode, total, vcode, total);
  printf("e1 with poly_getnoise_eta2 (Fig. 2, B_%d): u identical %ld/%ld, v identical %ld/%ld\n",
         KYBER_ETA2, ufig, total, vfig, total);
  printf("honest decryption: %ld/%ld\n", dec, total);
  printf("RESULT %d %d %ld %ld %ld %ld %ld %ld %d %d\n", KYBER_ETA1, KYBER_ETA2, total, ucode, vcode, ufig, vfig, dec,
         mx1, mx2);
  return 0;
}
