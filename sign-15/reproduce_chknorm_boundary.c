/* sign-15: poly_chknorm computes |x| + 1 for every negative centred coefficient
 * x = mod - v, because t ^= (t >> 31) is a one's-complement negation.
 *
 * Built inside one MORNING-ATLAS tree with that tree's sources, either as
 * shipped or with a poly.c whose negation is corrected (two's complement).
 *
 *   unit                      exhaustive over the standard representatives
 *                             [0, mod) for the three bounds the code uses:
 *                             values wrongly rejected and wrongly accepted
 *   sign OUT SEED KEYS SIGS   keys and signatures through sig_keygen and
 *                             sig_sign (ICCS DRBG seeded); counts the z
 *                             coefficients equal to +(B - 1) and -(B - 1)
 *   verify IN                 sig_verify on every record; for rejected ones,
 *                             whether z has a -(B - 1) coefficient
 *
 * Record: pk || signature || 33-byte message. Detached verification copies
 * sn[CRYPTO_BYTES..] into m, so sn = signature || message is passed. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "packing.h"
#include "drng.h"
#include "SIG_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
#define MLEN 33
#define REC (CRYPTO_PUBLICKEYBYTES + CRYPTO_BYTES + MLEN)
#define BZ (GAMMA1 - BETA1)
#ifndef ATLAS_LABEL
#define ATLAS_LABEL "?"
#endif

static void unit_case(const char *name, uint32_t B, uint32_t mod) {
  static poly p;
  unsigned long wrong_rej = 0, wrong_acc = 0;
  uint32_t first_rej = 0;
  for (uint32_t a = 0; a < mod; a++) {
    uint32_t c = a < mod / 2 ? a : mod - a; /* centred magnitude; mod/2 counts as mod/2 */
    for (unsigned i = 0; i < N; i++) p.coeffs[i] = a;
    int r = poly_chknorm(&p, B, (int)mod);
    if (r && c < B) { if (!wrong_rej) first_rej = a; wrong_rej++; }
    if (!r && c >= B) wrong_acc++;
  }
  printf("UNIT %s %s: B=%u mod=%u: wrongly rejected %lu (first %u = -%u), wrongly accepted %lu\n",
         ATLAS_LABEL, name, B, mod, wrong_rej, first_rej, mod - first_rej, wrong_acc);
}

static void zcount(const unsigned char *sig, unsigned long *pos, unsigned long *neg) {
  static polyvecl z;
  static polyveck h;
  static poly c;
  unpack_sig(&z, &h, &c, sig);
  for (unsigned i = 0; i < L; i++)
    for (unsigned j = 0; j < N; j++) {
      *pos += z.vec[i].coeffs[j] == BZ - 1;
      *neg += z.vec[i].coeffs[j] == Q - (BZ - 1);
    }
}

static unsigned char *read_all(const char *path, size_t *n) {
  FILE *f = fopen(path, "rb");
  if (!f) return NULL;
  fseek(f, 0, SEEK_END);
  long len = ftell(f);
  fseek(f, 0, SEEK_SET);
  unsigned char *b = malloc(len > 0 ? (size_t)len : 1);
  if (!b || fread(b, 1, (size_t)len, f) != (size_t)len) { fclose(f); free(b); return NULL; }
  fclose(f);
  *n = (size_t)len;
  return b;
}

static int mode_sign(const char *out, unsigned seed, unsigned keys, unsigned sigs) {
  unsigned char s[48];
  static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_BYTES + MLEN + 64];
  unsigned char m[MLEN];
  unsigned long long pl, sl, snl;
  unsigned long pos = 0, neg = 0, withneg = 0;
  for (unsigned i = 0; i < 48; i++) s[i] = (unsigned char)(seed * 37u + 5u * i + 1u);
  init_random_number(&drng_algorithm, s, 48);
  FILE *f = fopen(out, "wb");
  if (!f) return 3;
  for (unsigned k = 0; k < keys; k++) {
    if (sig_keygen(pk, &pl, sk, &sl)) return 4;
    for (unsigned j = 0; j < sigs; j++) {
      for (unsigned i = 0; i < MLEN; i++) m[i] = (unsigned char)(seed + 3 * k + 7 * j + i);
      m[0] = (unsigned char)j; m[1] = (unsigned char)(j >> 8); m[2] = (unsigned char)k;
      if (sig_sign(sk, sl, m, MLEN, sig, &snl)) return 5;
      unsigned long n0 = neg;
      zcount(sig, &pos, &neg);
      withneg += neg != n0;
      fwrite(pk, 1, CRYPTO_PUBLICKEYBYTES, f);
      fwrite(sig, 1, CRYPTO_BYTES, f);
      fwrite(m, 1, MLEN, f);
    }
  }
  fclose(f);
  printf("SIGN %s: %u signatures, %u z coefficients each (B = %u): %lu equal +(B-1), %lu equal -(B-1), %lu signatures with a -(B-1)\n",
         ATLAS_LABEL, keys * sigs, L * N, BZ, pos, neg, withneg);
  return 0;
}

static int mode_verify(const char *in) {
  size_t n;
  unsigned char *b = read_all(in, &n);
  if (!b || n % REC) return 3;
  static unsigned char sn[CRYPTO_BYTES + MLEN], m[MLEN], p[CRYPTO_PUBLICKEYBYTES];
  size_t recs = n / REC, acc = 0, rej_neg = 0, rej_other = 0, acc_neg = 0;
  for (size_t r = 0; r < recs; r++) {
    unsigned char *q = b + r * REC;
    unsigned long pos = 0, neg = 0;
    zcount(q + CRYPTO_PUBLICKEYBYTES, &pos, &neg);
    memcpy(p, q, sizeof p);
    memcpy(sn, q + CRYPTO_PUBLICKEYBYTES, CRYPTO_BYTES);
    memcpy(sn + CRYPTO_BYTES, q + CRYPTO_PUBLICKEYBYTES + CRYPTO_BYTES, MLEN);
    memcpy(m, sn + CRYPTO_BYTES, MLEN);
    int rc = sig_verify(p, sizeof p, sn, CRYPTO_BYTES, m, MLEN);
    if (rc == 0) { acc++; acc_neg += neg != 0; }
    else if (neg) rej_neg++;
    else rej_other++;
  }
  printf("VERIFY %s: accepted %zu/%zu (%zu of them with a -(B-1) coefficient); rejected %zu with a -(B-1) coefficient, %zu others\n",
         ATLAS_LABEL, acc, recs, acc_neg, rej_neg, rej_other);
  free(b);
  return 0;
}

int main(int argc, char **argv) {
  if (argc >= 2 && !strcmp(argv[1], "unit")) {
    unit_case("z (verify, sign)", GAMMA1 - BETA1, Q);
    unit_case("w-cs2 low bits (sign)", GAMMA2_BAR - BETA2, P);
    unit_case("c*t0 (sign)", GAMMA2_BAR, Q);
    return 0;
  }
  if (argc >= 6 && !strcmp(argv[1], "sign"))
    return mode_sign(argv[2], (unsigned)atoi(argv[3]), (unsigned)atoi(argv[4]), (unsigned)atoi(argv[5]));
  if (argc >= 3 && !strcmp(argv[1], "verify")) return mode_verify(argv[2]);
  fprintf(stderr, "usage\n");
  return 2;
}
