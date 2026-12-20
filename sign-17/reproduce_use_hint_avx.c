/* OPSsig-128-avx2 use_hint_avx: blend on the sign bit of a0, so a0 == 0 with
 * hint 1 moves the high bits up (+1) where use_hint and Algorithm 32 move them
 * down (-1).
 *
 * Built twice: with -DOPS_REF against the OPSsig-128 reference sources
 * (modes: craft, honest, audit, verify) and without it against the
 * OPSsig-128-avx2 sources (modes: honest, verify).
 *
 *   craft  OUT        t1 = 0 public key; three signatures on one message with
 *                     z chosen so that one coefficient of Az has a0 == 0:
 *                     [0] hint 1 there, challenge from the reference rule,
 *                     [1] hint 1 there, challenge from the AVX2 rule,
 *                     [2] no hint (control).
 *   honest OUT SEED KEYS SIGS   honest keys and signatures through sig_keygen
 *                     and sig_sign, seeded through the ICCS DRBG.
 *   audit  IN         (reference) for every record, recompute the verifier's
 *                     Az - c*t1*2^d and count hint-1 coefficients with a0 == 0
 *                     and all coefficients with a0 == 0.
 *   flip   IN OUT     (reference) for every honest coefficient with a0 == 0,
 *                     write the signature with its hint set to 1 there.
 *   verify IN         sig_verify on every record; prints the verdicts.
 *
 * Record: pk || sig || 32-byte message. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"

DRNG_ctx drng_algorithm;

#define MLEN 32
#define REC (CRYPTO_PUBLICKEYBYTES + CRYPTO_BYTES + MLEN)

#ifndef OPS_LABEL
#define OPS_LABEL "?"
#endif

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

static int mode_verify(const char *in) {
  size_t n;
  unsigned char *b = read_all(in, &n);
  if (!b || n % REC) return 3;
  size_t recs = n / REC, acc = 0;
  printf("VERIFY %s:", OPS_LABEL);
  for (size_t r = 0; r < recs; r++) {
    unsigned char *p = b + r * REC;
    int rc = sig_verify(p, CRYPTO_PUBLICKEYBYTES, p + CRYPTO_PUBLICKEYBYTES, CRYPTO_BYTES,
                        p + CRYPTO_PUBLICKEYBYTES + CRYPTO_BYTES, MLEN);
    acc += (rc == 0);
    if (recs <= 8) printf(" %d", rc);
  }
  printf(" accepted=%zu/%zu\n", acc, recs);
  free(b);
  return 0;
}

static int mode_honest(const char *out, unsigned seed, unsigned keys, unsigned sigs) {
  unsigned char s[48];
  for (unsigned i = 0; i < sizeof s; i++) s[i] = (unsigned char)(seed * 131u + i);
  if (init_random_number(&drng_algorithm, s, sizeof s)) return 3;
  FILE *f = fopen(out, "wb");
  if (!f) return 3;
  unsigned char *pk = malloc(CRYPTO_PUBLICKEYBYTES), *sk = malloc(CRYPTO_SECRETKEYBYTES);
  unsigned char sig[CRYPTO_BYTES], m[MLEN];
  unsigned long long pl, sl, gl;
  for (unsigned k = 0; k < keys; k++) {
    if (sig_keygen(pk, &pl, sk, &sl)) return 4;
    for (unsigned j = 0; j < sigs; j++) {
      memset(m, 0, MLEN);
      snprintf((char *)m, MLEN, "honest %u/%u/%u", seed, k, j);
      if (sig_sign(sk, sl, m, MLEN, sig, &gl) || gl != CRYPTO_BYTES) return 5;
      fwrite(pk, 1, CRYPTO_PUBLICKEYBYTES, f);
      fwrite(sig, 1, CRYPTO_BYTES, f);
      fwrite(m, 1, MLEN, f);
    }
  }
  fclose(f);
  free(pk); free(sk);
  printf("HONEST %s: %u keys x %u signatures written\n", OPS_LABEL, keys, sigs);
  return 0;
}

#ifdef OPS_REF
#include "auxfunc.h"
#include "packing.h"
#include "poly.h"
#include "polyvec.h"
#include "rounding.h"

static void message_rep(uint8_t mu[CRHBYTES], const uint8_t *pk, const uint8_t *m) {
  uint8_t tmp[CRHBYTES + 2 + MLEN];
  pseudohash(CRHBYTES * 8, pk, CRYPTO_PUBLICKEYBYTES * 8ULL, tmp);
  tmp[CRHBYTES] = 0; tmp[CRHBYTES + 1] = 0; /* empty context, as sig_verify */
  memcpy(tmp + CRHBYTES + 2, m, MLEN);
  pseudohash(CRHBYTES * 8, tmp, sizeof tmp * 8ULL, mu);
}

/* The verifier's Az - c*t1*2^d, reduced to [0, q), as in crypto_sign_verify_internal. */
static void verifier_w(polyveck *w, const polyvecl mat[K], polyvecl z, polyveck t1, const uint8_t c[CTILDEBYTES]) {
  poly cp;
  poly_challenge(&cp, c);
  polyvecl_ntt(&z);
  polyvec_matrix_pointwise_montgomery(w, mat, &z);
  poly_ntt(&cp);
  polyveck_shiftl(&t1);
  polyveck_ntt(&t1);
  polyveck_pointwise_poly_montgomery(&t1, &cp, &t1);
  polyveck_sub(w, w, &t1);
  polyveck_reduce(w);
  polyveck_invntt_tomont(w);
  polyveck_caddq(w);
}

static void challenge(uint8_t c[CTILDEBYTES], const uint8_t mu[CRHBYTES], const polyveck *w1) {
  uint8_t ctmp[CRHBYTES + K * POLYW1_PACKEDBYTES];
  memcpy(ctmp, mu, CRHBYTES);
  polyveck_pack_w1(ctmp + CRHBYTES, w1);
  sm3hash(CTILDEBYTES * 8, ctmp, sizeof ctmp * 8ULL, c);
}

static int64_t modinv(int64_t a) { /* q is prime */
  int64_t r = 1, e = Q - 2;
  a %= Q; if (a < 0) a += Q;
  while (e) { if (e & 1) r = r * a % Q; a = a * a % Q; e >>= 1; }
  return r;
}

static int mode_craft(const char *out) {
  uint8_t rho[SEEDBYTES], pk[CRYPTO_PUBLICKEYBYTES], mu[CRHBYTES], m[MLEN], c[CTILDEBYTES];
  uint8_t sig[3][CRYPTO_BYTES];
  polyvecl mat[K], z;
  polyveck t1, w, w1, h, w0;
  for (unsigned i = 0; i < SEEDBYTES; i++) rho[i] = (uint8_t)(0x5a ^ i);
  memset(&t1, 0, sizeof t1);
  pack_pk(pk, rho, &t1);
  memset(m, 0, MLEN);
  memcpy(m, "sign-17 use_hint_avx a0 == 0", 28);
  message_rep(mu, pk, m);
  polyvec_matrix_expand(mat, rho);
  memset(c, 0, sizeof c);

  /* Column of A for z = e_0 (first coefficient of z[0]). */
  memset(&z, 0, sizeof z);
  z.vec[0].coeffs[0] = 1;
  verifier_w(&w, mat, z, t1, c);

  /* Find a coefficient (i, j), a bucket k and |z0| < GAMMA1 - BETA with
   * z0 * w[i][j] == k * 2 * GAMMA2 (mod q): there a0 == 0 exactly. */
  int fi = -1, fj = -1;
  int32_t z0 = 0;
  for (int i = 0; i < K && fi < 0; i++)
    for (int j = 0; j < N && fi < 0; j++) {
      if (w.vec[i].coeffs[j] == 0) continue;
      int64_t inv = modinv(w.vec[i].coeffs[j]);
      for (int k = 1; k < 16; k++) {
        int64_t t = (int64_t)k * 2 * GAMMA2 % Q * inv % Q;
        if (t > Q / 2) t -= Q;
        if (t != 0 && llabs(t) < GAMMA1 - BETA) { fi = i; fj = j; z0 = (int32_t)t; break; }
      }
    }
  if (fi < 0) { fprintf(stderr, "no coordinate\n"); return 3; }
  z.vec[0].coeffs[0] = z0;
  verifier_w(&w, mat, z, t1, c);
  int32_t a0, a1 = decompose(&a0, w.vec[fi].coeffs[fj]);
  if (a0 != 0) { fprintf(stderr, "a0 = %d\n", a0); return 3; }

  memset(&h, 0, sizeof h);
  h.vec[fi].coeffs[fj] = 1;
  polyveck_use_hint(&w1, &w, &h);           /* reference rule: (a1 - 1) & 15 */
  int32_t ref_hi = w1.vec[fi].coeffs[fj];
  challenge(c, mu, &w1);
  pack_sig(sig[0], c, &z, &h);
  w1.vec[fi].coeffs[fj] = (a1 + 1) & 15;    /* AVX2 rule: (a1 + 1) & 15 */
  challenge(c, mu, &w1);
  pack_sig(sig[1], c, &z, &h);
  memset(&h, 0, sizeof h);
  polyveck_decompose(&w1, &w0, &w);         /* control: no hint */
  challenge(c, mu, &w1);
  pack_sig(sig[2], c, &z, &h);

  FILE *f = fopen(out, "wb");
  if (!f) return 3;
  for (int s = 0; s < 3; s++) {
    fwrite(pk, 1, CRYPTO_PUBLICKEYBYTES, f);
    fwrite(sig[s], 1, CRYPTO_BYTES, f);
    fwrite(m, 1, MLEN, f);
  }
  fclose(f);
  printf("CRAFT: t1 = 0 key, z[0][0] = %d, w[%d][%d] = %d = %d*2*GAMMA2, a0 = 0; hint 1 there gives %d (reference) or %d (AVX2)\n",
         z0, fi, fj, w.vec[fi].coeffs[fj], a1, ref_hi, (a1 + 1) & 15);
  return 0;
}

static int mode_audit(const char *in) {
  size_t n;
  unsigned char *b = read_all(in, &n);
  if (!b || n % REC) return 3;
  size_t recs = n / REC;
  unsigned long hint1 = 0, hint1_zero = 0, zero = 0, coeffs = 0;
  uint8_t rho[SEEDBYTES], c[CTILDEBYTES];
  polyvecl mat[K], z;
  polyveck t1, w, h;
  for (size_t r = 0; r < recs; r++) {
    unsigned char *p = b + r * REC;
    unpack_pk(rho, &t1, p);
    if (unpack_sig(c, &z, &h, p + CRYPTO_PUBLICKEYBYTES)) return 4;
    polyvec_matrix_expand(mat, rho);
    verifier_w(&w, mat, z, t1, c);
    for (int i = 0; i < K; i++)
      for (int j = 0; j < N; j++) {
        int32_t a0;
        decompose(&a0, w.vec[i].coeffs[j]);
        coeffs++;
        hint1 += h.vec[i].coeffs[j] != 0;
        zero += a0 == 0;
        hint1_zero += (a0 == 0 && h.vec[i].coeffs[j] != 0);
      }
  }
  printf("AUDIT: %zu signatures, %lu coefficients: %lu with hint 1, %lu with a0 == 0, %lu with both\n",
         recs, coeffs, hint1, zero, hint1_zero);
  free(b);
  return 0;
}

static int mode_flip(const char *in, const char *out) {
  size_t n;
  unsigned char *b = read_all(in, &n);
  if (!b || n % REC) return 3;
  FILE *f = fopen(out, "wb");
  if (!f) return 3;
  size_t recs = n / REC, made = 0;
  uint8_t rho[SEEDBYTES], c[CTILDEBYTES], sig[CRYPTO_BYTES];
  polyvecl mat[K], z;
  polyveck t1, w, h;
  for (size_t r = 0; r < recs; r++) {
    unsigned char *p = b + r * REC;
    unpack_pk(rho, &t1, p);
    if (unpack_sig(c, &z, &h, p + CRYPTO_PUBLICKEYBYTES)) return 4;
    polyvec_matrix_expand(mat, rho);
    verifier_w(&w, mat, z, t1, c);
    for (int i = 0; i < K; i++)
      for (int j = 0; j < N; j++) {
        int32_t a0;
        decompose(&a0, w.vec[i].coeffs[j]);
        if (a0 != 0 || h.vec[i].coeffs[j]) continue;
        polyveck h2 = h;
        h2.vec[i].coeffs[j] = 1;
        pack_sig(sig, c, &z, &h2);
        fwrite(p, 1, CRYPTO_PUBLICKEYBYTES, f);
        fwrite(sig, 1, CRYPTO_BYTES, f);
        fwrite(p + CRYPTO_PUBLICKEYBYTES + CRYPTO_BYTES, 1, MLEN, f);
        made++;
      }
  }
  fclose(f);
  free(b);
  printf("FLIP: %zu honest signatures with hint set to 1 at a coefficient with a0 == 0\n", made);
  return 0;
}
#endif

int main(int argc, char **argv) {
  if (argc >= 3 && !strcmp(argv[1], "verify")) return mode_verify(argv[2]);
  if (argc >= 6 && !strcmp(argv[1], "honest"))
    return mode_honest(argv[2], (unsigned)atoi(argv[3]), (unsigned)atoi(argv[4]), (unsigned)atoi(argv[5]));
#ifdef OPS_REF
  if (argc >= 3 && !strcmp(argv[1], "craft")) return mode_craft(argv[2]);
  if (argc >= 3 && !strcmp(argv[1], "audit")) return mode_audit(argv[2]);
  if (argc >= 4 && !strcmp(argv[1], "flip")) return mode_flip(argv[2], argv[3]);
#endif
  fprintf(stderr, "usage\n");
  return 2;
}
