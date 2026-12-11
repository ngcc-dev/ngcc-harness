/* Lynxer chall3 budget with the shipped reference code. Built with -DPID=<parameter id>
 * -DBITS=<lambda> against quicksilver.c, owf.c, lynx_matrices.c, universal_hashing.c,
 * fields.c, instances.c, utils.c and the default pseudo-XOF.
 * 1. Which chall3 bits decode_all_chall_3 reads and which the grinding check forces to 0.
 * 2. The shipped QuickSilver prover and verifier on explicit VOLE correlations
 *    Q[i] = V[i] ^ Delta_i * u: an honest witness is accepted at every Delta; a false
 *    witness (key k', public key of k) leaves the residual E*Delta^2 with E != 0; shifting
 *    a1 and a0 makes it vanish at two chosen admissible Delta, and only there; with the
 *    honest witness (degree 1) a shift plants one root only. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "instances.h"
#include "utils.h"
#include "fields.h"
#include "owf.h"
#include "quicksilver.h"
#define C2(a,b) a##b
#define C(a,b) C2(a,b)
#define FT C(C(bf,BITS),_t)
#define F(op) C(C(bf,BITS),_##op)
#define PROVE C(C(lynx_,BITS),_prover)
#define VERIFY C(C(lynx_,BITS),_verifier)
#define OWF C(owf_lynx_,BITS)
#define NB (BITS/8)
#ifndef T
#define T 4   /* random Delta values per check */
#endif
/* voleith_impl.c:249-256, checked with grep -F by the caller */
static bool check_challenge_3(const uint8_t* chall_3, unsigned int start, unsigned int lambda) {
  for (unsigned int bit_i = start; bit_i != lambda; ++bit_i)
    if (ptr_get_bit(chall_3, bit_i)) return false;
  return true;
}
static unsigned long long st = 0x243F6A8885A308D3ULL;
static unsigned char rb(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return (unsigned char)(st >> 29); }
static void rbytes(uint8_t* b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = rb(); }
static void adm(uint8_t* b, unsigned lam, unsigned w) { rbytes(b, NB); for (unsigned i = lam - w; i < lam; i++) ptr_set_bit(b, i, 0); }
static int eq(FT a, FT b) { uint8_t x[NB], y[NB]; F(store)(x, a); F(store)(y, b); return !memcmp(x, y, NB); }

static const sig_paramset_t* p;
static unsigned lam, ell, hatb;          /* lambda, witness bits, VOLE row bytes */
static uint8_t *u, **V, **Q, in[NB], out[NB], ch2[3 * NB + 8];

/* shipped verifier: returns a0' for witness mask d, a1 and Delta = chall3 */
static FT verify_at(const uint8_t* d, const uint8_t* a1, const uint8_t* delta) {
  for (unsigned i = 0; i < lam; i++)
    for (unsigned j = 0; j < hatb; j++) Q[i][j] = V[i][j] ^ (ptr_get_bit(delta, i) ? u[j] : 0);
  uint8_t a0[NB];
  VERIFY(a0, d, Q, in, out, ch2, delta, a1, p);
  return F(load)(a0);
}

int main(void) {
  p = sig_get_paramset(PID);
  lam = p->csp; ell = p->lenwit;
  unsigned w = p->POWLevel, dec = 0, zero = 0, both = 0;
  for (unsigned j = 0; j < lam; j++) {
    uint8_t c[NB]; uint16_t dd[128]; memset(c, 0, NB); memset(dd, 0, sizeof dd); ptr_set_bit(c, j, 1);
    decode_all_chall_3(dd, c, p);
    int us = 0; for (unsigned i = 0; i < p->tau; i++) us |= dd[i] != 0;
    int z = !check_challenge_3(c, lam - w, lam);
    dec += us; zero += z; both += us && z;
  }

  /* VOLE correlations: random u and V with lenwit + 2*lambda + 16 rows (voleith_impl.c:22-24) */
  hatb = (ell + 2 * lam + 16) / 8;
  u = malloc(hatb); V = malloc(lam * sizeof *V); Q = malloc(lam * sizeof *Q);
  if (!u || !V || !Q) return 2;
  for (unsigned i = 0; i < lam; i++) { V[i] = malloc(hatb); Q[i] = malloc(hatb); if (!V[i] || !Q[i]) return 2; rbytes(V[i], hatb); }
  rbytes(u, hatb); rbytes(ch2, sizeof ch2);
  uint8_t k[NB], k2[NB], wh[3 * NB], wf[3 * NB], dh[3 * NB], df[3 * NB];
  rbytes(in, NB); rbytes(k, NB); rbytes(k2, NB);
  OWF(k, in, out);                                   /* public key (in, out) of key k */
  lynx_extend_witness(wh, k, in, p);                  /* honest witness */
  lynx_extend_witness(wf, k2, in, p);                 /* false witness: another key */
  for (unsigned j = 0; j < ell / 8; j++) { dh[j] = wh[j] ^ u[j]; df[j] = wf[j] ^ u[j]; }
  uint8_t a1h[NB], a0h[NB], a1f[NB], a0f[NB];
  PROVE(a0h, a1h, wh, u + ell / 8, V, in, out, ch2, p);
  PROVE(a0f, a1f, wf, u + ell / 8, V, in, out, ch2, p);
  FT A0h = F(load)(a0h), A1h = F(load)(a1h), A0f = F(load)(a0f), A1f = F(load)(a1f);

  int hon = 0, frand = 0, quad = 0;
  uint8_t one[NB]; memset(one, 0, NB); one[0] = 1;
  FT ONE = F(load)(one);
  FT E = F(add)(verify_at(df, a1f, one), A0f);       /* residual at Delta = 1 */
  for (int t = 0; t < T; t++) {
    uint8_t D[NB]; rbytes(D, NB); FT Dd = F(load)(D);
    hon += eq(verify_at(dh, a1h, D), A0h);           /* honest proof accepted */
    FT r = F(add)(verify_at(df, a1f, D), A0f);
    frand += eq(r, F(zero)());                       /* false witness accepted (should not be) */
    quad += eq(r, F(mul)(E, F(mul)(Dd, Dd)));        /* residual = E * Delta^2 */
  }
  int enz = !eq(E, F(zero)());

  /* plant roots z1, z2: a1* = a1 + E(z1 + z2), a0* = a0 + E z1 z2 */
  uint8_t z1[NB], z2[NB], a1s[NB];
  adm(z1, lam, w); adm(z2, lam, w);
  FT Z1 = F(load)(z1), Z2 = F(load)(z2);
  F(store)(a1s, F(add)(A1f, F(mul)(E, F(add)(Z1, Z2))));
  FT A0s = F(add)(A0f, F(mul)(E, F(mul)(Z1, Z2)));
  int r1 = eq(verify_at(df, a1s, z1), A0s), r2 = eq(verify_at(df, a1s, z2), A0s);
  int okz = check_challenge_3(z1, lam - w, lam) && check_challenge_3(z2, lam - w, lam);
  int other = 0;
  for (int t = 0; t < T; t++) { uint8_t z3[NB]; adm(z3, lam, w); other += eq(verify_at(df, a1s, z3), A0s); }

  /* degree-1 control (honest witness): a1* = a1 + 1, a0* = a0 + z1 -> only root z1 */
  uint8_t b1[NB]; F(store)(b1, F(add)(A1h, ONE));
  FT B0 = F(add)(A0h, Z1);
  int c1 = eq(verify_at(dh, b1, z1), B0), c2 = eq(verify_at(dh, b1, z2), B0);

  /* lambda w decoded zero overlap | honest/T false-random/T quadratic/T E!=0 | root1 root2 adm other/T | deg1 root, second */
  printf("%u %u %u %u %u %d %d %d %d %d %d %d %d %d %d %d\n", lam, w, dec, zero, both, hon, frand, quad, enz,
         r1, r2, okz, other, c1, c2, T);
  return 0;
}
