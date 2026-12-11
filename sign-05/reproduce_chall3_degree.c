/* Chinith chall3 budget with the shipped reference code. Built per parameter set against its
 * sources (signing driver excepted) with -DPFN=<params getter> -DSET=<set name>
 * -DFAM=1|2|3 (SM4th, uBlockith, Vistrutith) -DDEG=<QuickSilver degree d> -DBITS=<lambda_F>
 * -DNBLK=<OWF block bytes>, and -DCOMPLETE=1 / -DPOLY=1 where those checks apply (see the .sh).
 * 1. Which chall3 bits decode_all_chall_3 reads and which check_challenge_3 forces to zero.
 * 2. The shipped OWF prover and verifier (sm4_128_*, ublock_256_*, vistrutith_512_*) on explicit
 *    VOLE correlations Q[i] = V[i] ^ Delta_i * u, d = w ^ u. The verifier returns
 *    a0' = q~(Delta) + a1*Delta (+ a2*Delta^2); the specification hashes a0 into chall3 and
 *    accepts iff a0' equals it. The prover holds every VOLE value, so it can evaluate q~ at any
 *    Delta. For a false witness (another key's extended witness for this public key) it picks d
 *    admissible Delta values z_1..z_d (zero grinding bits, opening within T_open by bavc_open),
 *    and sends the coefficients of the degree-(d-1) polynomial S through (z_i, q~(z_i)) as
 *    (a0, a1[, a2]); then a0'(z_i) = a0 at every z_i.
 * Controls: an honest proof returns a0 at every Delta (COMPLETE sets); the false proof with the
 * prover's own a-values is rejected at random Delta; the planted proof is rejected at random
 * admissible Delta; with one coefficient fewer only d-1 values can be planted; for a false
 * witness a0'(Delta) is a degree-d polynomial in Delta with nonzero leading coefficient (POLY). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "params.h"
#include "fields.h"
#include "utils.h"
#include "owf.h"
#include "bavc.h"
#if FAM == 1
#include "sm4th_sm4_128.h"
#elif FAM == 2
#include "utils_ublock/ublockith_ublock_256.h"
#else
#include "utils_vistrutah/vistrutith_vistrutah_512.h"
#include "utils_vistrutah/vistrutith_witness.h"
#endif
bool decode_all_chall_3(const params_t* params, uint16_t* decoded_chall, const uint8_t* chall);
bool check_challenge_3(const uint8_t* chall_3, unsigned int start, unsigned int lambda);
const params_t* PFN(void);

#define C2(a,b) a##b
#define C(a,b) C2(a,b)
#define FT C(C(bf,BITS),_t)
#define F(op) C(C(bf,BITS),_##op)
#define OWF C(SET,_owf)
#define NB (BITS / 8)
#ifndef T
#define T 4   /* random Delta values per check */
#endif
#ifndef COMPLETE
#define COMPLETE 0
#endif
#ifndef POLY
#define POLY 0
#endif

static unsigned long long st = 0x243F6A8885A308D3ULL;
static unsigned char rb(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return (unsigned char)(st >> 29); }
static void rbytes(uint8_t* b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = rb(); }
static unsigned lam, wg;
static void adm(uint8_t* b) { rbytes(b, NB); for (unsigned i = lam - wg; i < lam; i++) ptr_set_bit(b, i, 0); }
static FT ld(const uint8_t* b) { return F(load)(b); }
static int eq(FT a, FT b) { uint8_t x[NB], y[NB]; F(store)(x, a); F(store)(y, b); return !memcmp(x, y, NB); }
static FT add(FT a, FT b) { return F(add)(a, b); }
static FT mul(FT a, FT b) { return F(mul)(a, b); }
static FT one(void) { uint8_t b[NB]; memset(b, 0, NB); b[0] = 1; return ld(b); }
static FT inv(FT x) { FT r = one(), s = x; for (unsigned i = 1; i < BITS; i++) { s = mul(s, s); r = mul(r, s); } return r; }

static const params_t* p;
static unsigned ell, hatb;
static uint8_t *u, **V, **Q, in[NBLK], out[NBLK], ch2[3 * NB + 8], zb[NB];

static void prove(uint8_t* a0, uint8_t* a1, uint8_t* a2, const uint8_t* w) {
  memset(a2, 0, NB);
#if FAM == 1 && DEG == 3
  sm4_128_prover(p, a0, a1, a2, w, u + ell / 8, V, in, out, ch2);
#elif FAM == 1
  sm4_128_prover(p, a0, a1, w, u + ell / 8, V, in, out, ch2);
#elif FAM == 2
  ublock_256_prover(p, a0, a1, a2, w, u + ell / 8, V, in, out, ch2);
#else
  vistrutith_512_prover(p, a0, a1, a2, w, u + ell / 8, V, in, out, ch2);
#endif
}
/* shipped verifier: a0' for witness mask d, a1, a2 and Delta = chall3 */
static FT verify_at(const uint8_t* d, const uint8_t* a1, const uint8_t* a2, const uint8_t* delta) {
  for (unsigned i = 0; i < lam; i++)
    for (unsigned j = 0; j < hatb; j++) Q[i][j] = V[i][j] ^ (ptr_get_bit(delta, i) ? u[j] : 0);
  uint8_t a0[NB];
#if FAM == 1 && DEG == 3
  sm4_128_verifier(p, a0, d, Q, in, out, ch2, delta, a1, a2);
#elif FAM == 1
  (void)a2;
  sm4_128_verifier(p, a0, d, Q, in, out, ch2, delta, a1);
#elif FAM == 2
  ublock_256_verifier(p, a0, d, Q, in, out, ch2, delta, a1, a2);
#else
  vistrutith_512_verifier(p, a0, d, Q, in, out, ch2, delta, a1, a2);
#endif
  return ld(a0);
}
static void extend(uint8_t* w, const uint8_t* key) {
#if FAM == 1
  sm4_extend_witness(p, w, key, in);
#elif FAM == 2
  ublock_extend_witness(p, w, key, in);
#else
  vistrutith_extend_witness(p, w, key, in);
#endif
}
/* coefficients c[0..n-1] of the polynomial of degree < n through (x[j], y[j]), j < n */
static void interpolate(FT* c, const FT* x, const FT* y, int n) {
  for (int i = 0; i < n; i++) c[i] = F(zero)();
  for (int j = 0; j < n; j++) {
    FT num[DEG + 2], den = one();
    for (int i = 0; i < n; i++) num[i] = F(zero)();
    num[0] = one();
    int deg = 0;
    for (int m = 0; m < n; m++) {
      if (m == j) continue;
      for (int i = deg + 1; i >= 1; i--) num[i] = add(num[i - 1], mul(num[i], x[m]));
      num[0] = mul(num[0], x[m]);
      deg++;
      den = mul(den, add(x[j], x[m]));
    }
    FT s = mul(y[j], inv(den));
    for (int i = 0; i < n; i++) c[i] = add(c[i], mul(s, num[i]));
  }
}
static FT peval(const FT* c, int n, FT x) { FT r = F(zero)(); for (int i = n - 1; i >= 0; i--) r = add(mul(r, x), c[i]); return r; }

/* an admissible Delta whose opening fits T_open: the checks of Sign lines 25-31 */
static bavc_t vc;
static uint8_t* decom;
static void root(uint8_t* z) {
  uint16_t idx[256];
  do { adm(z); decode_all_chall_3(p, idx, z); } while (!bavc_open(p, decom, &vc, idx));
}

int main(void) {
  p = PFN();
  lam = BITS; wg = p->w_grind; ell = p->ell;
  unsigned dec = 0, zero = 0, both = 0;
  for (unsigned j = 0; j < lam; j++) {
    uint8_t c[NB]; uint16_t dd[256]; memset(c, 0, NB); memset(dd, 0, sizeof dd); ptr_set_bit(c, j, 1);
    decode_all_chall_3(p, dd, c);
    int us = 0; for (unsigned i = 0; i < p->tau; i++) us |= dd[i] != 0;
    int z = !check_challenge_3(c, lam - wg, lam);
    dec += us; zero += z; both += us && z;
  }
  /* zeroed commitments: bavc_open only copies them; its T_open test reads the indices alone.
     Node size: lambda/8 or lambda_prg/8 bytes depending on the set; 64 bounds both. */
  size_t lb = 64;
  vc.k = calloc((size_t)(2 * p->L - 1), lb); vc.com = calloc((size_t)p->L, p->n_leaf * lb);
  decom = malloc(p->n_leaf * lb * p->tau + p->t_open * lb);
  if (!vc.k || !vc.com || !decom) return 2;

  /* VOLE correlations: random u and V with ell + d*lambda_F + 16 rows (params.c ell_hat_bits) */
  hatb = p->ell_hat_bytes;
  u = malloc(hatb); V = malloc(lam * sizeof *V); Q = malloc(lam * sizeof *Q);
  if (!u || !V || !Q) return 2;
  for (unsigned i = 0; i < lam; i++) { V[i] = malloc(hatb); Q[i] = malloc(hatb); if (!V[i] || !Q[i]) return 2; rbytes(V[i], hatb); }
  rbytes(u, hatb); rbytes(ch2, sizeof ch2);
  uint8_t k[NBLK], k2[NBLK];
  uint8_t *wh = malloc(ell / 8), *wf = malloc(ell / 8), *dh = malloc(ell / 8), *df = malloc(ell / 8);
  if (!wh || !wf || !dh || !df) return 2;
  rbytes(in, NBLK); rbytes(k, NBLK); rbytes(k2, NBLK);
  /* key bits 0, 1 = 1, 0: satisfies k[0] & k[1] = 0 (the shipped SM4th-d3 prover and verifier
     disagree on a0 for keys with both bits 0, a completeness question outside this check) */
  k[0] = (uint8_t)((k[0] & 0xFC) | 1); k2[0] = (uint8_t)((k2[0] & 0xFC) | 1);
  OWF(k, in, out);                                   /* public key (in, out) of key k */
  extend(wh, k);                                     /* honest witness */
  extend(wf, k2);                                    /* false witness: another key, same input */
  for (unsigned j = 0; j < ell / 8; j++) { dh[j] = wh[j] ^ u[j]; df[j] = wf[j] ^ u[j]; }
  uint8_t a0h[NB], a1h[NB], a2h[NB], a0f[NB], a1f[NB], a2f[NB];
  prove(a0h, a1h, a2h, wh);
  prove(a0f, a1f, a2f, wf);
  memset(zb, 0, NB);

  /* honest proof (COMPLETE sets) and the false proof as computed, at random Delta */
  int hon = -1, frand = 0;
  if (COMPLETE) hon = 0;
  for (int t = 0; t < T; t++) {
    uint8_t D[NB]; rbytes(D, NB);
    if (COMPLETE) hon += eq(verify_at(dh, a1h, a2h, D), ld(a0h));
    frand += eq(verify_at(df, a1f, a2f, D), ld(a0f));
  }
  /* false witness: a0'(Delta) is a polynomial of degree d with nonzero leading coefficient */
  int fit = -1, lead = -1;
  if (POLY) {
    FT xs[DEG + 1], ys[DEG + 1], c[DEG + 1];
    for (int j = 0; j <= DEG; j++) { uint8_t D[NB]; rbytes(D, NB); xs[j] = ld(D); ys[j] = verify_at(df, zb, zb, D); }
    interpolate(c, xs, ys, DEG + 1);
    fit = 0;
    for (int t = 0; t < T; t++) { uint8_t D[NB]; rbytes(D, NB); fit += eq(verify_at(df, zb, zb, D), peval(c, DEG + 1, ld(D))); }
    lead = !eq(c[DEG], F(zero)());
  }

  /* plant z_1..z_d: (a0, a1, a2) = coefficients of S, deg S < d, S(z_i) = q~(z_i) */
  uint8_t z[DEG][NB];
  FT zs[DEG], qs[DEG], s[DEG];
  for (int i = 0; i < DEG; i++) { root(z[i]); zs[i] = ld(z[i]); qs[i] = verify_at(df, zb, zb, z[i]); }
  int okz = 1;
  for (int i = 0; i < DEG; i++) for (int j = 0; j < i; j++) okz &= !eq(zs[i], zs[j]);
  for (int i = 0; i < DEG; i++) okz &= check_challenge_3(z[i], lam - wg, lam);
  interpolate(s, zs, qs, DEG);
  uint8_t a1s[NB], a2s[NB];
  F(store)(a1s, s[1]); memset(a2s, 0, NB);
#if DEG == 3
  F(store)(a2s, s[2]);
#endif
  int roots = 0;
  for (int i = 0; i < DEG; i++) roots += eq(verify_at(df, a1s, a2s, z[i]), s[0]);
  int other = 0;
  for (int t = 0; t < T; t++) { uint8_t D[NB]; adm(D); other += eq(verify_at(df, a1s, a2s, D), s[0]); }

  /* control: one coefficient fewer (a_{d-1} = 0) plants d-1 values only */
  FT r[DEG];
  interpolate(r, zs, qs, DEG - 1);
  uint8_t b1[NB];
  if (DEG == 3) F(store)(b1, r[1]); else memset(b1, 0, NB);
  int croots = 0;
  for (int i = 0; i < DEG - 1; i++) croots += eq(verify_at(df, b1, zb, z[i]), r[0]);
  int clast = eq(verify_at(df, b1, zb, z[DEG - 1]), r[0]);

  /* lambda w decoded zero overlap deg | hon frand fit lead | roots okz other | croots clast | T */
  printf("%u %u %u %u %u %d %d %d %d %d %d %d %d %d %d %d\n", lam, wg, dec, zero, both, DEG, hon, frand,
         fit, lead, roots, okz, other, croots, clast, T);
  return 0;
}
