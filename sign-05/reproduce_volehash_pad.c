/* Chinith: the VOLEHash one-time pad overlaps the second QuickSilver mask (degree-3 sets).
 * Built per parameter set against its unmodified sources with -DSET=<set> -DFAM=1|2|3
 * (SM4th, uBlockith, Vistrutith) -DDEG=2|3, and linked with
 * -Wl,--wrap=vole_hash_precompute_init -Wl,--wrap=<family>_verifier so that the verifier's own
 * chall_1, reconstructed Q, chall_2 and chall_3 are recorded while it checks a real signature.
 *
 * 1. sig_keygen and sig_sign (ICCS DRBG) make a key and signatures; sig_verify accepts them.
 * 2. From public data only (Q, Delta = chall_3, d, chall_1, chall_2, pk) the attacker evaluates
 *    the signer's published values (a1~[, a2~], u~) for any candidate witness w' and mask m
 *    with the shipped prover and vole_hash: u' = (w' ^ d) || m, V'_c = Q_c ^ Delta_c * u'.
 *    The map m -> view is affine with a linear part L that does not depend on w'. A vector z
 *    with z^T L = 0 gives a check z . view(w', 0) = z . published that no mask can hide.
 * 3. Reported: published bits, rank of L, kernel dimension k; whether the k check bits computed
 *    from the true extended witness equal those of the signature (expected: always), and of an
 *    unrelated key's witness and of the true witness with one bit flipped (expected: never).
 * 4. Optional (second argument "deg"): k-th order derivatives of w' -> z . view(w', 0) in
 *    random directions at random points, for k = 2, 3, 4 (the leaked value has degree <= 3).
 * 5. Window recovery ("win <bit positions>"): with every other witness bit given, the listed
 *    bits are solved from the check bits of successive signatures by linearization over all
 *    monomials of degree <= 3 (coefficients interpolated from evaluations at all subsets of size
 *    <= 3, exact for a cubic).
 * Usage: prog <signatures> [deg] | prog win <p1,p2,...>.
 * Output line: set lambda_F published rank kernel sigs_ok true_match wrong_key_match
 *              flip_match flip_trials [d2 d3 d4 trials]
 * Window output: set k monomials signatures equations rank inconsistent determined correct   */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "universal_hashing.h"
#include "drng.h"
#if FAM == 1
#include "sm4th_sm4_128.h"
#define PROVER sm4_128_prover
#define LAMF(p) ((p)->lambda_f)
#elif FAM == 2
#include "utils_ublock/ublockith_ublock_256.h"
#define PROVER ublock_256_prover
#define LAMF(p) ((p)->lambda)
#else
#include "utils_vistrutah/vistrutith_vistrutah_512.h"
#define PROVER vistrutith_512_prover
#define LAMF(p) ((p)->lambda)
#endif
#define S2(x) #x
#define S(x) S2(x)
#define C2(a, b) a##b
#define C(a, b) C2(a, b)
#include SET_H
#include AI_H

DRNG_ctx drng_algorithm;

/* ---- values recorded from the verifier ---- */
static const params_t* P;
static uint8_t ch1[5 * 64 + 8], ch2[3 * 64 + 8], ch3[64];
static uint8_t* Qc; /* lambda_F columns of ell_hat_bytes */
static const uint8_t *pin, *pout;
static int seen;

int __real_vole_hash_precompute_init(vole_hash_precomp_t* ctx, const uint8_t* sd, unsigned int ell,
                                     uint32_t lambda);
int __wrap_vole_hash_precompute_init(vole_hash_precomp_t* ctx, const uint8_t* sd, unsigned int ell,
                                     uint32_t lambda) {
  memcpy(ch1, sd, 5 * (lambda / 8) + 8);
  return __real_vole_hash_precompute_init(ctx, sd, ell, lambda);
}

#if FAM == 1
#define VERIFIER sm4_128_verifier
#elif FAM == 2
#define VERIFIER ublock_256_verifier
#else
#define VERIFIER vistrutith_512_verifier
#endif
#define REAL C(__real_, VERIFIER)
#define WRAP C(__wrap_, VERIFIER)
#if DEG == 3
#define A2P , const uint8_t* a2_tilde
#define A2A , a2_tilde
#else
#define A2P
#define A2A
#endif
void REAL(const params_t* params, uint8_t* a0_tilde, const uint8_t* d, uint8_t** Q,
          const uint8_t* owf_in, const uint8_t* owf_out, const uint8_t* chall_2,
          const uint8_t* chall_3, const uint8_t* a1_tilde A2P);
void WRAP(const params_t* params, uint8_t* a0_tilde, const uint8_t* d, uint8_t** Q,
          const uint8_t* owf_in, const uint8_t* owf_out, const uint8_t* chall_2,
          const uint8_t* chall_3, const uint8_t* a1_tilde A2P) {
  const unsigned lf = LAMF(params), lb = params->ell_hat_bytes;
  P = params;
  if (!Qc) Qc = malloc((size_t)lf * lb);
  for (unsigned c = 0; c < lf; c++) memcpy(Qc + (size_t)c * lb, Q[c], lb);
  memcpy(ch2, chall_2, 3 * (lf / 8) + 8);
  memcpy(ch3, chall_3, lf / 8);
  pin = owf_in;
  pout = owf_out;
  seen = 1;
  REAL(params, a0_tilde, d, Q, owf_in, owf_out, chall_2, chall_3, a1_tilde A2A);
}

/* ---- deterministic test randomness (independent of the scheme's DRBG) ---- */
static uint64_t s0 = 0x243F6A8885A308D3ull, s1 = 0x13198A2E03707344ull;
static uint64_t nx(void) {
  uint64_t a = s0, b = s1;
  s0 = b; a ^= a << 23; s1 = a ^ b ^ (a >> 17) ^ (b >> 26);
  return s1 + b;
}
static int gb(const uint8_t* p, unsigned i) { return (p[i >> 3] >> (i & 7)) & 1; }
static void fb(uint8_t* p, unsigned i) { p[i >> 3] ^= (uint8_t)(1u << (i & 7)); }

/* ---- the attacker's evaluation of the published values ---- */
static unsigned ELL, LH, LB, LF, LFB, UTB, NOUT, NM, NW;
static const uint8_t* dpub;
static uint8_t *ubuf, *vbuf, **vptr;

static void view(const uint8_t* w, const uint8_t* mask, uint64_t* out) {
  uint8_t buf[2 * 64 + 64 + 8], a0[64];
  memset(buf, 0, sizeof buf);
  for (unsigned i = 0; i < ELL / 8; i++) ubuf[i] = w[i] ^ dpub[i];
  memcpy(ubuf + ELL / 8, mask + ELL / 8, LB - ELL / 8);
  for (unsigned c = 0; c < LF; c++) {
    const uint8_t* q = Qc + (size_t)c * LB;
    uint8_t* v = vbuf + (size_t)c * LB;
    const uint8_t m = gb(ch3, c) ? 0xff : 0;
    for (unsigned k = 0; k < LB; k++) v[k] = q[k] ^ (ubuf[k] & m);
  }
#if DEG == 3
  PROVER(P, a0, buf, buf + LFB, w, ubuf + ELL / 8, vptr, pin, pout, ch2);
#else
  PROVER(P, a0, buf, w, ubuf + ELL / 8, vptr, pin, pout, ch2);
#endif
  vole_hash(buf + (DEG - 1) * LFB, ch1, ubuf, ELL, LF);
  memset(out, 0, NW * 8);
  for (unsigned i = 0; i < NOUT; i++)
    if (gb(buf, i)) out[i >> 6] |= 1ull << (i & 63);
}
static int par(const uint64_t* a, const uint64_t* b) {
  uint64_t x = 0;
  for (unsigned i = 0; i < NW; i++) x ^= a[i] & b[i];
  return __builtin_parityll(x);
}

/* ---- left kernel of L by Gaussian elimination ---- */
static uint64_t *Krow; /* kernel basis, KD rows of NW words */
static unsigned KD, RANK;
static void kernel(uint64_t* A, unsigned rows) {
  /* A: rows x NOUT; find z with A z = 0 */
  int* piv = malloc(NOUT * sizeof(int));
  unsigned r = 0;
  for (unsigned c = 0; c < NOUT; c++) piv[c] = -1;
  for (unsigned c = 0; c < NOUT && r < rows; c++) {
    unsigned p = r;
    while (p < rows && !((A[(size_t)p * NW + (c >> 6)] >> (c & 63)) & 1)) p++;
    if (p == rows) continue;
    if (p != r)
      for (unsigned k = 0; k < NW; k++) {
        uint64_t t = A[(size_t)p * NW + k];
        A[(size_t)p * NW + k] = A[(size_t)r * NW + k];
        A[(size_t)r * NW + k] = t;
      }
    for (unsigned q = 0; q < rows; q++)
      if (q != r && ((A[(size_t)q * NW + (c >> 6)] >> (c & 63)) & 1))
        for (unsigned k = 0; k < NW; k++) A[(size_t)q * NW + k] ^= A[(size_t)r * NW + k];
    piv[c] = (int)r++;
  }
  RANK = r;
  KD = NOUT - r;
  Krow = calloc((size_t)(KD ? KD : 1) * NW, 8);
  unsigned k = 0;
  for (unsigned f = 0; f < NOUT; f++) {
    if (piv[f] >= 0) continue;
    uint64_t* z = Krow + (size_t)k++ * NW;
    z[f >> 6] |= 1ull << (f & 63);
    for (unsigned c = 0; c < NOUT; c++)
      if (piv[c] >= 0 && ((A[(size_t)piv[c] * NW + (f >> 6)] >> (f & 63)) & 1))
        z[c >> 6] |= 1ull << (c & 63);
  }
  free(piv);
}
static void check(const uint64_t* v, uint64_t* out) { /* KD check bits */
  memset(out, 0, ((KD + 63) / 64 + 1) * 8);
  for (unsigned k = 0; k < KD; k++)
    if (par(Krow + (size_t)k * NW, v)) out[k >> 6] |= 1ull << (k & 63);
}
static int eqk(const uint64_t* a, const uint64_t* b) {
  return memcmp(a, b, ((KD + 63) / 64) * 8) == 0;
}

typedef C(SET, _unpacked_private_key_t) usk_t;

static int check_main(int argc, char** argv) {
  const int nsig = argc > 1 ? atoi(argv[1]) : 1, deg = argc > 2 && !strcmp(argv[2], "deg");
  unsigned long long pkl = sig_get_pk_len_bytes(), skl = sig_get_sk_len_bytes();
  unsigned long long snl = sig_get_sn_len_bytes();
  uint8_t seed[64], pk[256], sk[256], pk2[256], sk2[256], msg[33];
  for (int i = 0; i < 64; i++) seed[i] = (uint8_t)(i * 7 + 1);
  init_random_number(&drng_algorithm, seed, 64);
  if (sig_keygen(pk, &pkl, sk, &skl) || sig_keygen(pk2, &pkl, sk2, &skl)) return 2;
  usk_t u1, u2;
  if (C(SET, _unpack_private_key)(&u1, sk) || C(SET, _unpack_private_key)(&u2, sk2)) return 2;
  uint8_t* sig = malloc(snl);
  int sigs_ok = 0, true_match = 0, wrong_match = 0, flip_match = 0, flip_trials = 0;
  long d2 = 0, d3 = 0, d4 = 0, trials = 0;
  unsigned pub_bits = 0;
  for (int s = 0; s < nsig; s++) {
    for (int i = 0; i < 33; i++) msg[i] = (uint8_t)(nx() >> 40);
    unsigned long long l = snl;
    if (sig_sign(sk, skl, msg, sizeof msg, sig, &l) || l != snl) return 2;
    seen = 0;
    if (sig_verify(pk, pkl, sig, snl, msg, sizeof msg) || !seen) continue;
    sigs_ok++;
    ELL = P->ell; LH = P->ell_hat_bits; LB = P->ell_hat_bytes; LF = LAMF(P); LFB = LF / 8;
    UTB = P->utilde_bytes;
    NOUT = (DEG - 1) * LF + 8 * UTB; NM = LH - ELL; NW = (NOUT + 63) / 64;
    pub_bits = NOUT;
    const uint8_t* ut = sig + (size_t)(P->tau - 1) * LB;
    dpub = ut + UTB;
    const uint8_t* a1 = dpub + ELL / 8;
    if (!ubuf) {
      ubuf = malloc(LB); vbuf = malloc((size_t)LF * LB); vptr = malloc(LF * sizeof(uint8_t*));
      for (unsigned c = 0; c < LF; c++) vptr[c] = vbuf + (size_t)c * LB;
    }
    /* published (a1~[, a2~], u~) in view order */
    uint8_t pb[2 * 64 + 64 + 8];
    memcpy(pb, a1, (DEG - 1) * LFB);
    memcpy(pb + (DEG - 1) * LFB, ut, UTB);
    uint64_t* pubv = calloc(NW, 8);
    for (unsigned i = 0; i < NOUT; i++)
      if (gb(pb, i)) pubv[i >> 6] |= 1ull << (i & 63);
    /* linear part of the mask map, at the true witness */
    uint8_t* zero = calloc(LB, 1);
    uint8_t* m = calloc(LB, 1);
    uint64_t* v0 = calloc(NW, 8);
    uint64_t* A = calloc((size_t)NM * NW, 8);
    view(u1.witness, zero, v0);
    for (unsigned j = 0; j < NM; j++) {
      fb(m, ELL + j);
      view(u1.witness, m, A + (size_t)j * NW);
      fb(m, ELL + j);
      for (unsigned k = 0; k < NW; k++) A[(size_t)j * NW + k] ^= v0[k];
    }
    free(Krow);
    kernel(A, NM);
    uint64_t e[16], c[16], t[16];
    uint64_t* v = calloc(NW, 8);
    check(pubv, e);
    check(v0, c);
    true_match += KD > 0 && eqk(c, e);
    view(u2.witness, zero, v);
    check(v, c);
    wrong_match += KD > 0 && eqk(c, e);
    uint8_t* w2 = malloc(ELL / 8);
    for (int f = 0; f < 4; f++) {
      memcpy(w2, u1.witness, ELL / 8);
      fb(w2, (unsigned)(nx() % ELL));
      view(w2, zero, v);
      check(v, c);
      flip_trials++;
      flip_match += KD > 0 && eqk(c, e);
    }
    /* the linear part is the same at another witness: a random mask leaves the check fixed */
    for (unsigned i = ELL / 8; i < LB; i++) m[i] = (uint8_t)(nx() >> 32);
    view(u2.witness, m, v);
    check(v, t);
    view(u2.witness, zero, v);
    check(v, c);
    if (KD > 0 && !eqk(c, t)) true_match = -1000;
    if (deg && KD > 0 && s == 0) {
      uint8_t *x = malloc(ELL / 8), *dir[4], *y = malloc(ELL / 8);
      for (int k = 0; k < 4; k++) dir[k] = malloc(ELL / 8);
      for (int tr = 0; tr < 12; tr++) {
        for (unsigned i = 0; i < ELL / 8; i++) x[i] = (uint8_t)(nx() >> 32);
        for (int k = 0; k < 4; k++)
          for (unsigned i = 0; i < ELL / 8; i++) dir[k][i] = (uint8_t)(nx() >> 32);
        long* cnt[3] = {&d2, &d3, &d4};
        for (int ord = 2; ord <= 4; ord++) {
          uint64_t acc[16] = {0};
          for (unsigned sub = 0; sub < (1u << ord); sub++) {
            memcpy(y, x, ELL / 8);
            for (int k = 0; k < ord; k++)
              if ((sub >> k) & 1)
                for (unsigned i = 0; i < ELL / 8; i++) y[i] ^= dir[k][i];
            view(y, zero, v);
            check(v, c);
            for (unsigned i = 0; i < (KD + 63) / 64; i++) acc[i] ^= c[i];
          }
          int nz = 0;
          for (unsigned i = 0; i < (KD + 63) / 64; i++) nz |= acc[i] != 0;
          *cnt[ord - 2] += nz;
        }
        trials++;
      }
    }
    free(zero); free(m); free(v0); free(A); free(v); free(w2); free(pubv);
  }
  printf("%s %u %u %u %u %d %d %d %d %d", S(SET), LF, pub_bits, RANK, KD, sigs_ok, true_match,
         wrong_match, flip_match, flip_trials);
  if (deg) printf(" %ld %ld %ld %ld", d2, d3, d4, trials);
  printf("\n");
  return 0;
}

/* Window recovery (argument "win <positions>"): the attacker is given every witness bit except
   the K listed positions. For each signature it interpolates the cubic
   x -> check(view(b ^ x_W, 0)) on the window from evaluations at all |T| <= 3 subsets
   (exact if the leak has degree <= 3), then linearizes over all monomials of degree <= 3 and
   solves. Reports rank and whether the linear coordinates are determined and equal the truth. */
#define MAXK 32
static int window_main(char* ws) {
  int nw = 0, pos[MAXK];
  for (char* t = strtok(ws, ","); t && nw < MAXK; t = strtok(NULL, ",")) pos[nw++] = atoi(t);
  int maxsig = 20;
  /* monomials: subsets of size 1..3, index */
  int nm = 0, mon[6000][3], msz[6000];
  for (int a = 0; a < nw; a++) { mon[nm][0] = a; msz[nm++] = 1; }
  for (int a = 0; a < nw; a++) for (int b = a + 1; b < nw; b++) { mon[nm][0] = a; mon[nm][1] = b; msz[nm++] = 2; }
  for (int a = 0; a < nw; a++) for (int b = a + 1; b < nw; b++) for (int c = b + 1; c < nw; c++) {
    mon[nm][0] = a; mon[nm][1] = b; mon[nm][2] = c; msz[nm++] = 3; }
  unsigned long long pkl = sig_get_pk_len_bytes(), skl = sig_get_sk_len_bytes();
  unsigned long long snl = sig_get_sn_len_bytes();
  uint8_t seed[64], pk[256], sk[256], msg[33];
  for (int i = 0; i < 64; i++) seed[i] = (uint8_t)(i * 5 + 3);
  init_random_number(&drng_algorithm, seed, 64);
  if (sig_keygen(pk, &pkl, sk, &skl)) return 2;
  usk_t u1;
  if (C(SET, _unpack_private_key)(&u1, sk)) return 2;
  uint8_t* sig = malloc(snl);
  /* equation rows: nm coefficient bits + 1 rhs bit */
  unsigned RW = (unsigned)((nm + 1 + 63) / 64);
  size_t cap = 200000;
  uint64_t* EQ = calloc(cap * RW, 8);
  size_t neq = 0;
  int sigs = 0;
  /* evaluation points: subsets T of size <= 3, indexed like monomials plus the empty set */
  while (sigs < maxsig) {
    for (int i = 0; i < 33; i++) msg[i] = (uint8_t)(nx() >> 40);
    unsigned long long l = snl;
    if (sig_sign(sk, skl, msg, sizeof msg, sig, &l)) return 2;
    seen = 0;
    if (sig_verify(pk, pkl, sig, snl, msg, sizeof msg) || !seen) return 3;
    sigs++;
    ELL = P->ell; LH = P->ell_hat_bits; LB = P->ell_hat_bytes; LF = LAMF(P); LFB = LF / 8;
    UTB = P->utilde_bytes; NOUT = (DEG - 1) * LF + 8 * UTB; NM = LH - ELL; NW = (NOUT + 63) / 64;
    const uint8_t* ut = sig + (size_t)(P->tau - 1) * LB;
    dpub = ut + UTB;
    const uint8_t* a1 = dpub + ELL / 8;
    if (!ubuf) {
      ubuf = malloc(LB); vbuf = malloc((size_t)LF * LB); vptr = malloc(LF * sizeof(uint8_t*));
      for (unsigned c = 0; c < LF; c++) vptr[c] = vbuf + (size_t)c * LB;
    }
    uint8_t pb[2 * 64 + 64 + 8];
    memcpy(pb, a1, (DEG - 1) * LFB);
    memcpy(pb + (DEG - 1) * LFB, ut, UTB);
    uint64_t pubv[32] = {0};
    for (unsigned i = 0; i < NOUT; i++) if (gb(pb, i)) pubv[i >> 6] |= 1ull << (i & 63);
    uint8_t* zero = calloc(LB, 1); uint8_t* m = calloc(LB, 1);
    uint64_t v0[32], v[32];
    uint64_t* A = calloc((size_t)NM * NW, 8);
    /* base: true witness with the window cleared (the attacker knows all other bits) */
    uint8_t* b = malloc(ELL / 8); memcpy(b, u1.witness, ELL / 8);
    for (int k = 0; k < nw; k++) if (gb(b, (unsigned)pos[k])) fb(b, (unsigned)pos[k]);
    view(b, zero, v0);
    for (unsigned j = 0; j < NM; j++) {
      fb(m, ELL + j); view(b, m, A + (size_t)j * NW); fb(m, ELL + j);
      for (unsigned k = 0; k < NW; k++) A[(size_t)j * NW + k] ^= v0[k];
    }
    free(Krow); kernel(A, NM); free(A);
    uint64_t e[16], c0[16], cv[16];
    check(pubv, e);
    check(v0, c0);
    /* values at all subsets of size 1..3 */
    uint64_t (*val)[16] = calloc((size_t)nm, sizeof *val);
    uint8_t* y = malloc(ELL / 8);
    for (int t = 0; t < nm; t++) {
      memcpy(y, b, ELL / 8);
      for (int q = 0; q < msz[t]; q++) fb(y, (unsigned)pos[mon[t][q]]);
      view(y, zero, v); check(v, cv);
      memcpy(val[t], cv, sizeof cv);
    }
    /* Moebius: coefficient of monomial S = sum over T subset of S of value(T); value(empty)=c0 */
    uint64_t (*cf)[16] = calloc((size_t)nm, sizeof *cf);
    for (int t = 0; t < nm; t++) {
      uint64_t acc[16]; memcpy(acc, c0, sizeof acc);
      int s = msz[t], idx[3] = {mon[t][0], mon[t][1], mon[t][2]};
      for (unsigned sub = 1; sub < (1u << s); sub++) {
        int el[3], ne = 0;
        for (int q = 0; q < s; q++) if ((sub >> q) & 1) el[ne++] = idx[q];
        int f = -1;
        for (int u = 0; u < nm && f < 0; u++) {
          if (msz[u] != ne) continue;
          int okk = 1; for (int q = 0; q < ne; q++) okk &= mon[u][q] == el[q];
          if (okk) f = u;
        }
        for (int w = 0; w < 16; w++) acc[w] ^= val[f][w];
      }
      memcpy(cf[t], acc, sizeof acc);
    }
    for (unsigned kb = 0; kb < KD && neq < cap; kb++) {
      uint64_t* row = EQ + neq * RW;
      for (int t = 0; t < nm; t++) if ((cf[t][kb >> 6] >> (kb & 63)) & 1) row[t >> 6] |= 1ull << (t & 63);
      int rhs = (int)(((e[kb >> 6] ^ c0[kb >> 6]) >> (kb & 63)) & 1);
      if (rhs) row[nm >> 6] |= 1ull << (nm & 63);
      neq++;
    }
    free(val); free(cf); free(y); free(b); free(zero); free(m);
    if (neq >= (size_t)nm + 64) break;
  }
  /* Gaussian elimination */
  int* piv = malloc(nm * sizeof(int)); for (int c = 0; c < nm; c++) piv[c] = -1;
  size_t r = 0;
  for (int c = 0; c < nm && r < neq; c++) {
    size_t p = r;
    while (p < neq && !((EQ[p * RW + (c >> 6)] >> (c & 63)) & 1)) p++;
    if (p == neq) continue;
    if (p != r) for (unsigned k = 0; k < RW; k++) { uint64_t t = EQ[p * RW + k]; EQ[p * RW + k] = EQ[r * RW + k]; EQ[r * RW + k] = t; }
    for (size_t q = 0; q < neq; q++)
      if (q != r && ((EQ[q * RW + (c >> 6)] >> (c & 63)) & 1))
        for (unsigned k = 0; k < RW; k++) EQ[q * RW + k] ^= EQ[r * RW + k];
    piv[c] = (int)r++;
  }
  int incons = 0;
  for (size_t q = r; q < neq; q++) if ((EQ[q * RW + (nm >> 6)] >> (nm & 63)) & 1) incons++;
  int det = 0, right = 0;
  for (int k = 0; k < nw; k++) {
    if (piv[k] < 0) continue;
    /* determined iff the pivot row has no free-column entries */
    int fre = 0;
    for (int c = 0; c < nm; c++) if (piv[c] < 0 && ((EQ[(size_t)piv[k] * RW + (c >> 6)] >> (c & 63)) & 1)) fre = 1;
    if (fre) continue;
    det++;
    int bit = (int)((EQ[(size_t)piv[k] * RW + (nm >> 6)] >> (nm & 63)) & 1);
    right += bit == gb(u1.witness, (unsigned)pos[k]);
  }
  printf("%s %d %d %d %zu %zu %d %d %d\n", S(SET), nw, nm, sigs, neq, r, incons, det, right);
  return 0;
}

int main(int argc, char** argv) {
  if (argc > 2 && !strcmp(argv[1], "win")) return window_main(argv[2]);
  return check_main(argc, argv);
}
