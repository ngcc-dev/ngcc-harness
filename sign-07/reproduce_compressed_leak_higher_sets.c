/* reproduce_compressed_leak_higher_sets.c - sign-07-3 at CS-256 and CS-512.
 * Compile against a CS tree (cs.c etc.).  Subcommands:
 *   stats NSIG KEYID   own key from seed(KEYID); NSIG ordinary signatures, each accepted by CS_Verify.
 *       From (pk, sig) only, z0, z1, the base challenge c and the verifier's z2' are recomputed with the
 *       CS_Verify arithmetic (cs.c:161-205).  Chunk i is coordinates [i*taup, (i+1)*taup) of c.
 *       stage 1 (public): sh_i = sign(sum_{u in chunk i} z0_u c_u); T1 = sum z2'(x) * (sum_i sh_i c_i)(x^-1)
 *       stage 2 (the own t0 stands in for the stage-1 output): g_i = sign(-<z2', c_i t0>);
 *               T2 = sum z1(x) * (sum_i g_i c_i)(x^-1)
 *       controls: the same sums with independent random chunk signs.  Prints the correlation of T1 with
 *       t0 - s2 and of T2 with s1 (Z = r * sqrt(#coefficients)), and the naive signature count
 *       (2 z_{1-1/(4m)} sigma/mu)^2 for coordinatewise rounding to give every coefficient.
 *   complete KEYID PERTURB  takes the own s1 as a stand-in for the recovered s1; from pk alone,
 *       r = A s1 - 2^beta t1 (mod q) must lie in [-2^(beta-1), 2^(beta-1)+1] (= t0 - e); it is split into
 *       t0' - e', sk' = (rho, K', H(pk), s1, e', t0', t1) signs a fresh message that the unmodified CS_Verify
 *       must accept, and a changed message must be rejected.  PERTURB=1 changes one s1 coefficient first. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <math.h>
#include "params.h"
#include "cs.h"
#include "ntt.h"
#include "bits-hints.h"
#include "encodings.h"
#include "sampling.h"
#include "drng.h"
extern DRNG_ctx drng_algorithm;
#define NCH ((tau + taup - 1) / taup)

static int ctr(int v) { v %= q; if (v < 0) v += q; if (v > q / 2) v -= q; return v; }
static uint64_t xs = 0x9E3779B97F4A7C15ULL;
static int rsign(void) { xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17; return (xs & 1) ? 1 : -1; }

static uint8_t pk[PUBLICKEYBYTES], sk[SECRETKEYBYTES], sig[SIGNATUREBYTES];
static int s1o[l][n], s2o[k][n], t0o[k][n];

static void keygen(unsigned keyid) {
  unsigned char seed[48];
  for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x31 + 17 * i + 59 * keyid);
  init_random_number(&drng_algorithm, seed, 48);
  CS_KeyGen(pk, sk);
  static uint8_t rho[SEEDBYTES], K_[SEEDBYTES], tr[HBYTES]; static poly s[k + l], t0p[k], t1p[k];
  skDecode(rho, K_, tr, s, t0p, t1p, sk);
  for (int j = 0; j < l; j++) for (int i = 0; i < n; i++) s1o[j][i] = ctr(s[j].coeffs[i]);
  for (int j = 0; j < k; j++) for (int i = 0; i < n; i++) { s2o[j][i] = ctr(s[l + j].coeffs[i]); t0o[j][i] = ctr(t0p[j].coeffs[i]); }
}

static int16_t z0[n], z1[l][n], z2p[k][n]; static int32_t coord[tau]; static int8_t csg[tau];
static int z2prime(void) {   /* CS_Verify arithmetic, cs.c:161-205 */
  static poly A[k][l], z[k + l + 1], t1[k], w1[k], w0[k], cp, c;
  uint8_t rho[SEEDBYTES], cwave[POLYC_PACKEDBYTES];
  pkDecode(rho, t1, pk);
  if (sigDecode(cwave, z, sig)) return 1;
  for (int i = 0; i < n; i++) z0[i] = (int16_t)ctr(z[0].coeffs[i]);
  for (int j = 0; j < l; j++) for (int i = 0; i < n; i++) z1[j][i] = (int16_t)ctr(z[1 + j].coeffs[i]);
  ExpandA(A, rho);
  SampleInBall(&c, coord, cwave);
  for (int j = 0; j < tau; j++) csg[j] = (int8_t)c.coeffs[coord[j]];
  SubPoly(&cp, &z[0], &c);
  ShiftLeftVector(t1, beta);
  for (int i = 0; i < k; i++) t1[i] = NTT(&t1[i]);
  for (int i = 0; i <= l; i++) z[i] = NTT(&z[i]);
  MatrixVectorNTT(w1, A, z + 1);
  ScalarVectorNTT(w0, z[0], t1);
  SubVector(w0, w1, w0);
  for (int i = 0; i < k; i++) INTT(&w0[i]);
  LazyReductionVector(w0);
  ExchangeModulus(w0, cp);
  HighBitsVector(w1, w0);
  hModpVector(w1, w1, z + l + 1, 0);
  CheckParityPoly(&cp, cp);
  ScalarVector(w1, alpha);
  SubVector(w1, w1, w0);
  AddPoly(&w1[0], &w1[0], &cp);
  HalfCenterModVector(w1);
  for (int j = 0; j < k; j++) for (int i = 0; i < n; i++) z2p[j][i] = (int16_t)ctr(w1[j].coeffs[i]);
  return 0;
}
/* acc[x] += w * sum_{j in chunk ch} csg_j f[x + u_j] (negacyclic) = w * (f(X) c_ch(X^-1))_x */
static void corr_chunk(double *acc, const int16_t *f, int ch, double w) {
  for (int jj = ch * taup; jj < tau && jj < (ch + 1) * taup; jj++) {
    int u = coord[jj]; double cw = w * csg[jj];
    for (int x = 0; x < n - u; x++) acc[x] += cw * f[x + u];
    for (int x = n - u; x < n; x++) acc[x] -= cw * f[x + u - n];
  }
}
static double zq(int m) { /* z_{1-1/(4m)} by bisection on erfc */
  double lo = 0, hi = 10, p = 1.0 / (4 * m);
  for (int i = 0; i < 100; i++) { double mid = (lo + hi) / 2; if (0.5 * erfc(mid / sqrt(2)) > p) lo = mid; else hi = mid; }
  return lo;
}
static void report(const char *name, const double *T, const int *s, int m, long nsig, int count) {
  double mt = 0, ms = 0; for (int i = 0; i < m; i++) { mt += T[i]; ms += s[i]; } mt /= m; ms /= m;
  double sts = 0, sss = 0, stt = 0;
  for (int i = 0; i < m; i++) { double a = T[i] - mt, b = s[i] - ms; sts += a * b; sss += b * b; stt += a * a; }
  double r = sts / sqrt(sss * stt), mu = sts / sss, res = 0;
  for (int i = 0; i < m; i++) { double e = (T[i] - mt) - mu * (s[i] - ms); res += e * e; }
  double sig1 = sqrt(res / m) / sqrt((double)nsig), mu1 = mu / nsig;
  double Nall = pow(2 * zq(m) * sig1 / mu1, 2);
  if (count) printf("stats: %-34s r=%+.4f Z=%+7.2f naive-count=2^%.1f\n", name, r, r * sqrt((double)m), log2(Nall));
  else printf("stats: %-34s r=%+.4f Z=%+7.2f\n", name, r, r * sqrt((double)m));
}

static int stats(long nsig, unsigned keyid) {
  keygen(keyid);
  static double T1[k][n], T1R[k][n], T2[l][n], T2R[l][n];
  long ok = 0;
  for (long t = 0; t < nsig; t++) {
    uint8_t m[16]; memset(m, 0x5C, sizeof m); memcpy(m, &t, sizeof t); memcpy(m + 8, &keyid, 4);
    if (CS_Sign(sig, sk, m, sizeof m)) { fprintf(stderr, "sign failed\n"); return 1; }
    if (!CS_Verify(pk, m, sizeof m, sig)) { fprintf(stderr, "verify failed\n"); return 1; }
    if (z2prime()) { fprintf(stderr, "decode failed\n"); return 1; }
    ok++;
    for (int i = 0; i < NCH; i++) {
      long a = 0; double g = 0; static double tmp[n];
      for (int jj = i * taup; jj < tau && jj < (i + 1) * taup; jj++) a += (long)z0[coord[jj]] * csg[jj];
      for (int j = 0; j < k; j++) {
        memset(tmp, 0, sizeof tmp); corr_chunk(tmp, z2p[j], i, 1.0);
        for (int x = 0; x < n; x++) g += tmp[x] * t0o[j][x];
      }
      int sh = a >= 0 ? 1 : -1, sg = -g >= 0 ? 1 : -1, r1 = rsign(), r2 = rsign();
      for (int j = 0; j < k; j++) { corr_chunk(T1[j], z2p[j], i, sh); corr_chunk(T1R[j], z2p[j], i, r1); }
      for (int j = 0; j < l; j++) { corr_chunk(T2[j], z1[j], i, sg); corr_chunk(T2R[j], z1[j], i, r2); }
    }
  }
  printf("stats: CS n=%d k=%d l=%d tau=%d taup=%d beta=%d signatures=%ld (all accepted by CS_Verify)\n",
         n, k, l, tau, taup, beta, ok);
  static int d[k][n];
  for (int j = 0; j < k; j++) for (int i = 0; i < n; i++) d[j][i] = -(t0o[j][i] - s2o[j][i]);   /* T1 ~ -(t0 - s2) */
  report("stage1 T1 (z0 signs) vs s2-t0", &T1[0][0], &d[0][0], k * n, ok, 1);
  report("stage1 random-sign control", &T1R[0][0], &d[0][0], k * n, ok, 0);
  report("stage2 T2 (signs from t0) vs s1", &T2[0][0], &s1o[0][0], l * n, ok, 1);
  report("stage2 random-sign control", &T2R[0][0], &s1o[0][0], l * n, ok, 0);
  return 0;
}

static int complete(unsigned keyid, int perturb) {
  keygen(keyid);
  static poly s1[l], e[k], t0[k], t1[k], A[k][l], sh[l], u[k];
  for (int j = 0; j < l; j++) for (int i = 0; i < n; i++) s1[j].coeffs[i] = s1o[j][i];
  if (perturb) s1[0].coeffs[7] = s1[0].coeffs[7] == 1 ? 0 : s1[0].coeffs[7] + 1;
  uint8_t rho[SEEDBYTES];
  pkDecode(rho, t1, pk);              /* from here on: pk and the candidate s1 only */
  ExpandA(A, rho);
  for (int i = 0; i < l; i++) sh[i] = NTT(&s1[i]);
  MatrixVectorNTT(u, A, sh);
  for (int i = 0; i < k; i++) INTT(&u[i]);
  LazyReductionVector(u);
  const int hb = 1 << (beta - 1);
  for (int i = 0; i < k; i++) for (int j = 0; j < n; j++) {
    int r = ctr(u[i].coeffs[j] - (t1[i].coeffs[j] << beta));
    if (r < -hb || r > hb + 1) { printf("complete: public check FAILED (A*s1 - 2^beta*t1 not small)\n"); return 1; }
    int ev = r > hb ? -1 : (r <= -hb ? 1 : 0);
    e[i].coeffs[j] = ev; t0[i].coeffs[j] = r + ev;
  }
  uint8_t K_[SEEDBYTES], tr[HBYTES];
  for (int i = 0; i < SEEDBYTES; i++) K_[i] = (uint8_t)(0xC0 + i);
  H(tr, HBYTES, pk, PUBLICKEYBYTES);
  static uint8_t skp[SECRETKEYBYTES];
  skEncode(skp, rho, K_, tr, s1, e, t0, t1);
  unsigned char seed[48]; for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0xE1 ^ i);
  init_random_number(&drng_algorithm, seed, 48);
  uint8_t msg[] = "fresh message never signed by the key owner";
  if (CS_Sign(sig, skp, msg, (int)sizeof msg - 1)) { printf("complete: signing failed\n"); return 1; }
  bool acc = CS_Verify(pk, msg, (int)sizeof msg - 1, sig);
  msg[0] ^= 1;
  bool rej = !CS_Verify(pk, msg, (int)sizeof msg - 1, sig);
  printf("complete: public check passed; equivalent key signs a fresh message: %s; changed message: %s\n",
         acc ? "ACCEPTED" : "REJECTED", rej ? "REJECTED" : "ACCEPTED");
  return (acc && rej) ? 0 : 1;
}

int main(int argc, char **argv) {
  if (argc == 4 && !strcmp(argv[1], "stats")) return stats(atol(argv[2]), (unsigned)atoi(argv[3]));
  if (argc == 4 && !strcmp(argv[1], "complete")) return complete((unsigned)atoi(argv[2]), atoi(argv[3]));
  fprintf(stderr, "usage: stats NSIG KEYID | complete KEYID PERTURB\n");
  return 2;
}
