/* reproduce_bimodal_higher_sets.c - sign-02-2 at BiT-256 and BiT-512: the shared bimodal sign leaks s0.
 * Compile against an unmodified BiT tree (reference or AVX2).  Subcommands:
 *   collect NSIG KEYID WORKER OUT   own key from seed(KEYID); NSIG signatures from an ordinary signer
 *       (DRBG seed (KEYID, WORKER)), every 8th checked with bit_sig_verify.  From each signature only
 *       z0, z1..zL and c (unpack_sig, poly_challenge) are used:
 *         w   = tanh(LLR/2), LLR = sum_{i in supp c} log tri(z0_i - 1)/tri(z0_i + 1), tri(y) = GAMMA1_0 - |y|
 *               (posterior of the shared sign from the triangular y0 proposal; +-1 when |z0_i| = GAMMA1_0 - 1)
 *         psi = sign(z)/(GAMMA1 - |z| + A), A = round(sqrt(2 tau/3))  (score of the triangular y1 proposal)
 *         T_v += weight_v * (f_v(z_{1+j})(x) * c(x^-1))  for v = 0: w*psi, 1: r*psi (r a random sign,
 *               control), 2: sign(sum z0 on supp c) * z (the statistic of GitHub issue #180)
 *       Writes OUT.T (sums), OUT.pk, OUT.s0 (own s0, used only by `check`).
 *   recover OUT EST FILES...        sums T files, divides by the public m(x) = E[c(x) c(x^-1)] in
 *       R[x]/(x^n+1), fits the scale by a 3-point EM (centres -a, 0, a) and writes x = u/a to EST.
 *   check EST S0                    diagnostic: errors of round(EST) against the own s0, and the
 *       correlation of each statistic with s0 (Z = r*sqrt(L*n)).
 *   forge PK EST M                  public completion: round EST, search the 2^M flips of the M least
 *       confident coefficients for one with A0*s0 - GAMMA_B*b1 small in all K*n coordinates, split it into
 *       b0' - e' (b0' in [-GAMMA_B/2, GAMMA_B/2), e' ternary), sign a fresh message with the equivalent key and
 *       require the unmodified verifier to accept it and to reject a changed message. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include "params.h"
#include "sign.h"
#include "packing.h"
#include "polyvec.h"
#include "poly.h"
#include "drng.h"
#include "symmetric.h"
#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif
DRNG_ctx drng_algorithm;
#if BIT_TRBYTES == 32
#define HTR bit_h256
#else
#define HTR bit_h512
#endif
#define LN (BIT_L * BIT_N)
#define KN (BIT_K * BIT_N)
#define NV 3
typedef __typeof__(((poly *)0)->coeffs[0]) coef_t;

static double T[NV][BIT_L][BIT_N];

static void keyseed(unsigned char *seed, int keyid, int worker, int sign) {
  for (int i = 0; i < 48; i++)
    seed[i] = (unsigned char)(sign ? (0x77 + 29 * i + 101 * keyid + 7 * worker) : (0x42 + 13 * i + 101 * keyid));
}

static int collect(long nsig, int keyid, int worker, const char *out) {
  static unsigned char pk[BIT_PUBLICKEYBYTES], sk[BIT_SECRETKEYBYTES], sig[BIT_SIGNBYTES];
  unsigned long long pkl, skl, sigl;
  unsigned char seed[48];
  char fn[512];
  keyseed(seed, keyid, worker, 0);
  init_random_number(&drng_algorithm, seed, 48);
  if (bit_sig_keygen(pk, &pkl, sk, &skl)) return 1;
  {
    static unsigned char sA[BIT_SEEDBYTES], ss[BIT_SEEDBYTES], tr[BIT_TRBYTES];
    static polyveck b1, e, b0; static polyvecl s0;
    unpack_sk(sA, &b1, ss, tr, &s0, &e, &b0, sk);
    snprintf(fn, sizeof fn, "%s.s0", out); FILE *f = fopen(fn, "w");
    for (int j = 0; j < BIT_L; j++) for (int k = 0; k < BIT_N; k++) fprintf(f, "%d\n", (int)s0.vec[j].coeffs[k]);
    fclose(f);
    snprintf(fn, sizeof fn, "%s.pk", out); f = fopen(fn, "wb"); fwrite(pk, 1, BIT_PUBLICKEYBYTES, f); fclose(f);
  }
  keyseed(seed, keyid, worker, 1);
  init_random_number(&drng_algorithm, seed, 48);
  uint64_t xs = 0x9E3779B97F4A7C15ULL ^ (uint64_t)(worker * 1000003 + keyid);
  const double A = floor(sqrt(2.0 * BIT_TAU / 3.0) + 0.5);
  static double psitab[2 * BIT_GAMMA1 + 1], llr0[2 * BIT_GAMMA1_0 + 1];
  for (int v = -BIT_GAMMA1; v <= BIT_GAMMA1; v++)
    psitab[v + BIT_GAMMA1] = (v > 0 ? 1.0 : v < 0 ? -1.0 : 0.0) / (BIT_GAMMA1 - abs(v) + A);
  for (int v = -BIT_GAMMA1_0; v <= BIT_GAMMA1_0; v++) {
    double a = BIT_GAMMA1_0 - abs(v - 1), b = BIT_GAMMA1_0 - abs(v + 1);
    if (a < 0) a = 0;
    if (b < 0) b = 0;
    llr0[v + BIT_GAMMA1_0] = (a > 0 && b > 0) ? log(a / b) : (a > 0 ? INFINITY : -INFINITY);
  }
  long verified = 0;
  for (long t = 0; t < nsig; t++) {
    unsigned char m[32]; memset(m, 0xEE, 32); memcpy(m, &t, sizeof t); m[8] = (unsigned char)worker; m[9] = (unsigned char)keyid;
    if (bit_sig_sign(sk, skl, m, 32, sig, &sigl)) { fprintf(stderr, "sign failed\n"); return 1; }
    if (t % 8 == 0) {
      if (bit_sig_verify(sig, sigl, m, 32, pk, pkl) != 0) { fprintf(stderr, "verify failed\n"); return 1; }
      verified++;
    }
    static polyvecm1 z; static polyveck h; unsigned char ch[BIT_CHALLENGEBYTES]; static poly c;
    if (unpack_sig(&z, &h, ch, sig)) { fprintf(stderr, "unpack failed\n"); return 1; }
    poly_challenge(&c, ch);
    int sup[BIT_TAU], ns = 0; long S = 0; double L = 0;
    for (int i = 0; i < BIT_N; i++) if (c.coeffs[i]) {
      int z0 = z.vec[0].coeffs[i];
      if (ns >= BIT_TAU || z0 <= -BIT_GAMMA1_0 || z0 >= BIT_GAMMA1_0) { fprintf(stderr, "bad c/z0\n"); return 1; }
      sup[ns++] = i; S += z0; L += llr0[z0 + BIT_GAMMA1_0];
    }
    if (ns != BIT_TAU) { fprintf(stderr, "challenge weight %d\n", ns); return 1; }
    double w = isinf(L) ? (L > 0 ? 1.0 : -1.0) : tanh(L / 2), bh = S >= 0 ? 1 : -1;
    xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17;
    double r = (xs & 1) ? 1 : -1;
    for (int j = 0; j < BIT_L; j++) {
      const coef_t *zz = z.vec[1 + j].coeffs;
      static double ps[BIT_N], ap[BIT_N]; static int64_t az[BIT_N];
      for (int k = 0; k < BIT_N; k++) {
        if (zz[k] <= -BIT_GAMMA1 || zz[k] >= BIT_GAMMA1) { fprintf(stderr, "z out of range\n"); return 1; }
        ps[k] = psitab[zz[k] + BIT_GAMMA1]; ap[k] = 0; az[k] = 0;
      }
      for (int u = 0; u < ns; u++) {
        int i = sup[u];
        for (int k = 0; k < BIT_N - i; k++) { ap[k] += ps[k + i]; az[k] += zz[k + i]; }
        for (int k = BIT_N - i; k < BIT_N; k++) { ap[k] -= ps[k + i - BIT_N]; az[k] -= zz[k + i - BIT_N]; }
      }
      for (int k = 0; k < BIT_N; k++) { T[0][j][k] += w * ap[k]; T[1][j][k] += r * ap[k]; T[2][j][k] += bh * (double)az[k]; }
    }
  }
  snprintf(fn, sizeof fn, "%s.T", out); FILE *f = fopen(fn, "wb");
  fwrite(&nsig, sizeof nsig, 1, f); fwrite(T, sizeof T, 1, f); fclose(f);
  printf("collect: BiT n=%d tau=%d signatures=%ld (every 8th verified: %ld accepted)\n", BIT_N, BIT_TAU, nsig, verified);
  return 0;
}

/* u = t / m in R[x]/(x^n + 1), by evaluation at the odd 2n-th roots of unity */
static void nega_div(double *u, const double *t, const double *m) {
  static double cs[2 * BIT_N], sn[2 * BIT_N];
  for (int i = 0; i < 2 * BIT_N; i++) { cs[i] = cos(M_PI * i / BIT_N); sn[i] = sin(M_PI * i / BIT_N); }
  static double ur[BIT_N], ui[BIT_N];
  for (int j = 0; j < BIT_N; j++) {
    double tr = 0, ti = 0, mr = 0, mi = 0;
    for (int k = 0; k < BIT_N; k++) {
      int e = (int)(((long)(2 * j + 1) * k) % (2 * BIT_N));
      tr += t[k] * cs[e]; ti += t[k] * sn[e]; mr += m[k] * cs[e]; mi += m[k] * sn[e];
    }
    double d = mr * mr + mi * mi;
    ur[j] = (tr * mr + ti * mi) / d; ui[j] = (ti * mr - tr * mi) / d;
  }
  for (int k = 0; k < BIT_N; k++) {
    double s = 0;
    for (int j = 0; j < BIT_N; j++) {
      int e = (int)(((long)(2 * j + 1) * k) % (2 * BIT_N));
      s += ur[j] * cs[e] + ui[j] * sn[e];
    }
    u[k] = s / BIT_N;
  }
}

static double U[NV][LN];
static long load_and_deconvolve(int nf, char **files) {
  static double Tt[NV][BIT_L][BIT_N]; long ntot = 0;
  memset(T, 0, sizeof T);
  for (int a = 0; a < nf; a++) {
    FILE *f = fopen(files[a], "rb"); long nn;
    if (!f || fread(&nn, sizeof nn, 1, f) != 1 || fread(Tt, sizeof Tt, 1, f) != 1) { fprintf(stderr, "read %s\n", files[a]); exit(2); }
    fclose(f); ntot += nn;
    for (int v = 0; v < NV; v++) for (int j = 0; j < BIT_L; j++) for (int k = 0; k < BIT_N; k++) T[v][j][k] += Tt[v][j][k];
  }
  static double m[BIT_N];
  for (int d = 0; d < BIT_N; d++) m[d] = (double)(BIT_N - 2 * d) * BIT_TAU * (BIT_TAU - 1) / ((double)BIT_N * (BIT_N - 1));
  m[0] = BIT_TAU;
  for (int v = 0; v < NV; v++) for (int j = 0; j < BIT_L; j++) nega_div(U[v] + j * BIT_N, T[v][j], m);
  return ntot;
}

static int recover(const char *estf, int nf, char **files) {
  long ntot = load_and_deconvolve(nf, files);
  double *u = U[0];
  /* EM, centres {-a, 0, a}, equal weights, common sd */
  static double tmp[LN];
  for (int i = 0; i < LN; i++) tmp[i] = fabs(u[i]);
  double a = 0; for (int i = 0; i < LN; i++) a += tmp[i]; a = 1.5 * a / LN;
  double sd = a / 2;
  for (int it = 0; it < 300; it++) {
    double num = 0, den = 0, ss = 0;
    for (int i = 0; i < LN; i++) {
      double c[3] = {-a, 0, a}, p[3], mx = -INFINITY;
      for (int t = 0; t < 3; t++) { p[t] = -(u[i] - c[t]) * (u[i] - c[t]) / (2 * sd * sd); if (p[t] > mx) mx = p[t]; }
      double s = 0; for (int t = 0; t < 3; t++) { p[t] = exp(p[t] - mx); s += p[t]; }
      for (int t = 0; t < 3; t++) p[t] /= s;
      num += p[2] * u[i] - p[0] * u[i]; den += p[2] + p[0];
      for (int t = 0; t < 3; t++) ss += p[t] * (u[i] - c[t]) * (u[i] - c[t]);
    }
    a = num / den; sd = sqrt(ss / LN);
  }
  FILE *f = fopen(estf, "w");
  for (int i = 0; i < LN; i++) fprintf(f, "%.6f\n", u[i] / a);
  fclose(f);
  printf("recover: signatures=%ld fitted noise sd/scale=%.4f\n", ntot, sd / a);
  return 0;
}

static int check(const char *estf, const char *s0f, int nf, char **files) {
  static double x[LN]; static int s[LN];
  FILE *f = fopen(estf, "r"), *g = fopen(s0f, "r");
  if (!f || !g) { fprintf(stderr, "open\n"); return 2; }
  for (int i = 0; i < LN; i++) if (fscanf(f, "%lf", &x[i]) != 1 || fscanf(g, "%d", &s[i]) != 1) return 2;
  fclose(f); fclose(g);
  int err = 0;
  for (int i = 0; i < LN; i++) { int r = x[i] > 0.5 ? 1 : (x[i] < -0.5 ? -1 : 0); err += (r != s[i]); }
  printf("check: rounding errors against own s0 = %d of %d\n", err, LN);
  if (nf > 0) {
    load_and_deconvolve(nf, files);
    const char *nm[NV] = {"posterior-sign*psi", "random-sign*psi (control)", "sum-sign*z (issue #180)"};
    double ms = 0; for (int i = 0; i < LN; i++) ms += s[i]; ms /= LN;
    for (int v = 0; v < NV; v++) {
      double mu = 0; for (int i = 0; i < LN; i++) mu += U[v][i]; mu /= LN;
      double sxy = 0, sxx = 0, syy = 0;
      for (int i = 0; i < LN; i++) { double dx = U[v][i] - mu, dy = s[i] - ms; sxy += dx * dy; sxx += dx * dx; syy += dy * dy; }
      double r = sxy / sqrt(sxx * syy);
      printf("check: %-26s r=%+.4f Z=%+.2f\n", nm[v], r, r * sqrt((double)LN));
    }
  }
  return 0;
}

/* ---------------- public completion and forgery ---------------- */
static unsigned char seed_A[BIT_SEEDBYTES];
static poly_matrix_ntt Amat;
static polyveck b1;
static int64_t cmod(int64_t v) { v %= BIT_Q; if (v < 0) v += BIT_Q; if (v > BIT_Q / 2) v -= BIT_Q; return v; }
static void resid(int64_t *r, const int *s) {   /* A0*s - GAMMA_B*b1 mod q, centred */
  static polyvecl sv; static polyvecl_ntt sn; static polyveck out;
  for (int j = 0; j < BIT_L; j++) for (int i = 0; i < BIT_N; i++) sv.vec[j].coeffs[i] = (coef_t)s[j * BIT_N + i];
  polyvecl_to_ntt(&sn, &sv);
  poly_matrix_mul_vector_ntt(&out, &Amat, &sn);
  for (int j = 0; j < BIT_K; j++) for (int i = 0; i < BIT_N; i++)
    r[j * BIT_N + i] = cmod((int64_t)out.vec[j].coeffs[i] - (int64_t)BIT_GAMMA_B * b1.vec[j].coeffs[i]);
}
static int small(const int64_t *r) {
  for (int i = 0; i < KN; i++) if (r[i] < -(BIT_GAMMA_B / 2 + 1) || r[i] > BIT_GAMMA_B / 2 + 1) return 0;
  return 1;
}
static double conf[LN];
static int cmpc(const void *a, const void *b) { double d = conf[*(const int *)a] - conf[*(const int *)b]; return (d > 0) - (d < 0); }

static int forge(const char *pkf, const char *estf, int M) {
  static unsigned char pk[BIT_PUBLICKEYBYTES];
  FILE *f = fopen(pkf, "rb");
  if (!f || fread(pk, 1, sizeof pk, f) != sizeof pk) { fprintf(stderr, "pk\n"); return 2; }
  fclose(f);
  static double x[LN]; static int s[LN], alt[LN], ord[LN];
  f = fopen(estf, "r");
  if (!f) { fprintf(stderr, "est\n"); return 2; }
  for (int i = 0; i < LN; i++) if (fscanf(f, "%lf", &x[i]) != 1) { fprintf(stderr, "est\n"); return 2; }
  fclose(f);
  if (M > 40) M = 40;
  unpack_pk(seed_A, &b1, pk);
  poly_matrix_expand_ntt(&Amat, seed_A);
  for (int i = 0; i < LN; i++) {
    s[i] = x[i] > 0.5 ? 1 : (x[i] < -0.5 ? -1 : 0);
    alt[i] = s[i] == 0 ? (x[i] > 0 ? 1 : -1) : 0;
    conf[i] = fmin(fabs(x[i] - 0.5), fabs(x[i] + 0.5));
    ord[i] = i;
  }
  qsort(ord, LN, sizeof ord[0], cmpc);
  enum { R = 6 };
  static int64_t r0[KN], rr[KN], rz[KN], col[40][R];
  static int zero[LN], unit[LN];
  int coord[R]; for (int t = 0; t < R; t++) coord[t] = (int)((t * 2654435761u) % KN);
  resid(r0, s); resid(rz, zero);
  for (int m = 0; m < M; m++) {
    memset(unit, 0, sizeof unit); unit[ord[m]] = alt[ord[m]] - s[ord[m]];
    resid(rr, unit);
    for (int t = 0; t < R; t++) col[m][t] = cmod(rr[coord[t]] - rz[coord[t]]);
  }
  int64_t cur[R]; for (int t = 0; t < R; t++) cur[t] = r0[coord[t]];
  const int64_t bnd = BIT_GAMMA_B / 2 + 1;
  uint64_t found = UINT64_MAX, tried = 0;
  for (uint64_t g = 0; g < (1ULL << M); g++) {
    if (g) {
      int b = __builtin_ctzll(g); int on = (int)(((g ^ (g >> 1)) >> b) & 1);
      for (int t = 0; t < R; t++) cur[t] = cmod(cur[t] + (on ? col[b][t] : -col[b][t]));
    }
    tried++;
    int okc = 1; for (int t = 0; t < R; t++) if (cur[t] < -bnd || cur[t] > bnd) { okc = 0; break; }
    if (!okc) continue;
    uint64_t gray = g ^ (g >> 1);
    static int cand[LN]; memcpy(cand, s, sizeof s);
    for (int m = 0; m < M; m++) if ((gray >> m) & 1) cand[ord[m]] = alt[ord[m]];
    resid(rr, cand);
    if (small(rr)) { found = gray; memcpy(s, cand, sizeof s); break; }
  }
  if (found == UINT64_MAX) { printf("forge: public check FAILED after 2^%d candidates\n", M); return 1; }
  printf("forge: public check passed after %llu candidates (%d corrections)\n", (unsigned long long)tried, __builtin_popcountll(found));
  resid(rr, s);
  static polyvecl s0; static polyveck e, b0, bb;
  for (int j = 0; j < BIT_L; j++) for (int i = 0; i < BIT_N; i++) s0.vec[j].coeffs[i] = (coef_t)s[j * BIT_N + i];
  for (int j = 0; j < BIT_K; j++) for (int i = 0; i < BIT_N; i++) {
    int64_t v = rr[j * BIT_N + i], ev = 0;
    if (v > BIT_GAMMA_B / 2 - 1) ev = -1; else if (v < -(BIT_GAMMA_B / 2)) ev = 1;
    e.vec[j].coeffs[i] = (coef_t)ev; b0.vec[j].coeffs[i] = (coef_t)(v + ev);
  }
  { /* A0*s0 + e' = GAMMA_B*b1 + b0' (mod q), with b0' in the decompose range [-GAMMA_B/2, GAMMA_B/2) */
    static polyvecl_ntt sn;
    polyvecl_to_ntt(&sn, &s0); poly_matrix_mul_vector_ntt(&bb, &Amat, &sn);
    for (int j = 0; j < BIT_K; j++) for (int i = 0; i < BIT_N; i++)
      if (b0.vec[j].coeffs[i] < -(BIT_GAMMA_B / 2) || b0.vec[j].coeffs[i] >= BIT_GAMMA_B / 2 ||
          cmod((int64_t)bb.vec[j].coeffs[i] + e.vec[j].coeffs[i] - (int64_t)BIT_GAMMA_B * b1.vec[j].coeffs[i] - b0.vec[j].coeffs[i]) != 0) {
        printf("forge: equivalent key inconsistent\n"); return 1;
      }
  }
  static unsigned char sk[BIT_SECRETKEYBYTES], tr[BIT_TRBYTES], ss[BIT_SEEDBYTES], sig[BIT_SIGNBYTES];
  HTR(tr, pk, BIT_PUBLICKEYBYTES);
  for (int i = 0; i < BIT_SEEDBYTES; i++) ss[i] = (unsigned char)(0xA0 + i);
  pack_sk(sk, seed_A, &b1, ss, tr, &s0, &e, &b0);
  unsigned char seed[48]; for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0xF0 ^ i);
  init_random_number(&drng_algorithm, seed, 48);
  const unsigned char msg[] = "fresh message never signed by the key owner";
  unsigned long long sl;
  if (bit_sig_sign(sk, BIT_SECRETKEYBYTES, msg, sizeof msg - 1, sig, &sl)) { printf("forge: signing failed\n"); return 1; }
  int acc = bit_sig_verify(sig, sl, msg, sizeof msg - 1, pk, BIT_PUBLICKEYBYTES) == 0;
  unsigned char msg2[sizeof msg]; memcpy(msg2, msg, sizeof msg); msg2[0] ^= 1;
  int rej = bit_sig_verify(sig, sl, msg2, sizeof msg - 1, pk, BIT_PUBLICKEYBYTES) != 0;
  printf("forge: equivalent key built; fresh-message signature %s, changed message %s\n",
         acc ? "ACCEPTED" : "REJECTED", rej ? "REJECTED" : "ACCEPTED");
  return (acc && rej) ? 0 : 1;
}

int main(int argc, char **argv) {
  if (argc >= 6 && !strcmp(argv[1], "collect")) return collect(atol(argv[2]), atoi(argv[3]), atoi(argv[4]), argv[5]);
  if (argc >= 4 && !strcmp(argv[1], "recover")) return recover(argv[2], argc - 3, argv + 3);
  if (argc >= 4 && !strcmp(argv[1], "check")) return check(argv[2], argv[3], argc - 4, argv + 4);
  if (argc == 5 && !strcmp(argv[1], "forge")) return forge(argv[2], argv[3], atoi(argv[4]));
  fprintf(stderr, "usage: collect NSIG KEYID WORKER OUT | recover EST T... | check EST S0 [T...] | forge PK EST M\n");
  return 2;
}
