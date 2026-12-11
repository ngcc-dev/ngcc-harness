/* Galas chall3 budget against the degree-3 QuickSilver check, with the shipped reference code.
 * Built with -DGALAS_INSTANCE=GALAS_<set>; it includes the shipped ngcc/SIG_AlgorithmInstance.c
 * (for its static witness builder and hash_challenge_3) and links the other reference sources.
 * 1. Which chall3 bits galas_decode_all_chall_3 reads and which galas_check_chall_3 forces to 0.
 * 2. (argument 1) The shipped VOLE commitment, BAVC opening, VOLE reconstruction and QuickSilver
 *    prover/verifier: an honest proof is accepted; the shipped prover refuses a false witness
 *    (another key's witness for the victim's x); the verifier's check value for that witness is a
 *    cubic in Delta with leading coefficient E != 0, so the forger shifts the two proof values and
 *    its committed check value to make the residual E(Delta+z1)(Delta+z2)(Delta+z3): the verifier
 *    then reproduces the forger's chall3 hash input at z1, z2 and z3 and at no other tested Delta.
 *    Control: with the honest witness (E = 0) the same shifts plant only two roots. */
#include "SIG_AlgorithmInstance.c"
#include <stdio.h>
#ifndef T
#define T 2   /* random Delta values per check */
#endif
#define NL GF_LIMBS(512)
#define MB GALAS_MAX_LAMBDA_BYTES

static uint64_t st = 0x243F6A8885A308D3ULL;
static uint8_t rb(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return (uint8_t)(st >> 29); }
static void rbytes(uint8_t* b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = rb(); }

static const galas_paramset_t* ps;
static const galas_owf_params* P;
static gf_ctx F;
static unsigned lam, lb, w, wb, eb, ellhat;
static uint8_t *u, **v, **q, *c, *decom, iv[GALAS_IV_SIZE], hcom[2 * MB], ch2[3 * MB + 8], x[MB], y[MB];
static galas_bavc_t vc;
static uint16_t idl[GALAS_MAX_TAU];

static void adm(uint8_t* d) {           /* random lambda-bit chall3 with the last w bits zero */
  rbytes(d, lb);
  for (unsigned i = lam - w; i < lam; i++) d[i / 8] &= (uint8_t)~(1u << (i % 8));
}
static int openable(const uint8_t* d) { /* signer-side admissibility (SIG_AlgorithmInstance.c:364-366) */
  return galas_check_chall_3(d, lam, w) && galas_decode_all_chall_3(idl, d, ps) && galas_bavc_open(&vc, idl, decom, ps);
}
static void rand_open(uint8_t* d) { do adm(d); while (!openable(d)); }
/* forger side: verifier view q = v ^ Delta_col * u from its own VOLE */
static void q_explicit(const uint8_t* d) {
  for (unsigned i = 0; i < lam; i++)
    for (unsigned j = 0; j < eb; j++) q[i][j] = v[i][j] ^ (((d[i / 8] >> (i % 8)) & 1) ? u[j] : 0);
}
/* verifier side: shipped zero check, decode, reconstruction from the opening (SIG_AlgorithmInstance.c:415-429) */
static int q_shipped(const uint8_t* d) {
  if (!openable(d)) return 0;
  if (!galas_vole_reconstruct(hcom, q, iv, idl, decom, c, ellhat, ps)) return 0;
  return memcmp(hcom, vc.h, 2 * lb) == 0;
}
/* shipped QuickSilver verifier: the check value it feeds to hash_challenge_3 */
static void qsv(gf_limb_t* out, uint8_t* chk, const uint8_t* proof, const uint8_t* d, const uint8_t* delta) {
  if (galas_qs_verify(chk, proof, q, d, delta, ch2, x, y, ps) != 0) { printf("qs_verify failed\n"); exit(2); }
  gf_from_bytes(&F, out, chk);
}
static int eq(const gf_limb_t* a, const gf_limb_t* b) { return !memcmp(a, b, F.nlimbs * sizeof(gf_limb_t)); }
static void ld(gf_limb_t* o, const uint8_t* b) { gf_from_bytes(&F, o, b); }
static void newkey(uint8_t* k, uint8_t* out) {  /* KeyGen rules: k[0] & 3 == 3, no zero S-box input */
  do { rbytes(k, lb); k[0] |= 3; } while (galas_owf_eval(P, &F, out, x, k) != 0);
}

int main(int argc, char** argv) {
  ps = active_ps(); lam = ps->p.lambda; lb = lam / 8; w = ps->p.w_grind;
  P = galas_owf_params_for(lam);
  if (gf_init(&F, lam) != 0 || !P) return 2;
  unsigned dec = 0, zero = 0, both = 0;
  for (unsigned j = 0; j < lam; j++) {
    uint8_t d[MB]; uint16_t dd[GALAS_MAX_TAU];
    memset(d, 0, lb); memset(dd, 0, sizeof dd); d[j / 8] = (uint8_t)(1u << (j % 8));
    galas_decode_all_chall_3(dd, d, ps);
    int us = 0; for (unsigned i = 0; i < ps->p.tau; i++) us |= dd[i] != 0;
    int z = !galas_check_chall_3(d, lam, w);
    dec += us; zero += z; both += us && z;
  }
  printf("%u %u %u %u %u", lam, w, dec, zero, both);
  if (argc < 2 || atoi(argv[1]) != 1) { printf("\n"); return 0; }

  /* the forger's VOLE commitment, made with the shipped code */
  wb = witness_bytes(lam); ellhat = ell_hat_bits(lam); eb = ell_hat_bytes(lam);
  uint8_t rootkey[MB], *vbuf = malloc((size_t)lam * eb), *qbuf = malloc((size_t)lam * eb);
  u = malloc(eb); v = malloc(lam * sizeof *v); q = malloc(lam * sizeof *q);
  c = malloc(sig_c_len(ps) + 1); decom = malloc(sig_decom_len(ps));
  if (!vbuf || !qbuf || !u || !v || !q || !c || !decom) return 2;
  for (unsigned i = 0; i < lam; i++) { v[i] = vbuf + (size_t)i * eb; q[i] = qbuf + (size_t)i * eb; }
  rbytes(rootkey, lb); rbytes(iv, sizeof iv); rbytes(ch2, challenge2_bytes(lam));
  galas_vole_commit(rootkey, iv, ellhat, ps, &vc, c, u, v);

  /* victim public key (x, y = Gala_k(x)); false witness = witness of another key k2 for the same x */
  uint8_t k[MB], k2[MB], y2[MB], wh[3 * MB], wf[3 * MB], dh[3 * MB], df[3 * MB], *uh = malloc(eb), *uf = malloc(eb);
  if (!uh || !uf) return 2;
  rbytes(x, lb); newkey(k, y); newkey(k2, y2);
  build_galas_witness(wh, &F, P, x, k);
  build_galas_witness(wf, &F, P, x, k2);
  const unsigned mb = lb / 2;
  int ch = galas_constraints_eval(&F, P, k, wh + lb, wh + lb + mb, wh + lb + 2 * mb, x, y);
  int cf = galas_constraints_eval(&F, P, k2, wf + lb, wf + lb + mb, wf + lb + 2 * mb, x, y);
  memcpy(uh, u, eb); memcpy(uf, u, eb); memcpy(uh, wh, wb); memcpy(uf, wf, wb);
  for (unsigned j = 0; j < wb; j++) { dh[j] = wh[j] ^ u[j]; df[j] = wf[j] ^ u[j]; }
  uint8_t ph[2 * MB], chk_h[MB], pf[2 * MB], chk_f[MB], chk[MB];
  int rh = galas_qs_prove(ph, chk_h, uh, v, ch2, x, y, ps);   /* honest prover: 0 */
  int rf = galas_qs_prove(pf, chk_f, uf, v, ch2, x, y, ps);   /* false witness: refused (-1) */
  gf_limb_t Ch[NL], P0h[NL], P1h[NL], Y[NL], D[NL], t[NL], t2[NL];
  ld(Ch, chk_h); ld(P0h, ph); ld(P1h, ph + lb);

  int hon = 0, hok = 0;   /* honest proof accepted at random openable Delta */
  for (int i = 0; i < T; i++) {
    uint8_t d[MB]; rand_open(d); hok += q_shipped(d);
    qsv(Y, chk, ph, dh, d); hon += eq(Y, Ch);
  }

  /* forger: the verifier's check value with proof 0 is a cubic in Delta; interpolate it at 4 points */
  gf_limb_t xs[4][NL], ys[4][NL], cf4[4][NL];
  uint8_t zp[2 * MB]; memset(zp, 0, sizeof zp);
  for (int i = 0; i < 4; i++) {
    uint8_t d[MB];
    do { adm(d); ld(xs[i], d); int dup = 0; for (int j = 0; j < i; j++) dup |= eq(xs[i], xs[j]); if (!dup) break; } while (1);
    q_explicit(d); qsv(ys[i], chk, zp, df, d);
  }
  for (int i = 0; i < 4; i++) gf_zero(&F, cf4[i]);
  for (int i = 0; i < 4; i++) {     /* Lagrange: y_i * prod_{j != i} (X + x_j) / (x_i + x_j) */
    gf_limb_t e1[NL], e2[NL], e3[NL], den[NL], s[NL];
    int o[3], n = 0; for (int j = 0; j < 4; j++) if (j != i) o[n++] = j;
    gf_add(&F, e1, xs[o[0]], xs[o[1]]); gf_xor(&F, e1, xs[o[2]]);
    gf_mul(&F, e2, xs[o[0]], xs[o[1]]); gf_mul(&F, t, xs[o[0]], xs[o[2]]); gf_xor(&F, e2, t);
    gf_mul(&F, t, xs[o[1]], xs[o[2]]); gf_xor(&F, e2, t);
    gf_mul(&F, e3, xs[o[0]], xs[o[1]]); gf_mul(&F, e3, e3, xs[o[2]]);
    gf_zero(&F, den); den[0] = 1;
    for (int j = 0; j < 3; j++) { gf_add(&F, t, xs[i], xs[o[j]]); gf_mul(&F, den, den, t); }
    gf_inv(&F, t, den); gf_mul(&F, s, ys[i], t);
    gf_xor(&F, cf4[3], s);
    gf_mul(&F, t, s, e1); gf_xor(&F, cf4[2], t);
    gf_mul(&F, t, s, e2); gf_xor(&F, cf4[1], t);
    gf_mul(&F, t, s, e3); gf_xor(&F, cf4[0], t);
  }
  gf_limb_t* E = cf4[3];
  int enz = !gf_is_zero(&F, E);

  /* false witness with the unshifted proof (c1, c2) and check c0: rejected; residual = E * Delta^3 */
  uint8_t pu[2 * MB]; gf_to_bytes(&F, pu, cf4[1]); gf_to_bytes(&F, pu + lb, cf4[2]);
  int frand = 0, cub = 0, fok = 0;
  for (int i = 0; i < T; i++) {
    uint8_t d[MB]; rand_open(d); fok += q_shipped(d); ld(D, d);
    qsv(Y, chk, pu, df, d);
    frand += eq(Y, cf4[0]);
    gf_add(&F, t, Y, cf4[0]); gf_sqr(&F, t2, D); gf_mul(&F, t2, t2, D); gf_mul(&F, t2, t2, E);
    cub += eq(t, t2);
  }

  /* plant z1, z2, z3: p1 = c2 + E s1, p0 = c1 + E s2, committed check = c0 + E s3 */
  uint8_t z[3][MB]; gf_limb_t Z[3][NL];
  for (int i = 0; i < 3; i++) {
    do { rand_open(z[i]); ld(Z[i], z[i]); } while ((i > 0 && eq(Z[i], Z[0])) || (i > 1 && eq(Z[i], Z[1])));
  }
  gf_limb_t s1[NL], s2[NL], s3[NL], Cs[NL], pp0[NL], pp1[NL];
  gf_add(&F, s1, Z[0], Z[1]); gf_xor(&F, s1, Z[2]);
  gf_mul(&F, s2, Z[0], Z[1]); gf_mul(&F, t, Z[0], Z[2]); gf_xor(&F, s2, t); gf_mul(&F, t, Z[1], Z[2]); gf_xor(&F, s2, t);
  gf_mul(&F, s3, Z[0], Z[1]); gf_mul(&F, s3, s3, Z[2]);
  gf_mul(&F, t, E, s1); gf_add(&F, pp1, cf4[2], t);
  gf_mul(&F, t, E, s2); gf_add(&F, pp0, cf4[1], t);
  gf_mul(&F, t, E, s3); gf_add(&F, Cs, cf4[0], t);
  uint8_t pstar[2 * MB], cstar[MB]; gf_to_bytes(&F, pstar, pp0); gf_to_bytes(&F, pstar + lb, pp1); gf_to_bytes(&F, cstar, Cs);
  int r[3], rok = 0, hsame = 0;
  for (int i = 0; i < 3; i++) {
    rok += q_shipped(z[i]);
    qsv(Y, chk, pstar, df, z[i]); r[i] = eq(Y, Cs);
    /* SIG_AlgorithmInstance.c:449-451: the verifier's chall3 recomputation from its own check value
       equals the forger's grind output for every counter, so a counter that outputs z_i verifies */
    uint8_t hf[MB], hv[MB]; uint32_t ctr = (uint32_t)rb() << 8 | rb();
    hash_challenge_3(hf, ch2, cstar, pstar, ctr, lam); hash_challenge_3(hv, ch2, chk, pstar, ctr, lam);
    hsame += !memcmp(hf, hv, lb);
  }
  int other = 0;
  for (int i = 0; i < T; i++) {
    uint8_t d[MB]; rand_open(d); q_shipped(d);
    qsv(Y, chk, pstar, df, d); other += eq(Y, Cs);
  }

  /* control, honest witness (E = 0): p1 + 1, p0 + (z1 + z2), check + z1 z2 -> roots z1, z2 only */
  gf_limb_t one[NL], Cc[NL]; gf_zero(&F, one); one[0] = 1;
  uint8_t pc[2 * MB];
  gf_add(&F, t, Z[0], Z[1]); gf_add(&F, t, P0h, t); gf_to_bytes(&F, pc, t);
  gf_add(&F, t, P1h, one); gf_to_bytes(&F, pc + lb, t);
  gf_mul(&F, t, Z[0], Z[1]); gf_add(&F, Cc, Ch, t);
  int cr[3];
  for (int i = 0; i < 3; i++) { q_shipped(z[i]); qsv(Y, chk, pc, dh, z[i]); cr[i] = eq(Y, Cc); }

  /* ... | witness ok: honest false | prover rc: honest false | honest acc/T | E!=0 | false acc/T, cubic/T |
     roots r1 r2 r3, openings ok/3, hash input same/3 | other/T | control c1 c2 c3 | openings ok | T */
  printf(" %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d\n", ch, cf, rh, rf, hon, enz, frand, cub,
         r[0], r[1], r[2], rok, hsame, other, cr[0], cr[1], cr[2], hok + fok, T);
  return 0;
}
