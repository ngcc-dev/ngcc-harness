/* GreatWall chall3 budget with the shipped code. Built against one GreatWall set directory
 * (its config.h selects the set) and the set's Makefile sources; argument T = number of
 * random Delta values per check (0: bit accounting only).
 * 1. Which chall3 bits batch_vector_open decodes and which it requires to be zero, for
 *    single-bit chall3 values; the all-zero chall3 opens, as the control.
 * 2. The shipped QuickSilver prover and verifier (owf_constraints_*, quicksilver_*) on
 *    explicit VOLE correlations q_j = v_j + x_j * Delta: an honest witness is accepted at
 *    every Delta; a false witness (another key, same owf_iv) leaves the residual
 *    E * Delta * (Delta + 1) with E != 0; shifting the proof value a~ and the check value
 *    b~ makes it vanish at two chosen admissible Delta, and only there; with the honest
 *    witness (degree 1) a shift plants one root only. */
#include <stdalign.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "faest.h"
#include "faest_details.h"
#include "owf_proof.h"
#include "quicksilver.h"
#include "vector_com.h"
#include "drng.h"
DRNG_ctx drng_algorithm;   /* defined by KAT_SIG.c in the Makefile build; unused here */
#define NB (SECURITY_PARAM / 8)
#define WB (WITNESS_BITS / 8)
#define ROWS (WITNESS_BITS + SECURITY_PARAM)

static unsigned long long st = 0x243F6A8885A308D3ULL;
static unsigned char rb(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return (unsigned char)(st >> 29); }
static void rbytes(uint8_t* b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = rb(); }

typedef struct { uint8_t b[NB]; } fe;   /* GF(2^lambda) element as stored bytes */
static fe ld(const uint8_t* s) { fe x; memcpy(x.b, s, NB); return x; }
static fe add(fe x, fe y) { for (int i = 0; i < NB; i++) x.b[i] ^= y.b[i]; return x; }
static fe mul(fe x, fe y) {   /* the shipped field multiplication */
  fe z;
  poly_secpar_store1(z.b, poly_2secpar_reduce_secpar(poly_secpar_mul(poly_secpar_load_dup(x.b), poly_secpar_load_dup(y.b))));
  return z;
}
static fe inv(fe a) {         /* a^(2^lambda - 2) */
  fe r = {{1}}, s = a;
  for (int i = 1; i < SECURITY_PARAM; i++) { s = mul(s, s); r = mul(r, s); }
  return r;
}
static int eq(fe x, fe y) { return !memcmp(x.b, y.b, NB); }
static int iszero(fe x) { fe z = {{0}}; return eq(x, z); }

/* shipped batch_vector_open on a dummy tree: 1 if chall3 opens; hidden-leaf tags in op */
static block_secpar* tree;
static block_2secpar* hl;
static unsigned char* op;
static int opens(const uint8_t* chall3) {
  uint8_t db[SECURITY_PARAM];
  for (size_t i = 0; i < SECURITY_PARAM; ++i) db[i] = expand_bit_to_byte(chall3[i / 8], i % 8);
  return batch_vector_open(tree, hl, db, op);
}
/* a random chall3 that passes the zero-bit check and the T_open threshold */
static void adm(uint8_t* z) {
  do {
    rbytes(z, NB);
    for (int i = SECURITY_PARAM - ZERO_BITS_IN_CHALLENGE_3; i < SECURITY_PARAM; i++) z[i / 8] &= ~(1u << (i % 8));
  } while (!opens(z));
}

static block_secpar *macp, *macv;
static uint8_t chal2[QUICKSILVER_CHALLENGE_BYTES];
static public_key pk;

static void prove(const uint8_t* wbuf, uint8_t* proof, uint8_t* check) {
  quicksilver_state qs;
  quicksilver_init_prover(&qs, wbuf, macp, OWF_NUM_CONSTRAINTS, chal2);
  owf_constraints_prover(&qs, &pk);
  quicksilver_prove(&qs, WITNESS_BITS, proof, check);
}
/* shipped verifier: the recomputed check value for committed bits wbuf, proof a~ and Delta */
static fe verify_at(const uint8_t* wbuf, fe proof, fe delta) {
  for (size_t j = 0; j < ROWS; j++) {
    uint8_t q[sizeof(block_secpar)];
    memcpy(q, &macp[j], sizeof q);
    if ((wbuf[j / 8] >> (j % 8)) & 1) for (int i = 0; i < NB; i++) q[i] ^= delta.b[i];
    memcpy(&macv[j], q, sizeof q);
  }
  block_secpar d;
  memset(&d, 0, sizeof d);
  memcpy(&d, delta.b, NB);
  quicksilver_state qs;
  quicksilver_init_verifier(&qs, macv, OWF_NUM_CONSTRAINTS, d, chal2);
  owf_constraints_verifier(&qs, &pk);
  uint8_t out[QUICKSILVER_CHECK_BYTES];
  quicksilver_verify(&qs, WITNESS_BITS, proof.b, out);
  return ld(out);
}

static void keygen(uint8_t* packed, int keep_iv) {
  secret_key sk;
  do {
    rbytes(packed, keep_iv ? GREATWALL_FIELD_BYTES : GREATWALL_SECRET_KEY_BYTES);
#if GREATWALL_SECRET_KEY_BITS % 8
    packed[GREATWALL_FIELD_BYTES - 1] &= (1u << (GREATWALL_SECRET_KEY_BITS % 8)) - 1;
    packed[2 * GREATWALL_FIELD_BYTES - 1] &= (1u << (GREATWALL_SECRET_KEY_BITS % 8)) - 1;
#endif
  } while (!faest_unpack_secret_key(&sk, packed));
}

int main(int argc, char** argv) {
  const int lam = SECURITY_PARAM, w = ZERO_BITS_IN_CHALLENGE_3;
  const int T = argc > 1 ? atoi(argv[1]) : 4;
  tree = aligned_alloc(alignof(block_secpar), BATCH_VECTOR_COMMIT_NODES * sizeof(block_secpar));
  hl = aligned_alloc(alignof(block_2secpar), BATCH_VECTOR_COMMIT_LEAVES * sizeof(block_2secpar));
  op = malloc(BATCH_VECTOR_OPENING_SIZE + 2 * BITS_PER_WITNESS * sizeof(block_2secpar));
  macp = aligned_alloc(alignof(block_secpar), QUICKSILVER_ROWS_PADDED * sizeof(block_secpar));
  macv = aligned_alloc(alignof(block_secpar), QUICKSILVER_ROWS_PADDED * sizeof(block_secpar));
  if (!tree || !hl || !op || !macp || !macv) return 2;
  memset(tree, 0, BATCH_VECTOR_COMMIT_NODES * sizeof(block_secpar));
  memset(hl, 0, BATCH_VECTOR_COMMIT_LEAVES * sizeof(block_2secpar));
  for (uint32_t i = 0; i < BATCH_VECTOR_COMMIT_LEAVES; i++) memcpy(&hl[i], &i, sizeof i);   /* distinct leaf tags */

  /* 1. bit accounting: the opening starts with the tags of the tau hidden leaves */
  const size_t hb = BITS_PER_WITNESS * sizeof(block_2secpar);
  uint8_t c[NB], base[BITS_PER_WITNESS * sizeof(block_2secpar)];
  memset(c, 0, NB);
  int ok0 = opens(c);
  memcpy(base, op, hb);
  int dec = 0, zero = 0, zero_top = 0, fail_low = 0;
  for (int j = 0; j < lam; j++) {
    memset(c, 0, NB); c[j / 8] = (uint8_t)(1u << (j % 8));
    if (!opens(c)) { zero++; zero_top += j >= lam - w; fail_low += j < lam - w; }
    else dec += memcmp(op, base, hb) != 0;
  }
  int parsed = VOLES_MAX_K * VOLE_MAX_K + VOLES_MIN_K * VOLE_MIN_K;   /* bits read by the parse loop */
  /* lambda w ctr-bytes | zero chall3 opens, decoded, rejected, rejected in top w, rejected below, parse width */
  printf("ACCT %d %d %d %d %d %d %d %d %d\n", lam, w, COUNTER_BYTES, ok0, dec, zero, zero_top, fail_low, parsed);
  if (T <= 0) return 0;

  /* 2. QuickSilver on explicit VOLE correlations */
  uint8_t k1[GREATWALL_SECRET_KEY_BYTES], k2[GREATWALL_SECRET_KEY_BYTES];
  keygen(k1, 0);
  memcpy(k2 + GREATWALL_FIELD_BYTES, k1 + GREATWALL_FIELD_BYTES, GREATWALL_FIELD_BYTES);
  do keygen(k2, 1); while (!memcmp(k1, k2, GREATWALL_FIELD_BYTES));
  secret_key s1, s2;
  if (!faest_unpack_secret_key(&s1, k1) || !faest_unpack_secret_key(&s2, k2)) return 2;
  pk = s1.pk;                                       /* public key of k1 */
  static uint8_t wh[WB + NB + 64], wf[WB + NB + 64];
  uint8_t mask[NB];
  rbytes(mask, NB);
  memcpy(wh, s1.witness, WB); memcpy(wh + WB, mask, NB);   /* honest witness || mask */
  memcpy(wf, s2.witness, WB); memcpy(wf + WB, mask, NB);   /* false witness: other key */
  memset(macp, 0, QUICKSILVER_ROWS_PADDED * sizeof(block_secpar));
  for (size_t j = 0; j < ROWS; j++) rbytes((uint8_t*)&macp[j], NB);
  rbytes(chal2, sizeof chal2);
  uint8_t pb[NB], cb[NB];
  prove(wh, pb, cb); fe Ph = ld(pb), Ch = ld(cb);
  prove(wf, pb, cb); fe Pf = ld(pb), Cf = ld(cb);

  fe ZERO = {{0}}, ONE = {{1}}, A;
  rbytes(A.b, NB);
  fe RA = add(verify_at(wf, Pf, A), Cf);           /* residual at a fixed random point */
  fe AA = add(mul(A, A), A);
  int hon = 0, frand = 0, form = 0;
  for (int t = 0; t < T; t++) {
    fe D; rbytes(D.b, NB);
    hon += eq(verify_at(wh, Ph, D), Ch);            /* honest proof accepted */
    fe r = add(verify_at(wf, Pf, D), Cf);
    frand += iszero(r);                             /* false witness accepted (should not be) */
    form += eq(mul(r, AA), mul(RA, add(mul(D, D), D)));   /* r = E * D * (D + 1) */
  }
  int r01 = iszero(add(verify_at(wf, Pf, ZERO), Cf)) && iszero(add(verify_at(wf, Pf, ONE), Cf));
  int enz = !iszero(RA);
  fe E = mul(RA, inv(AA));

  /* plant roots z1, z2: a~* = a~ + E(z1 + z2 + 1), b~* = b~ + E z1 z2 */
  uint8_t z1b[NB], z2b[NB];
  adm(z1b); do adm(z2b); while (!memcmp(z1b, z2b, NB));
  fe Z1 = ld(z1b), Z2 = ld(z2b);
  fe Ps = add(Pf, mul(E, add(add(Z1, Z2), ONE)));
  fe Cs = add(Cf, mul(E, mul(Z1, Z2)));
  int a1 = eq(verify_at(wf, Ps, Z1), Cs), a2 = eq(verify_at(wf, Ps, Z2), Cs);
  int other = 0;
  for (int t = 0; t < T; t++) { uint8_t z3[NB]; adm(z3); other += eq(verify_at(wf, Ps, ld(z3)), Cs); }

  /* degree-1 control (honest witness): a~* = a~ + 1, b~* = b~ + z1 -> only root z1 */
  fe Pb = add(Ph, ONE), Cb = add(Ch, Z1);
  int c1 = eq(verify_at(wh, Pb, Z1), Cb), c2 = eq(verify_at(wh, Pb, Z2), Cb);

  /* honest/T false-random/T form/T roots-0-1 E!=0 | root1 root2 other/T | deg1 root, second | T */
  printf("QS %d %d %d %d %d %d %d %d %d %d %d\n", hon, frand, form, r01, enz, a1, a2, other, c1, c2, T);
  return 0;
}
