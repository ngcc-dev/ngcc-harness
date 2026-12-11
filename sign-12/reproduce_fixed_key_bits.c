/* Galas reference: key generation fixes k[0] = k[1] = 1 (Algorithm 19 line 2).
 * Part A: N key generations with distinct seeds; histogram of the two low key bits,
 *         with the public input x and key bits 2..7 as controls.
 * Part B (second argument 1): from one generated key, recompute y for k with bit 2
 *         flipped (control) and for k with bits 0 and 1 cleared; sign and verify each. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "SIG_AlgorithmInstance.h"
#include "owf.h"
#include "gf2n.h"
#include "instances.h"

static int variant(const unsigned char* sk0, unsigned lb, int mode) {
  const galas_owf_params* P = galas_owf_params_for(lb * 8);
  gf_ctx ctx;
  unsigned char x[64], k[64], pk[128], sk[128], *sn;
  unsigned char msg[] = "fixed key bits";
  unsigned long long snl = sig_get_sn_len_bytes();
  if (gf_init(&ctx, lb * 8) != 0) return -9;
  memcpy(x, sk0, lb); memcpy(k, sk0 + lb, lb);
  if (mode == 1) k[0] ^= 0x04; else k[0] &= 0xFC;
  for (int t = 0; t < 256; t++) {           /* change the public x if an S-box input is zero */
    if (galas_owf_eval(P, &ctx, pk + lb, x, k) == 0) break;
    x[lb - 1] ^= (unsigned char)(t + 1);
  }
  memcpy(pk, x, lb); memcpy(sk, x, lb); memcpy(sk + lb, k, lb);
  sn = malloc(snl);
  if (!sn) return -9;
  sig_sign(sk, 2 * lb, msg, sizeof msg - 1, sn, &snl);
  int rv = sig_verify(pk, 2 * lb, sn, snl, msg, sizeof msg - 1);
  free(sn);
  return rv;
}

int main(int argc, char** argv) {
  int n = argc > 1 ? atoi(argv[1]) : 200;
  unsigned lb = (unsigned)(sig_get_sk_len_bytes() / 2);
  unsigned long long pkl, skl;
  unsigned char pk[128], sk[128], seed[48];
  unsigned hk[4] = {0}, hx[4] = {0}, ones[8] = {0};
  for (int i = 0; i < n; i++) {
    memset(seed, 0, sizeof seed); memcpy(seed, &i, sizeof i); seed[47] = 0x5a;
    galas_set_kat_seed(seed, sizeof seed);
    if (sig_keygen(pk, &pkl, sk, &skl) != 0) { printf("keygen failed\n"); return 2; }
    hk[sk[lb] & 3]++; hx[sk[0] & 3]++;
    for (int b = 0; b < 8; b++) ones[b] += (sk[lb] >> b) & 1;
  }
  int b = argc > 2 && atoi(argv[2]) == 1;
  int r1 = b ? variant(sk, lb, 1) : 99, r2 = b ? variant(sk, lb, 2) : 99;
  printf("%u %d %u %u %u %u %u %u %u %u", lb * 8, n, hk[0], hk[1], hk[2], hk[3], hx[0], hx[1], hx[2], hx[3]);
  for (int b = 2; b < 8; b++) printf(" %u", ones[b]);
  printf(" %d %d\n", r1, r2);
  return 0;
}
