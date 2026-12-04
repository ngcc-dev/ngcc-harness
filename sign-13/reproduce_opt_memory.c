/* sign-13 optimized-implementation witness driver (NGCC API only).
   drv run <pads> <iters> : fixed-seed keygen; then <iters> times: <pads> 16-byte heap
                            allocations, sign, verify, verify with one flipped bit
   drv sign <file>        : fixed-seed keygen, sign once, write the signature to <file>
   drv verify <file>      : fixed-seed keygen (same key), verify the stored signature */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
int main(int argc, char **argv) {
  if (argc < 3) return 2;
  unsigned char seed[48];
  for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x41 + i);
  init_random_number(&drng_algorithm, seed, sizeof seed);
  unsigned long long pl = sig_get_pk_len_bytes(), kl = sig_get_sk_len_bytes(), nl = sig_get_sn_len_bytes();
  unsigned char *pk = calloc(1, pl), *sk = calloc(1, kl), *sn = calloc(1, nl);
  unsigned char m[] = "sign-13 optimized witness";
  unsigned long long ml = sizeof m - 1, l = nl;
  if (sig_keygen(pk, &pl, sk, &kl)) { puts("keygen failed"); return 3; }
  printf("keygen ok\n"); fflush(stdout);
  if (!strcmp(argv[1], "run")) {
    int pads = atoi(argv[2]), iters = argc > 3 ? atoi(argv[3]) : 1;
    for (int it = 0; it < iters; it++) {
      for (int p = 0; p < pads; p++) if (!malloc(16)) return 7;
      l = nl;
      if (sig_sign(sk, kl, m, ml, sn, &l)) { puts("sign failed"); return 4; }
      int v = sig_verify(pk, pl, sn, l, m, ml);
      sn[l - 1] ^= 1;
      int t = sig_verify(pk, pl, sn, l, m, ml);
      printf("sign ok, verify=%s, tampered=%s\n", v ? "reject" : "accept", t ? "reject" : "accept");
      fflush(stdout);
      if (v != 0 || t == 0) return 5;
    }
    return 0;
  }
  if (!strcmp(argv[1], "sign")) {
    if (sig_sign(sk, kl, m, ml, sn, &l)) { puts("sign failed"); return 4; }
    FILE *f = fopen(argv[2], "wb");
    if (!f || fwrite(sn, 1, l, f) != l) return 6;
    fclose(f);
    printf("signed %llu bytes\n", l);
    return 0;
  }
  FILE *f = fopen(argv[2], "rb");
  if (!f) return 6;
  l = fread(sn, 1, nl, f);
  fclose(f);
  printf("verify start\n"); fflush(stdout);
  int v = sig_verify(pk, pl, sn, l, m, ml);
  printf("verify=%s\n", v ? "reject" : "accept");
  return v != 0;
}
