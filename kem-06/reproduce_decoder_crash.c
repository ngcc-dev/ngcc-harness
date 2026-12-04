/*
 * Decoder-crash driver for BRQC (kem-07) and BRA (kem-06), built against one
 * unmodified source tree by reproduce_decoder_crash.sh.
 *
 *   crafted <c>   honest round trip, then a ciphertext computed from the public
 *                 key alone: u = 0, salt = 0, v[j] = 0 for j < k and
 *                 v[j] = c * A(g[j]) for j >= k, where A is the annihilator of
 *                 g[0..k-1] and g is expanded from pk.  Since u = 0 the decoder
 *                 input v - u*y equals v, independent of the secret key.
 *   zero          honest round trip, then the all-zero ciphertext.
 *   random <n>    honest round trip, then n random full-length ciphertexts.
 *
 * Every attack decapsulation runs in a child process.  Lines printed:
 *   CONTROL ok=<0|1>, HONEST rc=<r>, ATTACKCT signal=<s> | rc=<r>.
 * Build with -DAPI_ONLY to use only the KEM API (zero/random modes).
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/wait.h>
#include KEM_HEADER
#include "drng.h"
#ifndef API_ONLY
#include "parameters.h"
#include "parsing.h"
#include "qpoly.h"
#include "rbc_qre.h"
#include "rbc_elt.h"
#ifdef IS_BRA
#define P_N BRA_PARAM_N
#define P_K BRA_PARAM_K
#define SALT_BYTES BRA_SALT_BYTES
#define PK_FROM_STR bra_public_key_from_string
#define CT_TO_STR bra_kem_ciphertext_to_string
#else
#define P_N BRQC_PARAM_N
#define P_K BRQC_PARAM_K
#define SALT_BYTES BRQC_SALT_BYTES
#define PK_FROM_STR brqc_public_key_from_string
#define CT_TO_STR brqc_kem_ciphertext_to_string
#endif
#endif

DRNG_ctx drng_algorithm;

#ifndef API_ONLY
static int craft(const uint8_t *pk, uint8_t *ct, unsigned cval) {
  rbc_field_init();
  rbc_qre_init_modulus(P_N);
  rbc_qre g, h, s, u, v;
  rbc_qre_init(&g); rbc_qre_init(&h); rbc_qre_init(&s);
  rbc_qre_init(&u); rbc_qre_init(&v);
  PK_FROM_STR(g, h, s, pk);
  rbc_qpoly A;
  rbc_qpoly_init(&A, P_K);
  rbc_qpoly_annihilator(A, g->v, P_K);
  int ok = (A->degree == P_K);
  rbc_elt c, e, t;
  rbc_elt_set_zero(c);
  c[0] = cval;
  for (size_t j = 0; j < P_K; j++) { rbc_qpoly_evaluate(e, A, g->v[j]); ok &= rbc_elt_is_zero(e); }
  rbc_qre_set_zero(u);
  rbc_qre_set_zero(v);
  for (size_t j = P_K; j < P_N; j++) {
    rbc_qpoly_evaluate(e, A, g->v[j]);
    ok &= !rbc_elt_is_zero(e);
    rbc_elt_mul(t, c, e);
    rbc_elt_set(v->v[j], t);
  }
  uint8_t salt[SALT_BYTES];
  memset(salt, 0, sizeof salt);
  CT_TO_STR(ct, u, v, salt);
  rbc_qpoly_clear(A);
  rbc_qre_clear(g); rbc_qre_clear(h); rbc_qre_clear(s); rbc_qre_clear(u); rbc_qre_clear(v);
  rbc_qre_clear_modulus();
  return ok;
}
#endif

/* returns -signal if the child was killed, else kem_dec's return code */
static int dec_child(uint8_t *sk, unsigned long long skl, uint8_t *ct,
                     unsigned long long ctl, unsigned long long ssl) {
  fflush(stdout);
  pid_t p = fork();
  if (p < 0) { perror("fork"); exit(2); }
  if (p == 0) {
    alarm(120);
    uint8_t *ss = calloc(1, ssl);
    unsigned long long l = ssl;
    int rc = kem_dec(sk, skl, ct, ctl, ss, &l);
    _exit(rc & 0xff);
  }
  int st;
  waitpid(p, &st, 0);
  if (WIFSIGNALED(st)) return -WTERMSIG(st);
  return (int8_t)WEXITSTATUS(st);
}

static void report(int r) {
  if (r < 0) printf("ATTACKCT signal=%d (%s)\n", -r, strsignal(-r));
  else printf("ATTACKCT rc=%d\n", r);
}

int main(int argc, char **argv) {
  const char *mode = argc > 1 ? argv[1] : "zero";
  unsigned char seed[48];
  for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(7 * i + 1);
  init_random_number(&drng_algorithm, seed, sizeof seed);
  unsigned long long pkl = kem_get_pk_len_bytes(), skl = kem_get_sk_len_bytes();
  unsigned long long ctl = kem_get_ct_len_bytes(), ssl = kem_get_ss_len_bytes();
  uint8_t *pk = calloc(1, pkl), *sk = calloc(1, skl), *ct = calloc(1, ctl);
  uint8_t *ss1 = calloc(1, ssl), *ss2 = calloc(1, ssl);
  int kg = kem_keygen(pk, &pkl, sk, &skl);
  int en = kem_enc(pk, pkl, ss1, &ssl, ct, &ctl);
  unsigned long long l2 = ssl;
  int de = kem_dec(sk, skl, ct, ctl, ss2, &l2);
  printf("%s CONTROL ok=%d ct_len=%llu\n", ALGORITHM_INSTANCE,
         kg == 0 && en == 0 && de == 0 && memcmp(ss1, ss2, ssl) == 0, ctl);
  printf("HONEST rc=%d\n", dec_child(sk, skl, ct, ctl, ssl));
  if (strcmp(mode, "zero") == 0) {
    memset(ct, 0, ctl);
    report(dec_child(sk, skl, ct, ctl, ssl));
  } else if (strcmp(mode, "random") == 0) {
    int n = argc > 2 ? atoi(argv[2]) : 5, crashes = 0;
    srand(12345);
    for (int t = 0; t < n; t++) {
      for (unsigned long long i = 0; i < ctl; i++) ct[i] = (uint8_t)rand();
      crashes += dec_child(sk, skl, ct, ctl, ssl) < 0;
    }
    printf("RANDOM crashes=%d/%d\n", crashes, n);
#ifndef API_ONLY
  } else if (strcmp(mode, "crafted") == 0) {
    unsigned cval = argc > 2 ? (unsigned)atoi(argv[2]) : 2;
    printf("CRAFTED c=%u from pk only, annihilator_ok=%d\n", cval, craft(pk, ct, cval));
    report(dec_child(sk, skl, ct, ctl, ssl));
#endif
  } else {
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
  }
  return 0;
}
