/* Octarine poly_pack5_avx: the last .Lpack5_loop iteration stores 16 bytes at
 * offset 625, one byte past the 640-byte packed polynomial.
 *
 * Mode "unit": for every bit length the AVX2 dispatcher handles, pack 2,000
 * random polynomials (and the extreme coefficients) into a buffer followed by
 * 64 canary bytes, compare the bytes with the scalar bit packer, record which
 * canary bytes change and to what value, then pack and unpack once at the end
 * of a page followed by a PROT_NONE page (a forked child per case).
 *
 * Mode "e2e": sig_keygen / sig_sign / sig_verify through the ICCS API with a
 * fixed DRBG seed; prints a digest of every key and signature so that builds
 * can be compared byte for byte.
 */
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "packing.h"

#ifndef OCT_LABEL
#define OCT_LABEL "?"
#endif

static const int bitlens[] = {2, 3, 5, 6, 8, 9, 10, 11, 13, 14, 19, 20, 22, 24};
#define NB (int)(sizeof bitlens / sizeof bitlens[0])

static uint64_t rng = 0x9e3779b97f4a7c15ULL;
static uint32_t rnd32(void) {
  rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
  return (uint32_t)(rng >> 16);
}

/* Scalar reference: coefficient c -> (2^(b-1) - 1 - c) mod 2^b, little-endian bit order. */
static void pack_scalar(unsigned char *out, const poly *r, int b) {
  uint64_t acc = 0;
  unsigned sh = 0, pos = 0;
  uint32_t mask = (b == 32) ? 0xffffffffu : ((1u << b) - 1u), off = (1u << (b - 1)) - 1u;
  for (int i = 0; i < RRLWR_N; i++) {
    acc |= (uint64_t)((off - (uint32_t)r->coeffs[i]) & mask) << sh;
    sh += (unsigned)b;
    while (sh >= 8) { out[pos++] = (unsigned char)acc; acc >>= 8; sh -= 8; }
  }
}

static void random_poly(poly *p, int b, int mode) {
  int32_t lo = -(1 << (b - 1)), hi = (1 << (b - 1)) - 1; /* the packer's range */
  for (int i = 0; i < RRLWR_N; i++) {
    if (mode == 0) p->coeffs[i] = lo + (int32_t)(rnd32() % (uint32_t)(hi - lo + 1));
    else if (mode == 1) p->coeffs[i] = lo;
    else if (mode == 2) p->coeffs[i] = hi;
    else p->coeffs[i] = (int32_t)rnd32(); /* out of range: the packer masks */
  }
}

static int guard_child(int b, int unpack) {
  long pg = sysconf(_SC_PAGESIZE);
  size_t len = (size_t)b * RRLWR_N / 8, span = ((len + (size_t)pg - 1) / (size_t)pg + 1) * (size_t)pg;
  unsigned char *m = mmap(NULL, span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (m == MAP_FAILED || mprotect(m + span - (size_t)pg, (size_t)pg, PROT_NONE)) return 90;
  unsigned char *end = m + span - (size_t)pg - len; /* buffer ends at the guard page */
  pid_t pid = fork();
  if (pid == 0) {
    poly p;
    random_poly(&p, b, 0);
    if (unpack) { memset(end, 0x5a, len); poly_unpack(&p, end, b); }
    else poly_pack(end, &p, b);
    _exit(0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  munmap(m, span);
  return WIFSIGNALED(st) ? WTERMSIG(st) : 0;
}

static int mode_unit(void) {
  int bad = 0;
  for (int k = 0; k < NB; k++) {
    int b = bitlens[k];
    size_t len = (size_t)b * RRLWR_N / 8;
    unsigned char *buf = malloc(len + 64), *ref = malloc(len);
    unsigned long mism = 0, runs = 0, tail_changed = 0, tail_nonzero = 0;
    int maxoff = -1;
    poly p, q;
    for (int t = 0; t < 2003; t++) {
      random_poly(&p, b, t < 2000 ? 0 : t - 2000 + 1);
      memset(buf, 0xAA, len + 64);
      q = p;
      poly_pack(buf, &q, b);
      if (t < 2003) {
        pack_scalar(ref, &p, b);
        mism += memcmp(buf, ref, len) != 0;
      }
      int changed = 0;
      for (int j = 0; j < 64; j++)
        if (buf[len + j] != 0xAA) {
          changed = 1;
          if (j > maxoff) maxoff = j;
        }
      /* Second fill to catch writes that happen to store 0xAA. */
      memset(buf, 0x55, len + 64);
      q = p;
      poly_pack(buf, &q, b);
      for (int j = 0; j < 64; j++)
        if (buf[len + j] != 0x55) {
          changed = 1;
          if (j > maxoff) maxoff = j;
          if (buf[len + j] != 0) tail_nonzero++;
        }
      tail_changed += changed;
      runs++;
    }
    int gp = guard_child(b, 0), gu = guard_child(b, 1);
    printf("UNIT %s bits=%2d len=%5zu: scalar-mismatch=%lu/%lu canary-overwritten=%lu/%lu bytes-past-end=%d nonzero-tail-bytes=%lu guard-pack=%s guard-unpack=%s\n",
           OCT_LABEL, b, len, mism, runs, tail_changed, runs, maxoff + 1, tail_nonzero,
           gp == SIGSEGV ? "SIGSEGV" : gp ? "signal" : "ok", gu == SIGSEGV ? "SIGSEGV" : gu ? "signal" : "ok");
    if (mism) bad = 1;
    free(buf); free(ref);
  }
  return bad;
}

#ifdef OCT_E2E
#include "sign.h"
#include "drng.h"
DRNG_ctx drng_algorithm;

static uint64_t fnv(const unsigned char *p, size_t n, uint64_t h) {
  for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x100000001b3ULL; }
  return h;
}

static int mode_e2e(int keys, int sigs) {
  unsigned char seed[48];
  for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x33 + i);
  if (init_random_number(&drng_algorithm, seed, sizeof seed)) return 2;
  unsigned long long pkl = sig_get_pk_len_bytes(), skl = sig_get_sk_len_bytes(), snl = sig_get_sn_len_bytes();
  unsigned char *pk = malloc(pkl), *sk = malloc(skl), *sn = malloc(snl), m[33];
  uint64_t h = 0xcbf29ce484222325ULL;
  int ok = 0, total = 0, bad = 0;
  for (int k = 0; k < keys; k++) {
    unsigned long long a, b;
    if (sig_keygen(pk, &a, sk, &b)) return 3;
    h = fnv(pk, pkl, h);
    for (int s = 0; s < sigs; s++) {
      unsigned long long l = 0;
      memset(m, 0, sizeof m);
      snprintf((char *)m, sizeof m, "octarine %d/%d", k, s);
      if (sig_sign(sk, skl, m, 32, sn, &l) || l != snl) return 4;
      h = fnv(sn, snl, h);
      total++;
      ok += sig_verify(pk, pkl, sn, snl, m, 32) == 0;
      m[0] ^= 1;
      bad += sig_verify(pk, pkl, sn, snl, m, 32) == 0;
    }
  }
  printf("E2E %s: %d/%d honest signatures verify, %d altered messages accepted, digest %016llx\n",
         OCT_LABEL, ok, total, bad, (unsigned long long)h);
  return (ok == total && bad == 0) ? 0 : 1;
}
#endif

int main(int argc, char **argv) {
  if (argc >= 2 && !strcmp(argv[1], "unit")) return mode_unit();
#ifdef OCT_E2E
  if (argc >= 4 && !strcmp(argv[1], "e2e")) return mode_e2e(atoi(argv[2]), atoi(argv[3]));
#endif
  fprintf(stderr, "usage\n");
  return 2;
}
