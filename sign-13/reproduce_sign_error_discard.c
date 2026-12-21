/* sign-13 (GreatWall): crypto_sign discards faest_sign()'s bool return value
 * and unconditionally returns 0; sig_sign then copies CRYPTO_BYTES of
 * uninitialized heap memory into sn and returns 0 instead of -3.
 *
 * Also checks:
 *   - honest sig_keygen keys never fail faest_pubkey (10/10), sign and verify;
 *   - zero_sk fails on 128/192/256 but is VALID on 512;
 *   - ~75% of arbitrary masked sk strings fail faest_compute_witness at every level;
 *   - optional OOM checks (when TEST_OOM=1) confirm sig_sign's malloc returns -4
 *     while faest_aligned_alloc failure terminates with SIGSEGV (faest_sign never
 *     returns false on OOM).
 */
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#ifdef TEST_OOM
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "SIG_AlgorithmInstance.h"
#include "api.h"
#include "faest.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

#ifndef GW_LABEL
#define GW_LABEL "GreatWall"
#endif

#ifdef TEST_OOM
extern void *__real_malloc(size_t sz);
extern int __real_posix_memalign(void **memptr, size_t alignment, size_t size);
static int fail_malloc_n = 0;
static int fail_pmem_n = 0;

void *__wrap_malloc(size_t sz) {
  if (fail_malloc_n > 0 && --fail_malloc_n == 0) return NULL;
  return __real_malloc(sz);
}

int __wrap_posix_memalign(void **memptr, size_t alignment, size_t size) {
  if (fail_pmem_n > 0 && --fail_pmem_n == 0) {
    *memptr = NULL;
    return 12;
  }
  return __real_posix_memalign(memptr, alignment, size);
}
#endif

static void fill_volatile(uint8_t *p, size_t n, uint8_t v) {
  volatile uint8_t *vp = p;
  for (size_t i = 0; i < n; ++i) vp[i] = v;
}

int main(void) {
  unsigned char seed[48];
  for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (unsigned char)(0x41 + i);
  if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) {
    fprintf(stderr, "init_random_number failed\n");
    return 2;
  }

  /* 1. Check zero_sk validity */
  uint8_t zero_sk[CRYPTO_SECRETKEYBYTES];
  memset(zero_sk, 0, sizeof(zero_sk));
  uint8_t pk_tmp[CRYPTO_PUBLICKEYBYTES];
  bool zero_valid = faest_pubkey(pk_tmp, zero_sk);

  /* 2. Sample 100 arbitrary properly-masked sk strings and record a failing one */
#if SECURITY_PARAM == 128 || SECURITY_PARAM == 512
  const uint8_t top_mask = 0x01;
#elif SECURITY_PARAM == 192
  const uint8_t top_mask = 0x1F;
#elif SECURITY_PARAM == 256
  const uint8_t top_mask = 0x7F;
#endif
  int rand_trials = 100, rand_fail = 0;
  uint8_t bad_sk[CRYPTO_SECRETKEYBYTES];
  bool have_bad = false;
  for (int t = 0; t < rand_trials; ++t) {
    uint8_t cand[CRYPTO_SECRETKEYBYTES];
    get_random_number(&drng_algorithm, cand, 8ULL * sizeof(cand));
    cand[GREATWALL_FIELD_BYTES - 1] &= top_mask;
    cand[GREATWALL_SECRET_KEY_BYTES - 1] &= top_mask;
    if (!faest_pubkey(pk_tmp, cand)) {
      rand_fail++;
      if (!have_bad) {
        memcpy(bad_sk, cand, sizeof(bad_sk));
        have_bad = true;
      }
    }
  }
  if (!have_bad) return 3;

  /* 3. Honest keygen control: 10 honest keys never fail faest_pubkey */
  int honest_fail = 0;
  uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
  unsigned long long pklen = CRYPTO_PUBLICKEYBYTES, sklen = CRYPTO_SECRETKEYBYTES;
  for (int t = 0; t < 10; ++t) {
    pklen = CRYPTO_PUBLICKEYBYTES;
    sklen = CRYPTO_SECRETKEYBYTES;
    if (sig_keygen(pk, &pklen, sk, &sklen) != 0) return 4;
    if (!faest_pubkey(pk_tmp, sk)) honest_fail++;
  }

  uint8_t msg[16] = "GreatWallTest123";
  uint8_t *sn_ok = calloc(1, CRYPTO_BYTES);
  unsigned long long sn_ok_len = CRYPTO_BYTES;
  int rc_sign_ok = sig_sign(sk, sklen, msg, sizeof(msg), sn_ok, &sn_ok_len);
  int rc_ver_ok = sig_verify(pk, pklen, sn_ok, sn_ok_len, msg, sizeof(msg));

  /* 4. Failing sk: test crypto_sign with 0xAA sentinel */
  const uint8_t *test_sk = zero_valid ? bad_sk : zero_sk;
  uint8_t *sm = malloc(sizeof(msg) + CRYPTO_BYTES);
  memset(sm, 0xAA, sizeof(msg) + CRYPTO_BYTES);
  unsigned long long smlen = 0;
  int rc_cs = crypto_sign(sm, &smlen, msg, sizeof(msg), test_sk);
  size_t aa_untouched = 0;
  for (size_t i = 0; i < CRYPTO_BYTES; ++i) {
    if (sm[sizeof(msg) + i] == 0xAA) aa_untouched++;
  }

  /* 5. Failing sk: test sig_sign after spraying a recycled same-size heap chunk */
  uint8_t *sn_bad = malloc(CRYPTO_BYTES);
  uint8_t *spray = malloc(sizeof(msg) + CRYPTO_BYTES);
  uint8_t *barrier = malloc(64);
  fill_volatile(spray, sizeof(msg) + CRYPTO_BYTES, 0xCC);
  memset(sn_bad, 0x55, CRYPTO_BYTES);
  free(spray);

  unsigned long long sn_bad_len = 0;
  int rc_ss = sig_sign((unsigned char *)test_sk, CRYPTO_SECRETKEYBYTES,
                       msg, sizeof(msg), sn_bad, &sn_bad_len);
  size_t cc_copied = 0;
  for (size_t i = 0; i < CRYPTO_BYTES; ++i) {
    if (sn_bad[i] == 0xCC) cc_copied++;
  }
  int rc_ver_bad = (rc_ss == 0) ? sig_verify(pk, pklen, sn_bad, sn_bad_len, msg, sizeof(msg)) : -99;

  printf("RESULT %s zero_sk_valid=%d rand_fail=%d/%d honest_fail=%d/10 "
         "honest_sign=%d honest_ver=%d "
         "cs_rc=%d cs_smlen=%llu cs_aa=%zu/%d "
         "ss_rc=%d ss_snlen=%llu ss_cc=%zu/%d ss_ver=%d\n",
         GW_LABEL, (int)zero_valid, rand_fail, rand_trials, honest_fail,
         rc_sign_ok, rc_ver_ok,
         rc_cs, smlen, aa_untouched, CRYPTO_BYTES,
         rc_ss, sn_bad_len, cc_copied, CRYPTO_BYTES, rc_ver_bad);

#ifdef TEST_OOM
  fail_malloc_n = 1;
  int rc_oom_sig = sig_sign(sk, sklen, msg, sizeof(msg), sn_bad, &sn_bad_len);
  fail_malloc_n = 0;

  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    fail_pmem_n = 1;
    sig_sign(sk, sklen, msg, sizeof(msg), sn_bad, &sn_bad_len);
    _exit(0);
  }
  int status = 0;
  waitpid(pid, &status, 0);
  printf("OOM %s sig_sign_malloc_rc=%d faest_alloc_signaled=%d faest_alloc_sig=%d\n",
         GW_LABEL, rc_oom_sig, WIFSIGNALED(status),
         WIFSIGNALED(status) ? WTERMSIG(status) : 0);
#endif

  free(barrier);
  free(sn_bad);
  free(sm);
  free(sn_ok);
  return 0;
}
