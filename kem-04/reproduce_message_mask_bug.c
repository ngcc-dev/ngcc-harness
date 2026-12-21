/* kem-04 (BAG-Piglet): message_random2 indexes o[PARAM_K - 1] instead of
 * o[CPAPKE_PT_SIZE - 1] and applies &= 0x07, zeroing 5 bits of every
 * encapsulated plaintext (bits 19..23 of m_0 at 128; bits 27..31 at 256/384/512).
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "parameters.h"
#include "drng.h"
#include "auxfunc.h"
#include "ffi_field.h"
#include "ffi_vec.h"
#include "bag_piglet.h"
#include "ccakem.h"

DRNG_ctx drng_algorithm;

#ifndef PIGLET_LABEL
#define PIGLET_LABEL "bag_piglet"
#endif

int main(void) {
  uint8_t seed[48];
  for (int i = 0; i < 48; ++i) {
    seed[i] = (uint8_t)(0x37 + 3 * i);
  }
  if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) {
    fprintf(stderr, "init_random_number failed\n");
    return 2;
  }
  ffi_field_init();

  const int direct_trials = 256;
  const int pt_bits = PARAM_M * PARAM_K;
  const int tail_used = pt_bits % 8;
  const uint8_t tail_pad_mask = tail_used ? (uint8_t)(~((1U << tail_used) - 1U)) : 0;

  uint8_t or_mask[CPAPKE_PT_SIZE];
  memset(or_mask, 0, sizeof(or_mask));
  int target_hi_nz = 0;
  int prev_hi_nz = 0;
  int next_hi_nz = 0;
  int tail_pad_nz = 0;

  for (int t = 0; t < direct_trials; ++t) {
    uint8_t msg[CPAPKE_PT_SIZE];
    memset(msg, 0xFF, sizeof(msg));
    message_random2(msg, PARAM_K);

    for (int i = 0; i < CPAPKE_PT_SIZE; ++i) {
      or_mask[i] |= msg[i];
    }
    if (msg[PARAM_K - 1] & 0xF8) target_hi_nz++;
    if (msg[PARAM_K - 2] & 0xF8) prev_hi_nz++;
    if (msg[PARAM_K] & 0xF8) next_hi_nz++;
    if (msg[CPAPKE_PT_SIZE - 1] & tail_pad_mask) tail_pad_nz++;
  }

  int active_seen = 0;
  for (int b = 0; b < pt_bits; ++b) {
    if ((or_mask[b / 8] >> (b % 8)) & 1) active_seen++;
  }
  int zero_hi5 = 0;
  for (int bit = 3; bit < 8; ++bit) {
    if (((or_mask[PARAM_K - 1] >> bit) & 1) == 0) zero_hi5++;
  }

  /* End-to-end KEM encapsulation, decapsulation, and PKE decryption check */
  uint8_t pk[CCAKEM_PK_SIZE], sk[CCAKEM_SK_SIZE];
  unsigned long long pklen = kem_get_pk_len_bytes();
  unsigned long long sklen = kem_get_sk_len_bytes();
  if (kem_keygen(pk, &pklen, sk, &sklen) != 0) {
    fprintf(stderr, "kem_keygen failed\n");
    return 3;
  }

  uint8_t sk_dom[CCAKEM_SK_SIZE + 1];
  uint8_t expanded[SEEDEXPANDER_SEED_BYTES + PARAMS_PREKEY_SIZE];
  uint8_t pke_pk[CCAPKE_PK_SIZE], pke_sk[CPAPKE_SK_SIZE];
  memcpy(sk_dom, sk, CCAKEM_SK_SIZE);
  sk_dom[CCAKEM_SK_SIZE] = 0x01; /* KEM_KEYGEN_DOMAIN */
  pseudoXOF(8ULL * sizeof(expanded), sk_dom, 8ULL * sizeof(sk_dom), expanded);
  bag_piglet_pke_keygen(pke_pk, pke_sk, expanded);

  const int e2e_trials = 16;
  int e2e_dec_ok = 0;
  int e2e_target_hi_nz = 0;
  int e2e_prev_hi_nz = 0;

  for (int t = 0; t < e2e_trials; ++t) {
    uint8_t ct[CCAKEM_CT_SIZE], ss1[CCAKEM_KEY_SIZE], ss2[CCAKEM_KEY_SIZE];
    uint8_t pt[CPAPKE_PT_SIZE];
    unsigned long long ctlen = kem_get_ct_len_bytes();
    unsigned long long ss1len = kem_get_ss_len_bytes();
    unsigned long long ss2len = kem_get_ss_len_bytes();

    if (kem_enc(pk, pklen, ss1, &ss1len, ct, &ctlen) != 0) return 4;
    if (kem_dec(sk, sklen, ct, ctlen, ss2, &ss2len) != 0) return 5;
    if (memcmp(ss1, ss2, CCAKEM_KEY_SIZE) == 0) e2e_dec_ok++;

    bag_piglet_pke_decrypt(pt, ct, pke_sk);
    if (pt[PARAM_K - 1] & 0xF8) e2e_target_hi_nz++;
    if (pt[PARAM_K - 2] & 0xF8) e2e_prev_hi_nz++;
  }

  printf("RESULT %s M=%d K=%d pt_bits=%d pt_bytes=%d target_byte=%d "
         "direct_nz=%d/%d prev_nz=%d/%d next_nz=%d/%d tail_pad_nz=%d/%d "
         "active_seen=%d/%d zero_hi5=%d "
         "e2e_dec_ok=%d/%d e2e_nz=%d/%d e2e_prev_nz=%d/%d\n",
         PIGLET_LABEL, PARAM_M, PARAM_K, pt_bits, CPAPKE_PT_SIZE, PARAM_K - 1,
         target_hi_nz, direct_trials, prev_hi_nz, direct_trials,
         next_hi_nz, direct_trials, tail_pad_nz, direct_trials,
         active_seen, pt_bits, zero_hi5,
         e2e_dec_ok, e2e_trials, e2e_target_hi_nz, e2e_trials,
         e2e_prev_hi_nz, e2e_trials);
  return 0;
}
