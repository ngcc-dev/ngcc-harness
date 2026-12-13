/* kem-40-10: yy_encrypt discards the status of init_random_number(&drng, seed, ...) (kem.c:111).
 * SM3_DRNG_Instantiate clears the context and then allocates its 55-byte seed buffer; if that fails
 * it returns an error with V = C = 0 (drng.c:243-248). blindmessage, s and e then come from the
 * all-zero state, which is the same for every message, key and caller, and kem_enc returns 0.
 *
 * Built with kem.c included (the attacker reuses the scheme's sampler, NTT multiply, encoder and
 * pseudohash, not yy_encrypt) and -Wl,--wrap=malloc,--wrap=init_random_number. While `armed`, the
 * init_random_number wrapper makes the next 55-byte allocation (that call's seed buffer) fail once.
 *
 * Attacker: computes the mask H(blindmessage0 || 44) once from an all-zero DRNG_ctx and no key;
 * per ciphertext, msg = tail XOR mask (ciphertext only); re-encrypts msg under the zero state with h
 * from pk and compares the whole ciphertext; then K = H1024(msg || H512(pk) || 42)[:YY_SEC/8] and
 * ss = H512(K || ct || 43), as yy_encapsulate_API computes them (kem.c:158-170). */
#include "kem.c"
#include <stdlib.h>
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_init_random_number(DRNG_ctx *, const unsigned char *, unsigned long long);
static int armed, fail_next, faults, init_calls;

void *__wrap_malloc(size_t n)
{
    if (fail_next && n == SEEDLEN) {
        fail_next = 0;
        faults++;
        return NULL;
    }
    return __real_malloc(n);
}

int __wrap_init_random_number(DRNG_ctx *d, const unsigned char *s, unsigned long long l)
{
    int r;
    init_calls++;
    if (armed) { fail_next = 1; armed = 0; }
    r = __real_init_random_number(d, s, l);
    fail_next = 0;
    return r;
}

/* yy_encrypt (kem.c:104-133) with the DRNG as SM3_DRNG_Instantiate leaves it on failure. */
static void zero_state_encrypt(uint8_t *ct, const uint8_t message[YY_SEC / 8], const uint16_t h[YUANYANG_D])
{
    uint16_t output[YUANYANG_D + YY_SEC / 16];
    int16_t s[YUANYANG_D], e[YUANYANG_D];
    uint64_t blindmessage[YY_SEC / 64 + 1];
    uint8_t hashoutput[512 / 8];
    DRNG_ctx drng;
    prng rng;
    int sc = SCALETAB[YUANYANG_LOGD - 9], q = YUANYANG_Q, k;
    unsigned int half = YUANYANG_D / 2;

    memset(&drng, 0, sizeof drng);
    prng_init(&rng, drng_randombytes, &drng);
    for (unsigned int i = 0; i < YY_SEC / 64; i++) blindmessage[i] = 0;
    get_random_number(&drng, (unsigned char *)blindmessage, YY_SEC);
    ring_samp(s, e, &rng);
    yuanyang_mul_mod_xn_plus_1_ntt_big(output, h, s);
    for (unsigned int i = 0; i < YUANYANG_D; i++) {
        int t = i & (half / 2) ? 0 : ((blindmessage[(i % half) / 64] >> (i % 64)) & 1) * (q / 2 + 1) * (1 - (i >= half) * 2);
        t += output[i];
        output[i] = ((t % q + q + sc / 2 + 1 - sc % 2) % q) / sc;
    }
    ((uint8_t *)blindmessage)[YY_SEC / 8] = 44;
    pseudohash(512, (unsigned char *)blindmessage, YY_SEC + 8, hashoutput);
    for (unsigned int i = 0; i < YY_SEC / 8; i++) ((uint8_t *)(output + YUANYANG_D))[i] = message[i] ^ hashoutput[i];
    yuanyang_encode_uniform(output, YUANYANG_D, (YUANYANG_Q - 1) / SCALETAB[YUANYANG_LOGD - 9] + 2, ENCODETAB[YUANYANG_LOGD - 9], ct);
    k = yy_get_ciphertext_bytes() - YY_SEC / 8;
    memcpy(ct + k, output + YUANYANG_D, YY_SEC / 8);
}

static uint8_t MASK[YY_SEC / 8];

static void compute_mask(void)          /* key-independent: h affects only the polynomial part */
{
    static uint8_t ct[4096];
    uint8_t zero[YY_SEC / 8] = {0};
    static uint16_t h[YUANYANG_D];
    zero_state_encrypt(ct, zero, h);
    memcpy(MASK, ct + yy_get_ciphertext_bytes() - YY_SEC / 8, YY_SEC / 8);
}

static int attack(unsigned char *ss_out, const unsigned char *pk, unsigned long long pkl,
                  const unsigned char *ct, unsigned long long ctl)
{
    static uint8_t buf[4096], ct1[4096];
    static uint16_t h[YUANYANG_D];
    uint8_t msg[YY_SEC / 8];
    for (unsigned i = 0; i < YY_SEC / 8; i++) msg[i] = ct[ctl - YY_SEC / 8 + i] ^ MASK[i];   /* ct only */
    yuanyang_decode_uniform(h, YUANYANG_D, YUANYANG_Q, 4, (unsigned char *)pk);
    zero_state_encrypt(ct1, msg, h);
    if (memcmp(ct1, ct, ctl) != 0) return 0;                    /* coins were not the zero-state ones */
    memcpy(buf, msg, YY_SEC / 8);
    pseudohash(512, pk, pkl * 8, buf + YY_SEC / 8);
    buf[2 * YY_SEC / 8] = 42;
    pseudohash(1024, buf, 2 * YY_SEC + 8, buf);                  /* K || seed */
    memcpy(buf + YY_SEC / 8, ct, ctl);
    buf[YY_SEC / 8 + ctl] = 43;
    pseudohash(512, buf, YY_SEC + ctl * 8 + 8, buf);
    memcpy(ss_out, buf, YY_SEC / 8);
    return 1;
}

int main(void)
{
    unsigned char seed[48];
    unsigned long long pkl0 = kem_get_pk_len_bytes(), skl0 = kem_get_sk_len_bytes();
    unsigned long long ssl = kem_get_ss_len_bytes(), ctl0 = kem_get_ct_len_bytes();
    unsigned char *pk = malloc(pkl0), *sk = malloc(skl0), *ct = malloc(ctl0);
    unsigned char *ss = malloc(ssl), *ss_dec = malloc(ssl), *ss_att = malloc(ssl);
    int bad = 0;

    memset(seed, 7, sizeof seed);
    __real_init_random_number(&drng_algorithm, seed, 48);
    compute_mask();

    for (int key = 0; key < 2; key++) {
        unsigned long long pkl = pkl0, skl = skl0;
        if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 2;
        for (int run = 0; run < 4; run++) {
            int faulted = run & 1;
            unsigned long long ctl = ctl0;
            memset(ss, 0xEE, ssl);
            faults = 0; init_calls = 0; armed = faulted;
            int rc = kem_enc(pk, pkl, ss, &ssl, ct, &ctl);
            int enc_inits = init_calls;
            armed = 0;
            int ok = attack(ss_att, pk, pkl, ct, ctl);
            int match = ok && !memcmp(ss, ss_att, ssl);
            int rd = kem_dec(sk, skl, ct, ctl, ss_dec, &ssl);
            int agree = !memcmp(ss, ss_dec, ssl);
            printf("key%d %s: enc_drbg_inits=%d alloc_faults=%d rc=%d attacker_ok=%d attacker_ss_matches=%d dec_rc=%d dec_agrees=%d\n",
                   key, faulted ? "faulted" : "control", enc_inits, faults, rc, ok, match, rd, agree);
            if (enc_inits != 1) bad = 1;
            if (faulted ? !(faults == 1 && rc == 0 && ok && match && !agree)
                        : !(faults == 0 && rc == 0 && !ok && agree)) bad = 1;
        }
    }
    printf("mask_prefix=");
    for (int i = 0; i < 8; i++) printf("%02x", MASK[i]);
    printf(" RESULT=%s\n", bad ? "MISMATCH" : "OK");
    return bad;
}
