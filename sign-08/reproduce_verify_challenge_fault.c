/* sign-08-11 (verification path): crypto_sign_verify recomputes c1 = poly_challenge(Pack(w1), mu)
 * (sign.c:341). poly_challenge absorbs highbits || mu with sm3_xof_absorb_twice (reference poly.c:872,
 * AVX2 poly.c:1224 through xof256_absorbe_twice, NEON poly.c:984), which copies both inputs into
 * DARTS's own malloc(in1len + in2len) and, if that fails, zeroes the state and returns nothing
 * (symmetric.c:19-23). The squeeze then expands the all-zero seed, so c1 is one public constant c*.
 *
 * Forger: computes c* once (poly_challenge under the same failure, independent of its inputs), takes
 * any decodable signature it made under its OWN key pair and overwrites the challenge bitmap with c*.
 * Linked with -Wl,--wrap=malloc; while armed, the first allocation of
 * POLYVECK_HIGHBITS_PACKEDBYTES + CRHBYTES bytes fails. Exit 0 iff every check holds. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "sign.h"
#include "packing.h"
#include "poly.h"
#include "polyvec.h"
#include "drng.h"

extern DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static int armed, fired, nsize;
static long call_no, fired_at;
static size_t fail_size;
void *__wrap_malloc(size_t n)
{
    if (armed) {
        long i = call_no++;
        if (n == fail_size) nsize++;
        if (armed == 2 && !fired && n == fail_size) { fired = 1; fired_at = i; return NULL; }
    }
    return __real_malloc(n);
}
static void arm(int mode) { armed = mode; fired = 0; call_no = 0; nsize = 0; fired_at = -1; }

static void seed_drbg(int tag)
{
    uint8_t s[48];
    for (int i = 0; i < 48; i++) s[i] = (uint8_t)(29 * tag + 3 * i + 1);
    init_random_number(&drng_algorithm, s, 48);
}

static int vfy(const uint8_t *sig, const uint8_t *m, size_t ml, const uint8_t *pk, int fault)
{
    arm(fault ? 2 : 1);
    int r = crypto_sign_verify(sig, CRYPTO_SIGNATUREBYTES, m, ml, pk);
    armed = 0;
    if (fault && !fired) return 99;
    return r;
}

int main(void)
{
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    static uint8_t pk2[CRYPTO_PUBLICKEYBYTES], sk2[CRYPTO_SECRETKEYBYTES];
    static uint8_t forged[CRYPTO_SIGNATUREBYTES], honest[CRYPTO_SIGNATUREBYTES], moved[CRYPTO_SIGNATUREBYTES];
    static uint8_t hb[POLYVECK_HIGHBITS_PACKEDBYTES], mu[CRHBYTES];
    uint8_t m0[16], m1[] = "pay 1000 to Mallory", m2[] = "a second, unrelated message";
    poly cs, cs2, c;
    polyvecl a, b;
    polyveck hh;
    size_t sl;
    int w = 0, same, up, ok;

    fail_size = POLYVECK_HIGHBITS_PACKEDBYTES + CRHBYTES;
    seed_drbg(1); if (crypto_sign_keypair(pk, sk)) return 2;      /* victim */
    seed_drbg(2); if (crypto_sign_keypair(pk2, sk2)) return 2;    /* forger's own key pair */

    /* c* from public data: poly_challenge under the failure, for two different inputs */
    memset(hb, 0, sizeof hb); memset(mu, 0, sizeof mu);
    arm(2); poly_challenge(&cs, hb, mu); armed = 0;
    memset(hb, 0x3c, sizeof hb); memset(mu, 0xc3, sizeof mu);
    arm(2); poly_challenge(&cs2, hb, mu); armed = 0;
    for (int i = 0; i < N; i++) w += cs.coeffs[i] != 0;
    same = !memcmp(&cs, &cs2, sizeof cs);

    /* forged signature: the forger's own signature on m0, with the challenge bitmap set to c* */
    memset(m0, 0x77, sizeof m0);
    seed_drbg(3); if (crypto_sign_signature(forged, &sl, m0, sizeof m0, sk2)) return 2;
    memset(forged, 0, POLY_C_PACKEDBYTES);
    for (int i = 0; i < N; i++) forged[i / 8] |= (uint8_t)(cs.coeffs[i] << (i % 8));
    up = unpack_sig(&c, &a, &b, &hh, forged);

    int r_ctrl = vfy(forged, m1, sizeof m1, pk, 0);
    int n_ctrl = nsize;                                  /* allocations of fail_size in one verification */
    int r1 = vfy(forged, m1, sizeof m1, pk, 1);
    long at1 = fired_at;
    int r2 = vfy(forged, m2, sizeof m2, pk, 1);
    int r3 = vfy(forged, m1, sizeof m1, pk2, 1);         /* any public key */
    seed_drbg(4); if (crypto_sign_signature(honest, &sl, m1, sizeof m1, sk)) return 2;
    int r_hon = vfy(honest, m1, sizeof m1, pk, 0);
    int r_hon_f = vfy(honest, m1, sizeof m1, pk, 1);
    memcpy(moved, forged, sizeof moved);                 /* c* with one coefficient moved */
    { int i0 = -1, j0 = -1;
      for (int i = 0; i < N && (i0 < 0 || j0 < 0); i++) { if (cs.coeffs[i] && i0 < 0) i0 = i; if (!cs.coeffs[i] && j0 < 0) j0 = i; }
      moved[i0 / 8] ^= (uint8_t)(1u << (i0 % 8)); moved[j0 / 8] ^= (uint8_t)(1u << (j0 % 8)); }
    int r_mv = vfy(moved, m1, sizeof m1, pk, 1);

    printf("%s: c* weight %d (TAU %d), input-independent %s; %d allocation of %zu bytes per verification, failed as #%ld\n",
           DARTS_NAME, w, TAU, same ? "yes" : "NO", n_ctrl, fail_size, at1);
    printf("  forged (own-key signature + c*): unpack=%d verify: no fault %d, fault msg1 %d, fault msg2 %d, fault other pk %d\n",
           up, r_ctrl, r1, r2, r3);
    printf("  controls: honest %d, honest under fault %d, c* with one coefficient moved under fault %d\n", r_hon, r_hon_f, r_mv);
    ok = same && w == TAU && n_ctrl == 1 && up == 0 && r_ctrl != 0 && r1 == 0 && r2 == 0 && r3 == 0 &&
         r_hon == 0 && r_hon_f != 0 && r_mv != 0;
    printf("  RESULT=%s\n", ok ? "OK" : "MISMATCH");
    return ok ? 0 : 1;
}
