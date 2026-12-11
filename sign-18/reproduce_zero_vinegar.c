/* sign-18: one failed allocation in shake_do_squeeze (symmetric_iccs.c:25) while the
 * signer refills the "sign-known" stream of zone Z (attempt 0, block 0).
 * Link with -Wl,--wrap=malloc -Wl,--wrap=shake_squeeze. The shake_squeeze wrapper recognises the
 * stream by the label absorbed by derive_bytes and fails the next malloc, which is the helper's own
 * malloc(need) (symmetric_iccs.c:25). Detection uses pk and the signature only; the secret partition
 * rho from our own key is used only to score the result. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "drng.h"
#include "symmetric.h"
#include "SIG_AlgorithmInstance.h"
#include "origami.h"
#include "origami_gf.h"

#ifndef NCTL
#define NCTL 40
#endif

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
void __real_shake_squeeze(uint8_t *, size_t, shake_t *);
static int fail_next = 0, failed = 0, target_zone = -1, hit = 0, zero_out = 0;

void *__wrap_malloc(size_t n) {
    if (fail_next) { fail_next = 0; failed++; return NULL; }
    return __real_malloc(n);
}
static uint32_t le32(const uint8_t *p) { return p[0] | p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
void __wrap_shake_squeeze(uint8_t *out, size_t outlen, shake_t *st) {
    const uint8_t *b = (const uint8_t *)&st->state[2];
    size_t len = (size_t)st->state[0];
    int mine = 0;
    /* derive_bytes absorbs: sk_seed || label || le32 zone || le32 attempt || le32 0 || le32 block || extra */
    if (target_zone >= 0 && !hit && len >= SEED_LENGTH_PRIVATE + 10 + 16 &&
        !memcmp(b + SEED_LENGTH_PRIVATE, "sign-known", 10)) {
        const uint8_t *q = b + SEED_LENGTH_PRIVATE + 10;
        if ((int)le32(q) == target_zone && le32(q + 4) == 0 && le32(q + 12) == 0) mine = 1;
    }
    if (mine) { hit = 1; fail_next = 1; }
    __real_shake_squeeze(out, outlen, st);
    fail_next = 0;
    if (mine) { size_t nz = 0; for (size_t i = 0; i < outlen; i++) nz += out[i] != 0; zero_out = nz == 0; }
}

static void seed(unsigned v) { unsigned char s[48]; for (int i = 0; i < 48; i++) s[i] = (unsigned char)(v * 197 + i * 13 + 5); init_random_number(&drng_algorithm, s, 48); }

int main(void) {
    static zone_info_t zs[ORIGAMI_TOTAL_ZONES];
    static ph_expanded_PK pkx;
    static ph_expanded_SK skx;
    unsigned long long PK = sig_get_pk_len_bytes(), SK = sig_get_sk_len_bytes(), SN = sig_get_sn_len_bytes(), l1, l2;
    unsigned char *pk = malloc(PK), *sk = malloc(SK), *sn = malloc(SN), *ref = malloc(SN);
    unsigned char msg[40] = "zero-vinegar check, sign-18 extension..";
    static gf_t sig[ORIGAMI_N], sy[ORIGAMI_N];
    int status = 0;

    origami_init_zones(zs);
    seed(3);
    if (sig_keygen(pk, &l1, sk, &l2)) { puts("keygen failed"); return 2; }
    if (ORIGAMI_NAMESPACE(pk_expand)(&pkx, pk)) return 2;   /* public: Pi_pub from pk_seed */
    if (ORIGAMI_NAMESPACE(sk_expand)(&skx, sk)) return 2;   /* ground truth only */

    /* N1: unfaulted signature with the same DRBG state as the faulted runs */
    seed(11); int rc = sig_sign(sk, SK, msg, 40, ref, &l1);
    int vr = sig_verify(pk, PK, ref, SN, msg, 40);
    printf("Origami-%d control: unfaulted sign rc=%d verify=%d\n", ORIGAMI_SECURITY_BITS, rc, vr);
    if (rc || vr) status = 1;

    /* N2: 200 unfaulted signatures: count zones whose vinegar block is all zero */
    int zv = 0, emitted = 0, ok = 0;
    for (int t = 0; t < NCTL; t++) {
        unsigned char m2[40]; memcpy(m2, msg, 40); m2[0] = (unsigned char)t; m2[1] = (unsigned char)(t >> 8);
        seed(1000 + t);
        if (sig_sign(sk, SK, m2, 40, sn, &l1)) continue;
        emitted++; ok += sig_verify(pk, PK, sn, SN, m2, 40) == 0;
        expand_gf(sig, sn, ORIGAMI_N);
        for (int i = 0; i < ORIGAMI_N; i++) sy[pkx.public_to_secret[i]] = sig[i];
        for (int z = 0; z < ORIGAMI_TOTAL_ZONES; z++) if (zs[z].flat_v) {
            int allz = 1; for (int i = 0; i < zs[z].flat_v; i++) if (sy[zs[z].n_offset + i]) allz = 0;
            zv += allz;
        }
    }
    printf("control: %d unfaulted signs, %d emitted, %d verify, zero-vinegar zone events %d\n", NCTL, emitted, ok, zv);
    if (ok != emitted || zv) status = 1;

    int leaks = 0;
    for (int z = 0; z < ORIGAMI_TOTAL_ZONES; z++) {
        if (!zs[z].flat_v || !zs[z].a) continue;
        target_zone = z; hit = 0; failed = 0; zero_out = 0;
        seed(11); rc = sig_sign(sk, SK, msg, 40, sn, &l1); target_zone = -1;
        int v = rc ? -9 : sig_verify(pk, PK, sn, SN, msg, 40);
        int vbad = rc ? -9 : sig_verify(pk, PK, sn, SN, (unsigned char *)"another message", 15);
        printf("zone %d (flat_v=%d, a=%d, flat_o=%d): helper malloc failed=%d stream all-zero=%d sig_sign rc=%d verify=%d other-msg verify=%d",
               z, zs[z].flat_v, zs[z].a, zs[z].flat_o, failed, zero_out, rc, v, vbad);
        if (rc) { printf("\n"); continue; }
        expand_gf(sig, sn, ORIGAMI_N);
        for (int i = 0; i < ORIGAMI_N; i++) sy[pkx.public_to_secret[i]] = sig[i];
        int allz = 1; for (int i = 0; i < zs[z].flat_v; i++) if (sy[zs[z].n_offset + i]) allz = 0;
        int ob = zs[z].n_offset + zs[z].flat_v, c01 = 0, c1 = 0, truth = 0, first_is_one = 0, sampled_in_c01 = 0;
        for (int i = 0; i < zs[z].flat_o; i++) { c01 += sy[ob + i] <= 1; c1 += sy[ob + i] == 1; }
        for (int i = 0; i < zs[z].a; i++) {
            int val = sy[ob + skx.rho[z][i]];
            truth += val == (i == 0 ? 1 : 0);
            sampled_in_c01 += val <= 1;
        }
        first_is_one = sy[ob + skx.rho[z][0]] == 1;
        printf(" zero-vinegar=%d\n   public view: %d of %d oil positions read 0 or 1, %d read 1; truth: %d/%d sampled positions hold (1,0,..,0), rho[0] reads 1: %d\n",
               allz, c01, zs[z].flat_o, c1, truth, zs[z].a, first_is_one);
        if (v == 0 && vbad != 0 && allz && truth == zs[z].a && sampled_in_c01 == zs[z].a) leaks++;
    }
    printf("RESULT: %d zone(s) gave rc=0, an accepted signature with zero vinegar and the (1,0,..,0) pattern on all sampled positions\n", leaks);
    return status ? 1 : (leaks ? 0 : 3);
}
