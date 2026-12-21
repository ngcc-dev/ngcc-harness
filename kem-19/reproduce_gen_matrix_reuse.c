#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "symmetric.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

#ifndef XOF_BLOCKBYTES
#define XOF_BLOCKBYTES SHAKE128_RATE
#endif

#ifndef IMPL_LABEL
#define IMPL_LABEL "unknown"
#endif

static int mod257_pos(int16_t x) {
    int r = x % 257;
    if (r < 0) r += 257;
    return r;
}

static int modT_pos(int16_t x) {
    int r = x % LORE_T;
    if (r < 0) r += LORE_T;
    return r;
}

static void ref_fresh_matrix(poly_crt_vec a[LORE_K], const uint8_t *seed,
                             unsigned int *min_q_blocks, unsigned int *zero_rej_polys) {
    const unsigned int NBLOCKS = 5;
    uint8_t buf[5 * XOF_BLOCKBYTES];

    for (unsigned int i = 0; i < LORE_K; i++) {
        for (unsigned int j = 0; j < LORE_K; j++) {
            xof_state state;
            xof_absorb(&state, seed, (uint8_t)i, (uint8_t)j);
            xof_squeezeblocks(buf, NBLOCKS, &state);
            unsigned int qb = NBLOCKS;
            unsigned int ctr_q = rej_uniform_q(a[i].vec[j].q_poly.coeffs, LORE_N,
                                               buf, NBLOCKS * XOF_BLOCKBYTES);
            int had_rej = (ctr_q < (NBLOCKS * XOF_BLOCKBYTES) / 2);
            while (ctr_q < LORE_N) {
                xof_squeezeblocks(buf, 1, &state);
                qb++;
                unsigned int need = LORE_N - ctr_q;
                unsigned int got = rej_uniform_q(a[i].vec[j].q_poly.coeffs + ctr_q,
                                                 need, buf, XOF_BLOCKBYTES);
                if (need <= XOF_BLOCKBYTES / 2) {
                    /* check whether any of the first `need` 16-bit words was 0xFFFF */
                    for (unsigned int m = 0; m < need; m++) {
                        uint16_t v = (uint16_t)(buf[2 * m] | ((uint16_t)buf[2 * m + 1] << 8));
                        if (v == 0xFFFFu) had_rej = 1;
                    }
                } else if (got < XOF_BLOCKBYTES / 2) {
                    had_rej = 1;
                }
                ctr_q += got;
            }
            if (qb < *min_q_blocks) *min_q_blocks = qb;
            if (!had_rej) (*zero_rej_polys)++;

            /* Spec-compliant independent fresh XOF squeeze for t_poly */
            xof_squeezeblocks(buf, NBLOCKS, &state);
            unsigned int ctr_t = rej_uniform_t(a[i].vec[j].t_poly.coeffs, LORE_N,
                                               buf, NBLOCKS * XOF_BLOCKBYTES);
            while (ctr_t < LORE_N) {
                xof_squeezeblocks(buf, 1, &state);
                ctr_t += rej_uniform_t(a[i].vec[j].t_poly.coeffs + ctr_t,
                                       LORE_N - ctr_t, buf, XOF_BLOCKBYTES);
            }
        }
    }
}

static void model_stale_matrix(poly_crt_vec a[LORE_K], const uint8_t *seed,
                               int poly_zero_rej[LORE_K][LORE_K]) {
    const unsigned int NBLOCKS = 5;
    uint8_t buf[5 * XOF_BLOCKBYTES];

    for (unsigned int i = 0; i < LORE_K; i++) {
        for (unsigned int j = 0; j < LORE_K; j++) {
            xof_state state;
            xof_absorb(&state, seed, (uint8_t)i, (uint8_t)j);
            xof_squeezeblocks(buf, NBLOCKS, &state);
            unsigned int ctr_q = rej_uniform_q(a[i].vec[j].q_poly.coeffs, LORE_N,
                                               buf, NBLOCKS * XOF_BLOCKBYTES);
            int had_rej = (ctr_q < (NBLOCKS * XOF_BLOCKBYTES) / 2);
            while (ctr_q < LORE_N) {
                xof_squeezeblocks(buf, 1, &state);
                unsigned int need = LORE_N - ctr_q;
                unsigned int got = rej_uniform_q(a[i].vec[j].q_poly.coeffs + ctr_q,
                                                 need, buf, XOF_BLOCKBYTES);
                if (need <= XOF_BLOCKBYTES / 2) {
                    for (unsigned int m = 0; m < need; m++) {
                        uint16_t v = (uint16_t)(buf[2 * m] | ((uint16_t)buf[2 * m + 1] << 8));
                        if (v == 0xFFFFu) had_rej = 1;
                    }
                } else if (got < XOF_BLOCKBYTES / 2) {
                    had_rej = 1;
                }
                ctr_q += got;
            }
            poly_zero_rej[i][j] = !had_rej;

            /* Reuses buf[0..XOF_BLOCKBYTES-1] (last block) + stale buf[XOF_BLOCKBYTES..839] */
            unsigned int ctr_t = rej_uniform_t(a[i].vec[j].t_poly.coeffs, LORE_N,
                                               buf, NBLOCKS * XOF_BLOCKBYTES);
            while (ctr_t < LORE_N) {
                xof_squeezeblocks(buf, 1, &state);
                ctr_t += rej_uniform_t(a[i].vec[j].t_poly.coeffs + ctr_t,
                                       LORE_N - ctr_t, buf, XOF_BLOCKBYTES);
            }
        }
    }
}

static uint64_t hash_matrix(uint64_t h, const poly_crt_vec a[LORE_K]) {
    for (int i = 0; i < LORE_K; i++) {
        for (int j = 0; j < LORE_K; j++) {
            for (int k = 0; k < LORE_N; k++) {
                uint16_t qv = (uint16_t)a[i].vec[j].q_poly.coeffs[k];
                uint16_t tv = (uint16_t)a[i].vec[j].t_poly.coeffs[k];
                h ^= (qv & 0xFFu); h *= 1099511628211ULL;
                h ^= (qv >> 8);    h *= 1099511628211ULL;
                h ^= (tv & 0xFFu); h *= 1099511628211ULL;
                h ^= (tv >> 8);    h *= 1099511628211ULL;
            }
        }
    }
    return h;
}

static void tally_coupled(const poly_crt *p,
                          uint64_t delta_cnt[4],
                          uint64_t *det_tot, uint64_t *det_hit,
                          uint64_t *pairs_tot) {
    /* When q_poly had 0 rejections:
     * Head block: LORE_N - (last_block_start_q) words in buf[0..2*head_w-1]:
     *   N=512: last block starts at q index 504 -> head_w = 8  (t[0..15])
     *   N=768: last block starts at q index 756 -> head_w = 12 (t[0..23])
     * Stale tail: buf[168..LORE_N-1] -> (LORE_N - 168)/2 words paired with q[84..]
     *   N=512: tail_w = 172 (q[84..255], t[168..511])
     *   N=768: tail_w = 300 (q[84..383], t[168..767]) */
    const unsigned int blk_w = XOF_BLOCKBYTES / 2; /* 84 */
    const unsigned int head_w = LORE_N % blk_w;    /* 8 or 12 */
    const unsigned int head_q0 = LORE_N - head_w;  /* 504 or 756 */
    const unsigned int tail_w = (LORE_N - XOF_BLOCKBYTES) / 2; /* 172 or 300 */

    for (unsigned int m = 0; m < head_w; m++) {
        int qm = mod257_pos(p->q_poly.coeffs[head_q0 + m]);
        int tl = modT_pos(p->t_poly.coeffs[2 * m]);
        int th = modT_pos(p->t_poly.coeffs[2 * m + 1]);
        int d = ((tl - th) - qm) % LORE_T;
        if (d < 0) d += LORE_T;
        delta_cnt[d]++;
        (*pairs_tot)++;
        if (qm >= 127 && qm <= 129) {
            (*det_tot)++;
            if (d == 0) (*det_hit)++;
        }
    }
    for (unsigned int m = 0; m < tail_w; m++) {
        int qm = mod257_pos(p->q_poly.coeffs[blk_w + m]);
        int tl = modT_pos(p->t_poly.coeffs[XOF_BLOCKBYTES + 2 * m]);
        int th = modT_pos(p->t_poly.coeffs[XOF_BLOCKBYTES + 2 * m + 1]);
        int d = ((tl - th) - qm) % LORE_T;
        if (d < 0) d += LORE_T;
        delta_cnt[d]++;
        (*pairs_tot)++;
        if (qm >= 127 && qm <= 129) {
            (*det_tot)++;
            if (d == 0) (*det_hit)++;
        }
    }
}

static int distinguish_matrix(const poly_crt_vec a[LORE_K]) {
    /* Public distinguisher B1 (sees only A = (q_poly, t_poly), no seed):
     * Checks stale tail coupling (q[84 - shift + m] vs t[168 + 2m], t[168 + 2m + 1])
     * across shifts {0, 1, 2} to allow up to two 0xFFFF rejections before block 1.
     * At T=2: coupled pairs have 75.2% delta==0 vs 50% uniform -> threshold 62.5%.
     * At T=4: coupled pairs have 75.2% delta==0 (and 0% delta==2) vs 25% uniform -> threshold 50%. */
    const unsigned int blk_w = XOF_BLOCKBYTES / 2; /* 84 */
    const unsigned int tail_w = (LORE_N - XOF_BLOCKBYTES) / 2; /* 172 or 300 */
    uint64_t total_best = 0;
    uint64_t total_pairs = 0;

    for (int i = 0; i < LORE_K; i++) {
        for (int j = 0; j < LORE_K; j++) {
            const poly_crt *p = &a[i].vec[j];
            uint64_t best_d0 = 0;
            for (unsigned int sh = 0; sh <= 2; sh++) {
                uint64_t d0 = 0;
                for (unsigned int m = 0; m < tail_w; m++) {
                    int qm = mod257_pos(p->q_poly.coeffs[blk_w - sh + m]);
                    int tl = modT_pos(p->t_poly.coeffs[XOF_BLOCKBYTES + 2 * m]);
                    int th = modT_pos(p->t_poly.coeffs[XOF_BLOCKBYTES + 2 * m + 1]);
                    int d = ((tl - th) - qm) % LORE_T;
                    if (d < 0) d += LORE_T;
                    if (d == 0) d0++;
                }
                if (d0 > best_d0) best_d0 = d0;
            }
            total_best += best_d0;
            total_pairs += tail_w;
        }
    }
    if (LORE_T == 2) {
        return (total_best * 1000ULL > total_pairs * 625ULL) ? 1 : 0;
    } else {
        return (total_best * 1000ULL > total_pairs * 500ULL) ? 1 : 0;
    }
}

int main(int argc, char **argv) {
    int trials = (argc > 1) ? atoi(argv[1]) : 100;
    int q_eq_fresh = 0, t_eq_fresh = 0, t_eq_stale = 0;
    int dist_cand = 0, dist_fresh = 0;
    unsigned int min_q_blocks = 999999, zero_rej_polys = 0;
    uint64_t cand_delta[4] = {0, 0, 0, 0}, fresh_delta[4] = {0, 0, 0, 0};
    uint64_t cand_dtot = 0, cand_dhit = 0, cand_ptot = 0;
    uint64_t fresh_dtot = 0, fresh_dhit = 0, fresh_ptot = 0;
    uint64_t digest20 = 14695981039346656037ULL;

    for (int t = 0; t < trials; t++) {
        uint8_t seed[LORE_SYMBYTES];
        for (int k = 0; k < LORE_SYMBYTES; k++) {
            seed[k] = (uint8_t)((t * 53 + k * 17 + 11) & 0xFF);
        }
        poly_crt_vec a_cand[LORE_K], a_fresh[LORE_K], a_stale[LORE_K];
        int zr[LORE_K][LORE_K];
        memset(a_cand, 0, sizeof(a_cand));
        memset(a_fresh, 0, sizeof(a_fresh));
        memset(a_stale, 0, sizeof(a_stale));

        gen_matrix_ntt(a_cand, seed, 0);
        ref_fresh_matrix(a_fresh, seed, &min_q_blocks, &zero_rej_polys);
        model_stale_matrix(a_stale, seed, zr);

        if (t < 20) digest20 = hash_matrix(digest20, a_cand);

        int qf = 1, tf = 1, ts = 1;
        for (int i = 0; i < LORE_K; i++) {
            for (int j = 0; j < LORE_K; j++) {
                if (memcmp(a_cand[i].vec[j].q_poly.coeffs, a_fresh[i].vec[j].q_poly.coeffs,
                           LORE_N * sizeof(int16_t)) != 0) qf = 0;
                if (memcmp(a_cand[i].vec[j].t_poly.coeffs, a_fresh[i].vec[j].t_poly.coeffs,
                           LORE_N * sizeof(int16_t)) != 0) tf = 0;
                if (memcmp(a_cand[i].vec[j].t_poly.coeffs, a_stale[i].vec[j].t_poly.coeffs,
                           LORE_N * sizeof(int16_t)) != 0) ts = 0;
                if (zr[i][j]) {
                    tally_coupled(&a_cand[i].vec[j], cand_delta, &cand_dtot, &cand_dhit, &cand_ptot);
                    tally_coupled(&a_fresh[i].vec[j], fresh_delta, &fresh_dtot, &fresh_dhit, &fresh_ptot);
                }
            }
        }
        q_eq_fresh += qf;
        t_eq_fresh += tf;
        t_eq_stale += ts;
        dist_cand += distinguish_matrix(a_cand);
        dist_fresh += distinguish_matrix(a_fresh);
    }

    printf("TREE %s N=%d K=%d T=%d TRIALS=%d Q_BLKS_MIN=%u "
           "Q_EQ=%d T_FRESH=%d T_STALE=%d DIST_CAND=%d DIST_FRESH=%d "
           "PAIRS=%llu CAND_D0=%llu CAND_D1=%llu CAND_D2=%llu CAND_D3=%llu "
           "FRESH_D0=%llu FRESH_D2=%llu DET_HIT=%llu DET_TOT=%llu DIGEST20=%016llx\n",
           IMPL_LABEL, LORE_N, LORE_K, LORE_T, trials, min_q_blocks,
           q_eq_fresh, t_eq_fresh, t_eq_stale, dist_cand, dist_fresh,
           (unsigned long long)cand_ptot,
           (unsigned long long)cand_delta[0], (unsigned long long)cand_delta[1],
           (unsigned long long)cand_delta[2], (unsigned long long)cand_delta[3],
           (unsigned long long)fresh_delta[0], (unsigned long long)fresh_delta[2],
           (unsigned long long)cand_dhit, (unsigned long long)cand_dtot,
           (unsigned long long)digest20);

    return (q_eq_fresh == trials && t_eq_fresh == 0 && t_eq_stale == trials) ? 0 : 1;
}
