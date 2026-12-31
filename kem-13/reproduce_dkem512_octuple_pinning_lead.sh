#!/usr/bin/env sh
# Standalone reproducibility witness for kem-13-8 (Medium / Lead / Implementation):
# DKEM-512 16-bit odd-slot decapsulation accumulator wrap octuple pinning.
# Verifies:
#   1. Source audit across Reference and Optimized DKEM-512 (+ Additional 32-bit control).
#   2. Genuine Reference kem_keygen keypair: unpacked sA (2,048 NTT coefficients in [0, 7680])
#      inverts 100% to [-3, 3] CBD(3); uninjected natural 8-coefficient odd-slot wrap
#      |S_m| >= 32,768 in the CPA accumulator; an honest FO control passes, while the
#      end-to-end FO mismatch is inherited from kem-13-7 and is not rerun here;
#      floating discrete-convolution wrap estimate 2^-73.73 per odd slot / 2^-65.73 per call.
#   3. Strictly blinded (a8-free) arc-consistency + exhaustive branch-and-bound solver over
#      7681^8 octuples on exact conditional wraps from band B(rho)^8: demonstrates narrow-band
#      plateau lower bound at rho = 0.025 (>= 214 survivors after 10 wraps) vs wide-band rho = 0.12 unique
#      1 / 7681^8 octuple pinning (reporting BOTH signed (b, sign) AND sign-blind |S_m| >= 32768
#      modeled sign-blind |S_m| >= 32768 threshold survivor counts, not a public FO experiment!).
#   4. Scope limit: one selected key/slot only; no multi-slot campaign, below-target
#      Core-SVP consequence, or aggregate offline grinding total is certified.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-13-8

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/ngcc_kem13_8_lead.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM

# 1. Source audit + optional spec check
python3 -B - "$ROOT" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
impl = root / "kem-13" / "Implementations"
for fam in ("Reference_Implementation", "Optimized_Implementation"):
    d = impl / fam / "DKEM-512"
    assert d.is_dir(), f"missing {d}"
    pv = (d / "polyvec.c").read_text(encoding="utf-8", errors="replace")
    assert "DKE_poly_add(res, res, &temp);" in pv
    cpa = (d / "dkecpa.c").read_text(encoding="utf-8", errors="replace")
    assert "DKE_polyvec_basemul_acc_montgomery(&kA, &sA, &pB);" in cpa

spec_md = root / "kem-13" / "kem-13-spec.md"
if spec_md.is_file():
    st = spec_md.read_text(encoding="utf-8", errors="replace")
    assert "549.3" in st and "519.9" in st

print("[1/4] Source audit PASS: Reference and Optimized DKEM-512 16-bit DKE_poly_add decapsulation accumulation verified")
PY

# 2. Live C driver: genuine kem_keygen key, honest FO control, NTT->CBD(3) check, natural CPA wrap, discrete-convolution estimate, and blinded C branch-and-bound solver
cat <<'EOF' >"$TMP/dkem512_octuple.c"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "parameters.h"
#include "poly.h"
#include "polyvec.h"
#include "ntt.h"
#include "reduce.h"
#include "packing.h"
#include "dke_utils.h"
#include "dkecpa.h"
#include "dkecca.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

extern DRNG_ctx drng_algorithm;

#define Q 7681
#define QINV (-7679)
#define THR 32768
#define UNION_CAP 1000000

static inline int32_t dmont(int64_t x) {
    int32_t t = (int16_t)(x & 0xFFFF);
    t = (int16_t)((int32_t)t * QINV);
    return (int32_t)((x - (int64_t)t * Q) >> 16);
}

static inline uint64_t splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

/* Exact integer backward DP in slack-space [0, slk].  Counts are at most
   |B|^8 <= 7681^8 < 2^104 and therefore fit unsigned __int128.  Conversion
   to floating point occurs only for probability evaluation and sampling. */
typedef struct {
    int slk;
    int sign;
    int bsize;
    const int *B;
    double pi;
    unsigned __int128 *H[8];
    unsigned __int128 *C[9];
} wrap_dp_t;

static int build_wrap_dp(wrap_dp_t *dp, const int a8[8], const int *B, int bsize, int sign) {
    memset(dp, 0, sizeof(*dp));
    dp->sign = sign;
    dp->B = B;
    dp->bsize = bsize;
    int mx[8], slk = -THR;
    for (int j = 0; j < 8; j++) {
        int m = -1000000;
        for (int i = 0; i < bsize; i++) {
            int v = sign * dmont((int64_t)a8[j] * B[i]);
            if (v > m) m = v;
        }
        mx[j] = m;
        slk += m;
    }
    if (slk < 0) return 0;
    dp->slk = slk;
    for (int j = 0; j < 8; j++) {
        dp->H[j] = calloc((size_t)(slk + 1), sizeof(unsigned __int128));
        for (int i = 0; i < bsize; i++) {
            int u = mx[j] - sign * dmont((int64_t)a8[j] * B[i]);
            if (u <= slk) dp->H[j][u] += 1;
        }
    }
    for (int k = 0; k <= 8; k++) dp->C[k] = calloc((size_t)(slk + 1), sizeof(unsigned __int128));
    for (int u = 0; u <= slk; u++) dp->C[8][u] = 1;
    for (int k = 7; k >= 0; k--) {
        for (int s = 0; s <= slk; s++) {
            unsigned __int128 c_le = 0;
            for (int u = 0; u <= s; u++) c_le += dp->H[k][u] * dp->C[k + 1][s - u];
            dp->C[k][s] = c_le;
        }
    }
    unsigned __int128 tot = dp->C[0][slk];
    if (tot == 0) return 0;
    dp->pi = (double)expl(logl((long double)tot) - 8.0L * logl((long double)bsize));
    return 1;
}

static void free_wrap_dp(wrap_dp_t *dp) {
    for (int j = 0; j < 8; j++) free(dp->H[j]);
    for (int k = 0; k <= 8; k++) free(dp->C[k]);
}

static void sample_cond_wrap(const wrap_dp_t *dp, const int a8[8], uint64_t *rng, int b_out[8]) {
    int mx[8];
    for (int j = 0; j < 8; j++) {
        int m = -1000000;
        for (int i = 0; i < dp->bsize; i++) {
            int v = dp->sign * dmont((int64_t)a8[j] * dp->B[i]);
            if (v > m) m = v;
        }
        mx[j] = m;
    }
    int acc = 0;
    for (int k = 0; k < 8; k++) {
        int room = dp->slk - acc;
        unsigned __int128 tot = 0;
        for (int u = 0; u <= room; u++)
            tot += dp->H[k][u] * dp->C[k + 1][room - u];
        long double pick = ((long double)(splitmix64(rng) >> 11) / (long double)(1ULL << 53)) * (long double)tot;
        int chosen_u = room;
        unsigned __int128 cum = 0;
        for (int u = 0; u <= room; u++) {
            cum += dp->H[k][u] * dp->C[k + 1][room - u];
            if (pick <= (long double)cum) { chosen_u = u; break; }
        }
        int cnt = 0;
        for (int i = 0; i < dp->bsize; i++) {
            int u = mx[k] - dp->sign * dmont((int64_t)a8[k] * dp->B[i]);
            if (u == chosen_u) cnt++;
        }
        int which = (int)(splitmix64(rng) % (uint64_t)cnt), c2 = 0;
        for (int i = 0; i < dp->bsize; i++) {
            int u = mx[k] - dp->sign * dmont((int64_t)a8[k] * dp->B[i]);
            if (u == chosen_u) {
                if (c2 == which) { b_out[k] = dp->B[i]; break; }
                c2++;
            }
        }
        acc += chosen_u;
    }
}

/* Strictly blinded arc-consistency + branch-and-bound octuple solver (NEVER reads a8!) */
typedef struct {
    int nobs;
    int b[12][8];
    int s[12];
    int *dom[8];
    int dsz[8];
    int order[8];
    int *t[12][8];
    int M[12][9];
    int P[12];
    int pick[8];
    long count;
    long cap;
    int first_sol[8];
    int truth_check[8];
    int truth_found;
    int *solutions;
    int cap_hit;
} solver_t;

static void dfs_rec(solver_t *sv, int p) {
    if (sv->count >= sv->cap) return;
    if (p == 8) {
        int cand[8];
        for (int k = 0; k < 8; k++) cand[sv->order[k]] = sv->dom[sv->order[k]][sv->pick[k]];
        if (sv->count == 0) memcpy(sv->first_sol, cand, sizeof(cand));
        if (memcmp(cand, sv->truth_check, sizeof(cand)) == 0) sv->truth_found = 1;
        memcpy(sv->solutions + 8 * sv->count, cand, sizeof(cand));
        sv->count++;
        if (sv->count >= sv->cap) sv->cap_hit = 1;
        return;
    }
    int sz = sv->dsz[sv->order[p]];
    for (int i = 0; i < sz; i++) {
        int ok = 1;
        for (int c = 0; c < sv->nobs; c++) {
            if (sv->P[c] + sv->t[c][p][i] + sv->M[c][p + 1] < THR) { ok = 0; break; }
        }
        if (!ok) continue;
        for (int c = 0; c < sv->nobs; c++) sv->P[c] += sv->t[c][p][i];
        sv->pick[p] = i;
        dfs_rec(sv, p + 1);
        for (int c = 0; c < sv->nobs; c++) sv->P[c] -= sv->t[c][p][i];
        if (sv->count >= sv->cap) return;
    }
}

static long solve_signed_blind_collect(int nobs, const int b_obs[][8], const int s_obs[],
                               long cap, const int truth_posthoc[8], int *truth_hit_out,
                               int **solutions_out, int *cap_hit_out) {
    solver_t sv;
    memset(&sv, 0, sizeof(sv));
    *solutions_out = NULL;
    *cap_hit_out = 0;
    sv.nobs = nobs;
    sv.cap = cap;
    sv.solutions = malloc((size_t)cap * 8 * sizeof(int));
    if (!sv.solutions) { *cap_hit_out = 1; return 0; }
    memcpy(sv.truth_check, truth_posthoc, 8 * sizeof(int));
    for (int c = 0; c < nobs; c++) {
        memcpy(sv.b[c], b_obs[c], 8 * sizeof(int));
        sv.s[c] = s_obs[c];
    }
    for (int j = 0; j < 8; j++) {
        sv.dom[j] = malloc(Q * sizeof(int));
        for (int a = 0; a < Q; a++) sv.dom[j][a] = a;
        sv.dsz[j] = Q;
    }

    /* Arc-consistency presolve */
    for (int rd = 0; rd < 40; rd++) {
        int changed = 0;
        for (int c = 0; c < nobs; c++) {
            int mx[8], tot = 0;
            for (int j = 0; j < 8; j++) {
                int m = -1000000;
                for (int i = 0; i < sv.dsz[j]; i++) {
                    int v = sv.s[c] * dmont((int64_t)sv.dom[j][i] * sv.b[c][j]);
                    if (v > m) m = v;
                }
                mx[j] = m;
                tot += m;
            }
            for (int j = 0; j < 8; j++) {
                int need = THR - (tot - mx[j]);
                int w = 0;
                for (int i = 0; i < sv.dsz[j]; i++) {
                    int v = sv.s[c] * dmont((int64_t)sv.dom[j][i] * sv.b[c][j]);
                    if (v >= need) sv.dom[j][w++] = sv.dom[j][i];
                }
                if (w == 0) {
                    for (int k = 0; k < 8; k++) free(sv.dom[k]);
                    free(sv.solutions);
                    *truth_hit_out = 0;
                    return 0;
                }
                if (w < sv.dsz[j]) { sv.dsz[j] = w; changed = 1; }
            }
        }
        if (!changed) break;
    }

    int used[8] = {0};
    for (int p = 0; p < 8; p++) {
        int best = -1;
        for (int j = 0; j < 8; j++)
            if (!used[j] && (best < 0 || sv.dsz[j] < sv.dsz[best])) best = j;
        used[best] = 1;
        sv.order[p] = best;
    }
    for (int c = 0; c < nobs; c++) {
        sv.M[c][8] = 0;
        for (int p = 7; p >= 0; p--) {
            int j = sv.order[p];
            int sz = sv.dsz[j], m = -1000000;
            sv.t[c][p] = malloc((size_t)sz * sizeof(int));
            for (int i = 0; i < sz; i++) {
                int v = sv.s[c] * dmont((int64_t)sv.dom[j][i] * sv.b[c][j]);
                sv.t[c][p][i] = v;
                if (v > m) m = v;
            }
            sv.M[c][p] = sv.M[c][p + 1] + m;
        }
    }

    dfs_rec(&sv, 0);

    for (int c = 0; c < nobs; c++)
        for (int p = 0; p < 8; p++) free(sv.t[c][p]);
    for (int j = 0; j < 8; j++) free(sv.dom[j]);
    *truth_hit_out = sv.truth_found;
    *solutions_out = sv.solutions;
    *cap_hit_out = sv.cap_hit;
    return sv.count;
}

static long solve_signed_blind(int nobs, const int b_obs[][8], const int s_obs[],
                               long cap, const int truth_posthoc[8], int *truth_hit_out) {
    int *solutions = NULL, cap_hit = 0;
    long count = solve_signed_blind_collect(nobs, b_obs, s_obs, cap, truth_posthoc,
                                            truth_hit_out, &solutions, &cap_hit);
    free(solutions);
    return count;
}

static int compare_octuples(const void *va, const void *vb) {
    return memcmp(va, vb, 8 * sizeof(int));
}

int main(void) {
    /* 1. Single-term PMF and floating 8-fold discrete-convolution estimate.
       This is not an exact integer certificate for the full 7681^16 sample space. */
    enum { HMAX = 4284, SPAN = 2 * HMAX + 1, MAX8 = 8 * HMAX, SPAN8 = 2 * MAX8 + 1 };
    double *pmf1 = calloc(SPAN, sizeof(double));
    int max_t = 0;
    double inv_tot = 1.0 / ((double)Q * 7681.0);
    for (int a = 0; a < Q; a++) {
        for (int b = -3840; b <= 3840; b++) {
            int v = dmont((int64_t)a * b);
            if (v > max_t) max_t = v;
            pmf1[v + HMAX] += inv_tot;
        }
    }
    if (max_t != 4284 || dmont(7633LL * 3834LL) != 4284) return 2;

    double *cur = calloc(SPAN8, sizeof(double));
    double *nxt = calloc(SPAN8, sizeof(double));
    cur[MAX8] = 1.0;
    int cur_hw = 0;
    for (int step = 0; step < 8; step++) {
        memset(nxt, 0, SPAN8 * sizeof(double));
        for (int x = -cur_hw; x <= cur_hw; x++) {
            double px = cur[x + MAX8];
            if (px == 0.0) continue;
            for (int y = -HMAX; y <= HMAX; y++) {
                nxt[x + y + MAX8] += px * pmf1[y + HMAX];
            }
        }
        cur_hw += HMAX;
        double * sw = cur; cur = nxt; nxt = sw;
    }
    double p_wrap = 0.0;
    for (int x = -cur_hw; x <= cur_hw; x++) {
        if (x >= 32768 || x < -32768) p_wrap += cur[x + MAX8];
    }
    double l2_odd = log2(p_wrap), l2_call = log2(256.0 * p_wrap);
    printf("[2/4] Discrete-convolution estimate PASS: term_max=%d at (7633,3834), P(odd_wrap)=2^%.2f, P(call_wrap)=2^%.2f\n",
           max_t, l2_odd, l2_call);
    free(pmf1); free(cur); free(nxt);
    if (l2_odd < -73.78 || l2_odd > -73.68) return 3;

    /* 2. Generate genuine kem_keygen DKEM-512 Key 0 (default zero-init DRNG, matching sAhat64[0]), check NTT->CBD(3), and run an honest FO control */
    memset(&drng_algorithm, 0, sizeof(drng_algorithm));

    unsigned long long pkl = kem_get_pk_len_bytes(), skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes(), ssl = kem_get_ss_len_bytes();
    uint8_t *pk = malloc(pkl), *sk = malloc(skl), *ct = malloc(ctl), *ss1 = malloc(ssl), *ss2 = malloc(ssl);
    kem_keygen(pk, &pkl, sk, &skl);
    kem_enc(pk, pkl, ss1, &ssl, ct, &ctl);
    int rc_clean = kem_dec(sk, skl, ct, ctl, ss2, &ssl);
    if (rc_clean != 0 || memcmp(ss1, ss2, ssl) != 0) return 4;

    polyvec sA, sA_time;
    DKE_CPA_unpacksk(&sA, sk);
    sA_time = sA;
    for (int k = 0; k < DKE_K; k++) {
        DKE_poly_invntt_tomont(&sA_time.vec[k]);
        for (int i = 0; i < DKE_N; i++) {
            int16_t v = DKE_montgomery_reduce((int32_t)sA_time.vec[k].coeffs[i]);
            if (v > Q / 2) v -= Q;
            if (v < -Q / 2) v += Q;
            if (v < -3 || v > 3) return 5;
        }
    }

    /* Find top wrappable odd slot-pair m that reaches narrow band rho=0.025 (|b| >= 3744) */
    polyvec sA_ntt = sA;
    int best_m = -1, best_slk = -1, best_narrow_slk = -1, wrappable = 0;
    int a8_best[8] = {0};
    for (int m = 0; m < 256; m++) {
        int a8[8];
        for (int j = 0; j < 4; j++) {
            a8[j]     = ((int)sA_ntt.vec[j].coeffs[2 * m] % Q + Q) % Q;
            a8[4 + j] = ((int)sA_ntt.vec[j].coeffs[2 * m + 1] % Q + Q) % Q;
        }
        int slk_pos = -THR, slk_neg = -THR;
        int nslk_p = -THR, nslk_n = -THR;
        for (int k = 0; k < 8; k++) {
            int mp = -100000, mn = -100000, nmp = -100000, nmn = -100000;
            for (int b = -3840; b <= 3840; b++) {
                int v = dmont((int64_t)a8[k] * b);
                if (v > mp) mp = v;
                if (-v > mn) mn = -v;
                if (abs(b) >= 3744) {
                    if (v > nmp) nmp = v;
                    if (-v > nmn) nmn = -v;
                }
            }
            slk_pos += mp; slk_neg += mn;
            nslk_p += nmp; nslk_n += nmn;
        }
        int slk = (slk_pos > slk_neg) ? slk_pos : slk_neg;
        int nslk = (nslk_p > nslk_n) ? nslk_p : nslk_n;
        if (slk >= 0) {
            wrappable++;
            if (nslk > best_narrow_slk) {
                best_narrow_slk = nslk;
                best_slk = slk;
                best_m = m;
                memcpy(a8_best, a8, sizeof(a8));
            }
        }
    }
    if (best_m < 0 || best_narrow_slk < 0) return 6;

    /* Verify a natural uninjected odd-slot wrap in CPA sA * pB.  The modified pB is not
       passed to kem_dec; this witness does not claim to rerun kem-13-7's FO mismatch. */
    {
        polyvec pB;
        uint8_t sig_buf[DKE_SIGNALBYTES];
        DKE_CPA_unpackciphertext(&pB, sig_buf, ct);
        DKE_polyvec_ntt(&pB);
        /* Set slot best_m of pB to maximizing in-range values in [-3840, 3840] */
        for (int j = 0; j < 4; j++) {
            int best_b1 = 0, best_b0 = 0, m1 = -100000, m0 = -100000;
            for (int b = -3840; b <= 3840; b++) {
                int v1 = dmont((int64_t)a8_best[j] * b);
                int v0 = dmont((int64_t)a8_best[4 + j] * b);
                if (v1 > m1) { m1 = v1; best_b1 = b; }
                if (v0 > m0) { m0 = v0; best_b0 = b; }
            }
            pB.vec[j].coeffs[2 * best_m + 1] = (int16_t)best_b1;
            pB.vec[j].coeffs[2 * best_m]     = (int16_t)best_b0;
        }
        poly kA_wrap;
        DKE_polyvec_basemul_acc_montgomery(&kA_wrap, &sA, &pB);
        DKE_poly_reduce(&kA_wrap);
        int32_t exact_odd = 0;
        for (int j = 0; j < 4; j++) {
            exact_odd += dmont((int64_t)a8_best[j] * pB.vec[j].coeffs[2 * best_m + 1]);
            exact_odd += dmont((int64_t)a8_best[4 + j] * pB.vec[j].coeffs[2 * best_m]);
        }
        int16_t got_odd = (int16_t)((kA_wrap.coeffs[2 * best_m + 1] % Q + Q) % Q);
        int16_t exp_exact = (int16_t)((exact_odd % Q + Q) % Q);
        if (abs(exact_odd) < THR || got_odd == exp_exact) return 7;
    }

    /* 3. Grinding plateau (rho=0.025) vs wide-band unique octuple pinning (rho=0.12), BOTH signed and sign-blind! */
    uint64_t rng = 0x31337ULL;
    double rhos[2] = {0.025, 0.12};
    long surv_narrow = 0, surv_wide_signed = 0, surv_wide_blind = 0;
    int hit_wide = 0, wraps_wide = 0;

    for (int ri = 0; ri < 2; ri++) {
        double rho = rhos[ri];
        int lo = (int)ceil(3840.0 * (1.0 - rho));
        int B[7681], bsz = 0;
        for (int b = -3840; b <= 3840; b++) if (abs(b) >= lo) B[bsz++] = b;

        wrap_dp_t dp_pos, dp_neg;
        int ok_p = build_wrap_dp(&dp_pos, a8_best, B, bsz, +1);
        int ok_n = build_wrap_dp(&dp_neg, a8_best, B, bsz, -1);
        if (!ok_p && !ok_n) return 8;
        double pi_tot = (ok_p ? dp_pos.pi : 0.0) + (ok_n ? dp_neg.pi : 0.0);

        int b_obs[10][8], s_obs[10];
        int n_used = (ri == 0) ? 10 : 6;
        long c_signed = 0;
        int thit = 0;
        for (int n = 0; n < n_used; n++) {
            int choose_pos = (ok_p && !ok_n) ? 1 : (!ok_p && ok_n) ? 0 : ((splitmix64(&rng) & 1) != 0);
            const wrap_dp_t *dp = choose_pos ? &dp_pos : &dp_neg;
            sample_cond_wrap(dp, a8_best, &rng, b_obs[n]);
            s_obs[n] = dp->sign;
            if (ri == 1 && n >= 3) {
                c_signed = solve_signed_blind(n + 1, b_obs, s_obs, 50000, a8_best, &thit);
                if (c_signed == 1 && thit) { n_used = n + 1; break; }
            }
        }
        if (ri == 0) {
            c_signed = solve_signed_blind(n_used, b_obs, s_obs, 50000, a8_best, &thit);
            surv_narrow = c_signed;
            printf("  key slot=%d (wrappable=%d/256, slack=%d): rho=0.025 (|B|=%d, pi=2^%.2f) -> after %d wraps: >=%ld surviving octuples (plateau!)\n",
                   best_m, wrappable, best_slk, bsz, log2(pi_tot), n_used, surv_narrow);
        } else {
            surv_wide_signed = c_signed;
            hit_wide = thit;
            wraps_wide = n_used;
            /* Evaluate the modeled sign-blind threshold |S_m| >= 32,768 across all
               2^n_used sign vectors; this is not a public FO-oracle measurement. */
            long total_blind = 0;
            int blind_truth_hits = 0, incomplete = 0;
            size_t union_raw = 0, union_count = 0;
            int (*union_all)[8] = malloc((size_t)UNION_CAP * sizeof(*union_all));
            if (!union_all) return 10;
            for (int mask = 0; mask < (1 << n_used); mask++) {
                int s_try[10], th = 0, cap_hit = 0;
                int *solutions = NULL;
                for (int k = 0; k < n_used; k++) s_try[k] = ((mask >> k) & 1) ? +1 : -1;
                long c_m = solve_signed_blind_collect(n_used, b_obs, s_try, 50000, a8_best, &th,
                                                      &solutions, &cap_hit);
                total_blind += c_m;
                if (th) blind_truth_hits++;
                if (cap_hit || union_raw + (size_t)c_m > UNION_CAP) {
                    incomplete = 1;
                    free(solutions);
                    break;
                }
                memcpy(union_all + union_raw, solutions, (size_t)c_m * sizeof(*union_all));
                union_raw += (size_t)c_m;
                free(solutions);
            }
            if (!incomplete && union_raw > 1) {
                qsort(union_all, union_raw, sizeof(*union_all), compare_octuples);
                for (size_t i = 0; i < union_raw; i++)
                    if (i == 0 || compare_octuples(union_all[i - 1], union_all[i]) != 0) union_count++;
            } else if (!incomplete) {
                union_count = union_raw;
            }
            free(union_all);
            surv_wide_blind = incomplete ? -1 : (long)union_count;
            printf("  key slot=%d: rho=0.12  (|B|=%d, pi=2^%.2f) -> after %d wraps: signed_survivors=%ld (truth=%d), sign-blind raw-sum=%ld dedup-union=%ld across 2^%d sign vectors (truth_hits=%d, complete=%d)\n",
                   best_m, bsz, log2(pi_tot), wraps_wide, surv_wide_signed, hit_wide, total_blind, surv_wide_blind, wraps_wide, blind_truth_hits, !incomplete);
        }
        if (ok_p) free_wrap_dp(&dp_pos);
        if (ok_n) free_wrap_dp(&dp_neg);
    }

    free(pk); free(sk); free(ct); free(ss1); free(ss2);
    if (surv_narrow < 100 || surv_wide_signed != 1 || !hit_wide || surv_wide_blind < 1) return 9;
    printf("[3/4] Blinded single-key/single-slot solver PASS: narrow-band plateau lower bound (>=%ld) vs rho=0.12 unique signed and deduplicated sign-blind survivor (%ld); no multi-slot claim\n",
           surv_narrow, surv_wide_blind);
    return 0;
}
EOF

REF512="$ROOT/kem-13/Implementations/Reference_Implementation/DKEM-512"
gcc -std=gnu99 -O3 -fcommon -DDKE_FORCE_SCALAR -DDKE_MODE=512 -DDKE_HASH=0 -DDKE_RANDOM=0 -w \
    -I"$REF512" \
    "$REF512/sm3.c" "$REF512/dke_sm3.c" "$REF512/dke_hash.c" "$REF512/reduce.c" \
    "$REF512/ntt.c" "$REF512/poly.c" "$REF512/polyvec.c" "$REF512/random_sampling.c" \
    "$REF512/dke_utils.c" "$REF512/packing.c" "$REF512/verify.c" "$REF512/dkecpa.c" \
    "$REF512/dkecca.c" "$REF512/KEM_AlgorithmInstance.c" "$REF512/drng.c" "$REF512/auxfunc.c" \
    "$TMP/dkem512_octuple.c" -lm -o "$TMP/dkem512_octuple"
"$TMP/dkem512_octuple"

# 4. Scope: the live solver covers one selected key and slot only.  Multi-slot
# reaction cost, background decoys, aggregate offline grinding, and any
# below-target lattice consequence remain unvalidated and are not printed as evidence.
echo "LEAD $ID: one DKEM-512 key/slot has a natural wrap and a blinded rho=0.12 single-octuple result (signed and deduplicated sign-blind); narrow-band rho=0.025 leaves a capped-solver lower bound only. Multi-slot recovery cost, public-oracle decoy filtering, and below-target consequences remain unvalidated"
