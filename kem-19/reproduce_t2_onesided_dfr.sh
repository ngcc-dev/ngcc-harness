#!/usr/bin/env sh
# kem-19-13: Lore-128 (L1) and Lore-256 (L2) map odd t=2 residues exclusively to
# +1 (one-sided {0, +1} in sym_mod, Section 2.6 / Section 3.2 / poly.h:10-23 /
# poly.c:457-469), shifting every pre-decoding residual coordinate E_i by the
# secret prefix-sum difference Delta_i(s, s') = sum_{l=0}^{k-1} (S_i(s'_l) - S_i(s_l)).
#
# Checks:
#   1. Source audit across all 24 Lore trees ({Reference, AVX, NEON} x
#      {Lore-SHAKE, Lore-SM3} x L1..L4) plus kem-19-spec.md/.pdf when present.
#   2. Exploratory Python models, explicitly NOT joint-DFR certificates:
#      - one symmetric-law L1 repetition-tail forensic calculation, and
#      - conditional-independence {0:1/2,+1:1/2} models with Monte-Carlo,
#        truncation, and shared-matrix correlation limitations.
#   3. Live unmodified Reference C checks across Lore-SHAKE L1, L2, L3 and
#      Lore-SM3 L2:
#      - empirical regression E_i = slope * Delta_i + intercept: slope ~ +1.00
#        at L1 and L2 vs ~ 0.00 at L3 (t=4 zero-mean control),
#      - multi-error BCH ciphertext enrichment at L2, and
#      - screened fixed-valid-key L2 shared-secret counterexamples. One failing
#        uniform 256-bit message on a fixed key has probability mass >= 2^-256,
#        exceeding Theorem 4.2's 2^-259.28 bound; the screened counts are NOT
#        per-key or joint DFR estimates and no Theorem 4.4 impact is tested.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -d "$HERE/Implementations and Test_Vectors" ]; then
    ROOT="$(cd "$HERE/.." && pwd)"
else
    ROOT="$(pwd)"
fi
ID=kem-19-13
CC="${CC:-gcc}"

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

command -v python3 >/dev/null 2>&1 || { printf 'SKIP %s: python3 unavailable\n' "$ID"; exit 77; }
command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }

IMPL="$ROOT/kem-19/Implementations and Test_Vectors/Implementations"
[ -d "$IMPL" ] || bad "missing $IMPL"

# 1. Source audit across all 24 trees + exact conditional-independence DFR models
python3 -B - "$ROOT" <<'PYEOF'
from math import comb, exp, log, log2
from pathlib import Path
import sys

try:
    import numpy as np
except ImportError:
    np = None

root = Path(sys.argv[1])
impl = root / "kem-19" / "Implementations and Test_Vectors" / "Implementations"
poly_h_files = sorted(impl.rglob("poly.h"))
poly_c_files = sorted(impl.rglob("poly.c"))
samp_c_files = sorted(impl.rglob("sampler.c"))
if len(poly_h_files) != 24 or len(poly_c_files) != 24 or len(samp_c_files) != 24:
    raise SystemExit(f"expected 24 Lore trees, found poly.h={len(poly_h_files)} poly.c={len(poly_c_files)}")

samp_ref = samp_c_files[0].read_bytes()
for ph, pc, sc in zip(poly_h_files, poly_c_files, samp_c_files):
    pht = ph.read_text(encoding="utf-8", errors="replace")
    pct = pc.read_text(encoding="utf-8", errors="replace")
    if (
        "int32_t diff = half - val;" not in pht
        and "int32_t diff = (M / 2) - val;" not in pht
    ) or "sym_mod(" not in pht:
        raise SystemExit(f"{ph}: sym_mod implementation changed")
    if "find_closest_r_idx(" not in pct or "((x_t & 3) == 2)" not in pct:
        raise SystemExit(f"{pc}: find_closest_r_idx implementation changed")
    if sc.read_bytes() != samp_ref:
        raise SystemExit(f"{sc}: sampler.c differs across trees")

spec_md = root / "kem-19" / "kem-19-spec.md"
spec_note = ""
if spec_md.is_file():
    md = spec_md.read_text(encoding="utf-8")
    for tok in ("-130.78", "-259.28", "-128.81", "-266.53"):
        assert tok in md, f"missing {tok} in kem-19-spec.md"
    spec_note = " + kem-19-spec.md Tables 2-3 verified"
print(f"[1] Source audit: 24/24 Lore trees share one-sided t=2 sym_mod ({{0,+1}}) vs zero-mean t=4 find_closest_r_idx ({{-1,0,+1}}) and byte-identical sampler.c{spec_note}")


def conv_list(a: tuple[int, list[float]], b: tuple[int, list[float]]) -> tuple[int, list[float]]:
    la, aa = a
    lb, bb = b
    if np is not None:
        out = np.convolve(np.asarray(aa, dtype=np.float64), np.asarray(bb, dtype=np.float64)).tolist()
    else:
        out = [0.0] * (len(aa) + len(bb) - 1)
        for i, va in enumerate(aa):
            if va > 0.0:
                for j, vb in enumerate(bb):
                    out[i + j] += va * vb
    return la + lb, out


def dict_to_seq(d: dict[int, float]) -> tuple[int, list[float]]:
    lo, hi = min(d), max(d)
    arr = [0.0] * (hi - lo + 1)
    for k, v in d.items():
        arr[k - lo] += v
    return lo, arr


# Compression error eps_3 on Z_514 (q=257, l=1)
e3_d: dict[int, float] = {}
for x in range(514):
    xq = x % 257
    xqp = (((xq << 1) + 128) // 257) & 1
    xqpp = (((xqp * 257) + 1) >> 1) % 257
    dq = (xqpp - xq) % 257
    if dq > 128:
        dq -= 257
    e3_d[dq] = e3_d.get(dq, 0.0) + 1.0 / 514.0
e3_seq = dict_to_seq(e3_d)

# Forensic Table 2 check under zero-mean symmetric {-1:1/4, 0:1/2, +1:1/4}
# For weight (+-1:100, +-2:2) per vector (two vectors s, s' -> 200 +-1 terms, 4 +-2 terms):
sym_1 = dict_to_seq({-1: 0.25, 0: 0.5, 1: 0.25})
sym_2 = dict_to_seq({-2: 0.25, 0: 0.5, 2: 0.25})
cur = (0, [1.0])
for _ in range(200):
    cur = conv_list(cur, sym_1)
for _ in range(4):
    cur = conv_list(cur, sym_2)
e3_unif = dict_to_seq({u: 1.0 / 129.0 for u in range(-64, 65)})
sym_l1 = conv_list(conv_list(cur, dict_to_seq({0: 0.5, 1: 0.5})), e3_unif)
abs_sym: dict[int, float] = {}
for idx, p in enumerate(sym_l1[1]):
    av = abs(sym_l1[0] + idx)
    abs_sym[av] = abs_sym.get(av, 0.0) + p
abs_s1 = dict_to_seq(abs_sym)
abs_s4 = conv_list(conv_list(abs_s1, abs_s1), conv_list(abs_s1, abs_s1))
p_sym_gt514 = 128.0 * sum(p for idx, p in enumerate(abs_s4[1]) if abs_s4[0] + idx > 514)

# Actual one-sided {0:1/2, +1:1/2} centered single-coordinate law F0 at L1 (n1=200, n2=4) and L2 (n1=560, n2=48)
def build_f0(n1: int, n2: int) -> tuple[int, list[float]]:
    b1 = dict_to_seq({j - n1 // 2: comb(n1, j) * (0.5 ** n1) for j in range(n1 + 1)})
    b2 = dict_to_seq({2 * (j - n2 // 2): comb(n2, j) * (0.5 ** n2) for j in range(n2 + 1)})
    return conv_list(conv_list(conv_list(b1, b2), dict_to_seq({0: 0.5, 1: 0.5})), e3_seq)


f0_l1 = build_f0(200, 4)
f0_l2 = build_f0(560, 48)

# Exact multivariate-hypergeometric prefix-sum PMF at L1 ({-2:1, -1:50, 0:410, +1:50, +2:1} out of 512)
def hypergeom_prefix_pmfs(total_n: int, c1: int, c2: int) -> list[dict[int, float]]:
    c0 = total_n - 2 * c1 - 2 * c2
    log_tot = [0.0] + [log(comb(total_n, m)) for m in range(1, total_n + 1)]
    out: list[dict[int, float]] = [{0: 1.0}]
    # Enumerate (a_m2, a_p2, a_m1, a_p1) for prefix size m? Even faster: sequential step DP over the 512 draws!
    # Wait: by exchangeability, prefix sum of size m is exact DP adding one element without replacement? No,
    # comb(c2, jm2)*comb(c2, jp2)*comb(c1, jm1)*comb(c1, jp1)*comb(c0, a0) has only 2*2*51*51 = 10,404 tuples at L1!
    lc2 = [log(comb(c2, j)) for j in range(c2 + 1)]
    lc1 = [log(comb(c1, j)) for j in range(c1 + 1)]
    lc0 = [log(comb(c0, j)) for j in range(c0 + 1)]
    pmfs: list[dict[int, float]] = [{} for _ in range(total_n + 1)]
    pmfs[0][0] = 1.0
    for jm2 in range(c2 + 1):
        for jp2 in range(c2 + 1):
            l22 = lc2[jm2] + lc2[jp2]
            s22 = 2 * (jp2 - jm2)
            n22 = jm2 + jp2
            for jm1 in range(c1 + 1):
                for jp1 in range(c1 + 1):
                    used = n22 + jm1 + jp1
                    s_val = s22 + (jp1 - jm1)
                    l_base = l22 + lc1[jm1] + lc1[jp1]
                    max_a0 = min(c0, total_n - used)
                    for a0 in range(max_a0 + 1):
                        m = used + a0
                        if m == 0:
                            continue
                        lp = l_base + lc0[a0] - log_tot[m]
                        if lp > -700.0:
                            pmfs[m][s_val] = pmfs[m].get(s_val, 0.0) + exp(lp)
    return pmfs


l1_pref = hypergeom_prefix_pmfs(512, 50, 1)

# Precompute 4-fold sum(|F0 + d|) >= 514 and >= 515 for d in [-108..108]
p4_514: dict[int, float] = {}
p4_515: dict[int, float] = {}
for d in range(-108, 109):
    ad: dict[int, float] = {}
    for idx, p in enumerate(f0_l1[1]):
        av = abs(f0_l1[0] + idx + d)
        ad[av] = ad.get(av, 0.0) + p
    s1 = dict_to_seq(ad)
    s2 = conv_list(s1, s1)
    s4 = conv_list(s2, s2)
    p4_514[d] = sum(p for idx, p in enumerate(s4[1]) if s4[0] + idx >= 514)
    p4_515[d] = sum(p for idx, p in enumerate(s4[1]) if s4[0] + idx >= 515)

tot_const_514 = 0.0
tot_const_rand = 0.0
for b in range(128):
    m_len = 4 * b + 1
    pm = l1_pref[m_len]
    # Delta = S(s') - S(s), where S(s') and S(s) are i.i.d. with law pm (symmetric!)
    s_seq = dict_to_seq(pm)
    d_seq = conv_list(s_seq, s_seq)
    for idx, pd in enumerate(d_seq[1]):
        dv = d_seq[0] + idx
        if pd > 0.0 and -108 <= dv <= 108:
            tot_const_514 += pd * p4_514[dv]
            tot_const_rand += pd * 0.5 * (p4_514[dv] + p4_515[dv])

# Lore-256 (L2): exploratory midpoint-stratified hypergeometric bridge model (Ncw=508 active BCH bits)
# At coordinate i = 255 (256 steps x 2 polynomials = 512 draws out of the 1024-element merged pool {-2:12, -1:140, 0:720, +1:140, +2:12}),
# compute midpoint hypergeometric PMFs and sampled conditional multiset laws;
c2_l2, c1_l2, c0_l2, tot_l2, m_l2 = 12, 140, 720, 1024, 512
log_den_l2 = log(comb(tot_l2, m_l2))
lc2_l2 = [log(comb(c2_l2, j)) for j in range(c2_l2 + 1)]
lc1_l2 = [log(comb(c1_l2, j)) for j in range(c1_l2 + 1)]
lc0_l2 = [log(comb(c0_l2, j)) for j in range(c0_l2 + 1)]
pm512_l2: dict[int, float] = {}
by_sum_l2: dict[int, list[tuple[tuple[int, int, int, int, int], float]]] = {}
for jm2 in range(c2_l2 + 1):
    for jp2 in range(c2_l2 + 1):
        l22 = lc2_l2[jm2] + lc2_l2[jp2]
        s22 = 2 * (jp2 - jm2)
        n22 = jm2 + jp2
        for jm1 in range(c1_l2 + 1):
            rem = m_l2 - (n22 + jm1)
            for jp1 in range(max(0, rem - c0_l2), min(c1_l2, rem) + 1):
                a0 = rem - jp1
                lp = l22 + lc1_l2[jm1] + lc1_l2[jp1] + lc0_l2[a0] - log_den_l2
                if lp > -700.0:
                    sv = s22 + jp1 - jm1
                    w = exp(lp)
                    pm512_l2[sv] = pm512_l2.get(sv, 0.0) + w
                    by_sum_l2.setdefault(sv, []).append(((jm2, jm1, a0, jp1, jp2), w))

p1_err_l2: dict[int, float] = {}
for d in range(-330, 331):
    pe = 0.0
    for idx, p in enumerate(f0_l2[1]):
        v = (f0_l2[0] + idx + d) % 514
        if v > 257:
            v -= 514
        if abs(v) >= 129:
            pe += p
    p1_err_l2[d] = pe

if np is not None:
    nprng = np.random.default_rng(20261230)
    vals5 = np.array([-2, -1, 0, 1, 2], dtype=np.int32)
    p_arr = np.array([p1_err_l2[d] for d in range(-330, 331)], dtype=np.float64)
    by_sum_norm = {}
    for sv, items in by_sum_l2.items():
        tot_p = sum(w for _, w in items)
        by_sum_norm[sv] = ([c for c, _ in items], np.array([w / tot_p for _, w in items]))

    def sample_one_bridge(sv: int) -> np.ndarray:
        cs, ps = by_sum_norm[sv]
        cnt = cs[int(nprng.choice(len(cs), p=ps))]
        h1 = np.repeat(vals5, cnt)
        h2 = np.repeat(vals5, (12 - cnt[0], 140 - cnt[1], 720 - cnt[2], 140 - cnt[3], 12 - cnt[4]))
        nprng.shuffle(h1)
        nprng.shuffle(h2)
        steps = np.concatenate([h1.reshape(256, 2).sum(axis=1), h2.reshape(256, 2).sum(axis=1)])
        return np.cumsum(steps)[:508]

    pair_by_D: dict[int, list[tuple[int, int, float]]] = {}
    for s1, p1 in pm512_l2.items():
        for s2, p2 in pm512_l2.items():
            D = s1 - s2
            if 55 <= abs(D) <= 135 and p1 * p2 > 1e-26:
                pair_by_D.setdefault(D, []).append((s1, s2, p1 * p2))

    K_str = 24
    strat_tot = 0.0
    for D, plist in sorted(pair_by_D.items()):
        pd = sum(w for _, _, w in plist)
        if pd < 1e-22:
            continue
        ws = np.array([w / pd for _, _, w in plist])
        picks = nprng.choice(len(plist), size=K_str, p=ws)
        d_mat = np.empty((K_str, 508), dtype=np.int32)
        for r_idx, pi in enumerate(picks):
            s1, s2, _ = plist[int(pi)]
            d_mat[r_idx] = sample_one_bridge(s1) - sample_one_bridge(s2)
        ps_mat = p_arr[np.clip(d_mat, -330, 330) + 330]
        dp = np.zeros((K_str, 30), dtype=np.float64)
        dp[:, 0] = 1.0
        for col in range(508):
            p_c = ps_mat[:, col : col + 1]
            dp[:, 29:30] += dp[:, 28:29] * p_c
            dp[:, 1:29] = dp[:, 1:29] * (1.0 - p_c) + dp[:, 0:28] * p_c
            dp[:, 0:1] *= (1.0 - p_c)
        strat_tot += pd * float(dp[:, 29].mean())
    l2_log2 = log2(strat_tot)
else:
    # Deterministic pure-stdlib conditional-mean midpoint-triangle lower bound when numpy is absent
    s_seq_l2 = dict_to_seq(pm512_l2)
    d_seq_l2 = conv_list(s_seq_l2, s_seq_l2)
    tri_tot = 0.0
    for idx, pd in enumerate(d_seq_l2[1]):
        D = d_seq_l2[0] + idx
        if pd <= 1e-24 or abs(D) < 55:
            continue
        dp0 = [1.0] + [0.0] * 29
        for i in range(508):
            mu = max(-330, min(330, int(round(D * min(i + 1, 512 - (i + 1)) / 256.0))))
            p_i = p1_err_l2[mu]
            dp0[29] += dp0[28] * p_i
            for j in range(28, 0, -1):
                dp0[j] = dp0[j] * (1.0 - p_i) + dp0[j - 1] * p_i
            dp0[0] *= (1.0 - p_i)
        tri_tot += pd * dp0[29]
    l2_log2 = log2(tri_tot)

print(
    f"[2] EXPLORATORY MODELS (not joint-DFR certificates): symmetric L1 forensic tail=2^{log2(p_sym_gt514):.2f} (Table 2 prints 2^-130.78); "
    f"one-sided {{0,+1}} conditional-independence model outputs: "
    f"L1=2^{log2(tot_const_514):.2f} (>=514) / 2^{log2(tot_const_rand):.2f} (rand-msg), "
    f"L2=2^{l2_log2:.2f} (Ncw=508, >=29 BCH errors)"
)
assert abs(log2(p_sym_gt514) - (-130.78)) < 0.25
assert -65.2 < log2(tot_const_514) < -64.1
assert -39.0 < l2_log2 < -32.2
PYEOF

# 2. Live unmodified Reference C regression (L1, L2, L3 control) and live L2 KEM failures (Lore-SHAKE & Lore-SM3)
WORK="$(mktemp -d "${TMPDIR:-/tmp}/kem19-t2-dfr.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

cat <<'EOF' >"$WORK/lore_check.c"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "indcpa.h"
#include "kem.h"
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "sampler.h"
#include "symmetric.h"
#ifdef USE_LORE_SM3
#include "sm3.h"
#include "sm3_xof.h"
static void my_hash_h(uint8_t *out, const uint8_t *in, size_t inlen) { sm3(out, in, inlen); }
static void my_hash_g(uint8_t *out, const uint8_t *in, size_t inlen) { sm3_kdf(out, 2 * LORE_SYMBYTES, in, inlen); }
static void my_keygen_g(uint8_t *out, const uint8_t *in, size_t inlen) { sm3_xof256(out, 2 * LORE_SYMBYTES, in, inlen); }
#else
#include "fips202.h"
static void my_hash_h(uint8_t *out, const uint8_t *in, size_t inlen) { sha3_256(out, in, inlen); }
static void my_hash_g(uint8_t *out, const uint8_t *in, size_t inlen) { shake256(out, 2 * LORE_SYMBYTES, in, inlen); }
static void my_keygen_g(uint8_t *out, const uint8_t *in, size_t inlen) { shake256(out, 2 * LORE_SYMBYTES, in, inlen); }
#endif

#undef sample_fixed_weight
#undef poly_decode_msg_crt
void LORE_NAMESPACE(sample_fixed_weight)(poly_crt_vec *r_crt_vec, poly_sparse *r_sparse_vec,
                                         const unsigned char *seed, unsigned char nonce);
void __real_lore_ref_poly_decode_msg_crt(unsigned char msg[LORE_MSG_BYTES], const poly_crt *mp_crt);

static poly_crt g_captured_mp;
static int g_capture_on = 0;

void __wrap_lore_ref_poly_decode_msg_crt(unsigned char msg[LORE_MSG_BYTES], const poly_crt *mp_crt) {
    if (g_capture_on) g_captured_mp = *mp_crt;
    __real_lore_ref_poly_decode_msg_crt(msg, mp_crt);
}

static uint64_t rng_s = 0x539CAFE1234ULL;
static uint64_t next_u64(void) {
    uint64_t z = (rng_s += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static void fill_rand(unsigned char *b, size_t n) {
    for (size_t i = 0; i < n; i += 8) {
        uint64_t v = next_u64();
        size_t c = (n - i < 8) ? (n - i) : 8;
        memcpy(b + i, &v, c);
    }
}

static int32_t crt_reconstruct_centered(int16_t xq_raw, int16_t xt_raw) {
    int32_t xq = xq_raw % LORE_Q;
    if (xq < 0) xq += LORE_Q;
    int32_t xt = xt_raw % LORE_T;
    if (xt < 0) xt += LORE_T;
    /* Find unique X in [0, LORE_T * LORE_Q) with X == xq (mod 257) and X == xt (mod LORE_T) */
    int32_t tq = LORE_T * LORE_Q;
    int32_t x = xq;
    while ((x % LORE_T) != xt) x += LORE_Q;
    if (x > tq / 2) x -= tq;
    return x;
}

static double bch_tail_score(const poly_crt_vec *v, int sign_dir) {
    int32_t run = 0;
    int64_t score = 0;
    for (int i = 0; i < LORE_N; i++) {
        for (int l = 0; l < LORE_K; l++) run += v->vec[l].t_poly.coeffs[i];
        if (i < 508) {
            int32_t d = sign_dir * run;
            if (d > 12) score += (int64_t)(d - 12) * (int64_t)(d - 12);
        }
    }
    return sqrt((double)score / 508.0);
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "regress";
    int n_trials = (argc > 2) ? atoi(argv[2]) : 1500;

    if (strcmp(mode, "regress") == 0) {
        unsigned char pk[LORE_PUBLICKEYBYTES], sk[LORE_SECRETKEYBYTES], ct[LORE_CIPHERTEXTBYTES];
        unsigned char m_zero[LORE_MSG_BYTES], m_dec[LORE_MSG_BYTES];
        unsigned char coins_kg[LORE_SYMBYTES], coins_enc[LORE_SYMBYTES], hbuf[2 * LORE_SYMBYTES];
        memset(m_zero, 0, sizeof(m_zero));

        double sx = 0.0, sy = 0.0, sxx = 0.0, sxy = 0.0, vf_sum = 0.0, mf_sum = 0.0;
        long long n_pts = 0;
        int multi_err_ge2 = 0;

        for (int t = 0; t < n_trials; t++) {
            fill_rand(coins_kg, sizeof(coins_kg));
            fill_rand(coins_enc, sizeof(coins_enc));
            indcpa_keypair_derand(pk, sk, coins_kg);
            indcpa_enc(ct, m_zero, pk, coins_enc);
            g_capture_on = 1;
            indcpa_dec(m_dec, ct, sk);
            g_capture_on = 0;

            /* Reconstruct exact s and s' using my_keygen_g(coins_kg)+SYMBYTES and coins_enc */
            my_keygen_g(hbuf, coins_kg, LORE_SYMBYTES);
            poly_crt_vec s_vec, sp_vec;
            poly_sparse s_sp[LORE_K], sp_sp[LORE_K];
            LORE_NAMESPACE(sample_fixed_weight)(&s_vec, s_sp, hbuf + LORE_SYMBYTES, 0);
            LORE_NAMESPACE(sample_fixed_weight)(&sp_vec, sp_sp, coins_enc, 0);

            int32_t run_d = 0;
            int bch_errs = 0;
            for (int i = 0; i < LORE_N; i++) {
                for (int l = 0; l < LORE_K; l++) {
                    run_d += sp_vec.vec[l].t_poly.coeffs[i] - s_vec.vec[l].t_poly.coeffs[i];
                }
                /* For m = 0, Encode(0) = 0 identically (both repetition and BCH). */
                int32_t e_i = crt_reconstruct_centered(g_captured_mp.q_poly.coeffs[i],
                                                       g_captured_mp.t_poly.coeffs[i]);
                double x = (double)run_d, y = (double)e_i, f0 = y - x;
                sx += x; sy += y; sxx += x * x; sxy += x * y;
                mf_sum += f0; vf_sum += f0 * f0;
                n_pts++;
                if (i < 508 && abs(e_i) >= (LORE_T * LORE_Q) / 4 + 1) bch_errs++;
            }
            if (bch_errs >= 2) multi_err_ge2++;
        }
        double mx = sx / (double)n_pts, my = sy / (double)n_pts;
        double slope = (sxx / (double)n_pts - mx * mx > 1e-9)
                       ? (sxy / (double)n_pts - mx * my) / (sxx / (double)n_pts - mx * mx)
                       : 0.0;
        double intercept = my - slope * mx;
        double mf = mf_sum / (double)n_pts;
        double vf = vf_sum / (double)n_pts - mf * mf;
        printf("    L%d (T=%d, trials=%d): slope=%+.4f intercept=%+.4f Var(E-Delta)=%.2f ge2_err_cts=%d\n",
               (int)LORE_LEVEL, (int)LORE_T, n_trials, slope, intercept, vf, multi_err_ge2);
#if LORE_T == 2
        if (!(slope > 0.94 && slope < 1.06)) return 10;
#else
        if (!(fabs(slope) < 0.06)) return 11;
#endif
        return 0;
    }

#if LORE_LEVEL == 2
    if (strcmp(mode, "live_fail") == 0) {
        int budget = (argc > 2) ? atoi(argv[2]) : 250000;
        unsigned char best_kg[2 * LORE_SYMBYTES], cand_kg[2 * LORE_SYMBYTES], hbuf[2 * LORE_SYMBYTES];
        poly_crt_vec tmp_crt;
        poly_sparse tmp_sp[LORE_K];
        double best_neg = 0.0;
        int best_key_dir = -1;

        for (int it = 0; it < budget; it++) {
            fill_rand(cand_kg, sizeof(cand_kg));
            my_keygen_g(hbuf, cand_kg, LORE_SYMBYTES);
            LORE_NAMESPACE(sample_fixed_weight)(&tmp_crt, tmp_sp, hbuf + LORE_SYMBYTES, 0);
            double sc_neg = bch_tail_score(&tmp_crt, -1);
            double sc_pos = bch_tail_score(&tmp_crt, +1);
            if (sc_neg > best_neg) {
                best_neg = sc_neg;
                best_key_dir = -1;
                memcpy(best_kg, cand_kg, sizeof(best_kg));
            }
            if (sc_pos > best_neg) {
                best_neg = sc_pos;
                best_key_dir = +1;
                memcpy(best_kg, cand_kg, sizeof(best_kg));
            }
        }

        unsigned char pk[LORE_PUBLICKEYBYTES];
        unsigned char sk[LORE_KEM_SECRETKEYBYTES];
        unsigned char ct[LORE_CIPHERTEXTBYTES], ss1[LORE_SYMBYTES], ss2[LORE_SYMBYTES];
        crypto_kem_keypair_derand(pk, sk, best_kg);

        /* Sanity control: an ordinary encapsulation succeeds */
        unsigned char ctrl_m[LORE_SYMBYTES];
        memset(ctrl_m, 0xA5, sizeof(ctrl_m));
        crypto_kem_enc_derand(ct, ss1, pk, ctrl_m);
        crypto_kem_dec(ss2, ct, sk);
        if (memcmp(ss1, ss2, LORE_SYMBYTES) != 0) return 12;

        unsigned char cand_m[LORE_SYMBYTES], pkh_m[2 * LORE_SYMBYTES], kr[2 * LORE_SYMBYTES];
        my_hash_h(pkh_m + LORE_SYMBYTES, pk, LORE_PUBLICKEYBYTES);
        int tested = 0, fails = 0;
        for (int it = 0; it < budget; it++) {
            fill_rand(cand_m, sizeof(cand_m));
            my_hash_h(pkh_m, cand_m, LORE_SYMBYTES);
            my_hash_g(kr, pkh_m, 2 * LORE_SYMBYTES);
            LORE_NAMESPACE(sample_fixed_weight)(&tmp_crt, tmp_sp, kr + LORE_SYMBYTES, 0);
            double sc = bch_tail_score(&tmp_crt, -best_key_dir);
            if (sc >= 11.5) {
                tested++;
                crypto_kem_enc_derand(ct, ss1, pk, cand_m);
                crypto_kem_dec(ss2, ct, sk);
                if (memcmp(ss1, ss2, LORE_SYMBYTES) != 0) {
                    fails++;
                    if (fails == 1) {
                        printf("    first_counterexample key_seed=");
                        for (size_t z = 0; z < sizeof(best_kg); z++) printf("%02x", best_kg[z]);
                        printf(" message=");
                        for (size_t z = 0; z < sizeof(cand_m); z++) printf("%02x", cand_m[z]);
                        printf("\n");
                    }
                    if (fails >= 1 && budget <= 500000) break;
                }
            }
        }
        printf("    screened_counterexample_search (candidate_budget=%d): best_key_score=%.2f tested_enc=%d SCREENED_FAILURES(ss1!=ss2)=%d\n",
               budget, best_neg, tested, fails);
        return (fails >= 1) ? 0 : 13;
    }
#endif
    return 2;
}
EOF

build_lore() {
    fam="$1"
    lvl="$2"
    out="$3"
    sdir="$IMPL/Reference_Implementation/Lore-$fam/Lore-L$lvl"
    if [ "$fam" = "SHAKE" ]; then
        (
            cd "$sdir"
            "$CC" -O3 -fomit-frame-pointer -w -DLORE_LEVEL="$lvl" -I. \
                -Wl,--wrap=lore_ref_poly_decode_msg_crt \
                "$WORK/lore_check.c" \
                kem.c pke.c indcpa.c polyvec.c poly.c ntt.c sampler.c reduce.c \
                symmetric-shake.c fips202.c toomcook.c verify.c bch_codec.c randombytes.c \
                -lm -o "$out"
        )
    else
        (
            cd "$sdir"
            "$CC" -O3 -fomit-frame-pointer -w -DLORE_LEVEL="$lvl" -DUSE_LORE_SM3 -I. \
                -Wl,--wrap=lore_ref_poly_decode_msg_crt \
                "$WORK/lore_check.c" \
                kem.c pke.c indcpa.c polyvec.c poly.c ntt.c sampler.c reduce.c \
                symmetric-sm3.c sm3_xof.c sm3.c auxfunc.c toomcook.c verify.c bch_codec.c randombytes.c \
                -lm -o "$out"
        )
    fi
}

build_lore SHAKE 1 "$WORK/lore_shake_l1"
build_lore SHAKE 2 "$WORK/lore_shake_l2"
build_lore SHAKE 3 "$WORK/lore_shake_l3"
build_lore SM3   2 "$WORK/lore_sm3_l2"

printf '[3] Unmodified Reference C prefix-sum regression (L1, L2 vs L3 t=4 control) & live L2 KEM failures:\n'
if [ "${NGCC_LONG:-0}" = "1" ]; then
    "$WORK/lore_shake_l1" regress 15000
    "$WORK/lore_shake_l2" regress 15000
    "$WORK/lore_shake_l3" regress 5000
    printf '    Lore-SHAKE-L2: '; "$WORK/lore_shake_l2" live_fail 1000000
    printf '    Lore-SM3-L2:   '; "$WORK/lore_sm3_l2"   live_fail 1000000
else
    "$WORK/lore_shake_l1" regress 1500
    "$WORK/lore_shake_l2" regress 1500
    "$WORK/lore_shake_l3" regress 1000
    printf '    Lore-SHAKE-L2: '; "$WORK/lore_shake_l2" live_fail 400000
    printf '    Lore-SM3-L2:   '; "$WORK/lore_sm3_l2"   live_fail 450000
fi

printf 'CONFIRMED %s: source/regression mechanism and screened fixed-valid-key L2 correctness counterexamples; EXPLORATORY MODELS ONLY for L1/L2 numerical DFR outputs; no joint-DFR or Theorem 4.4 impact confirmed\n' "$ID"
