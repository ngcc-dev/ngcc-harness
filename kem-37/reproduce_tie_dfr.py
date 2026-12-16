"""TriQ-KEM: Theorem V.4 (physical p. 17) with its random tie choice (proof, p. 30) against the same bound
with every tie counted as a decoding failure, in directed-rounding decimal arithmetic (standard library).

  python3 -B reproduce_tie_dfr.py bounds
      Table 6 natural DFR (Lemma V.3, Theorem V.4, RS tail) as a control, then the Table 8 attack DFR at
      the maximising (l1, l0) through Sec. V-B.3/V-B.4 (Eqs. (8), (10), Theorem V.6) and the same
      chain with every tie a failure, the shift, and the resulting CDFR against the target eps.
  python3 -B reproduce_tie_dfr.py search [JOBS]
      The same two chains over every (l1, l0) of the post-rejection domain of Sec. V-B.5 (p. 19):
      l0 <= gamma, l0 <= l1 < 2 l0 (so l1 < L_bd), with q = 2^80 for every pair, which can only
      overstate a pair whose q_bd is smaller.  Reports both maximising pairs and the largest
      tie-safe CDFR bound against eps.
  python3 -B reproduce_tie_dfr.py estimate LOW7_CSV MCFILE...
      Monte Carlo estimate (NGCC_LONG=1) of the TriQ-KEM-128 (13, 7) attack DFR for one message and for
      the envelope with a = 127 on every block.

Reading of Sec. V-B.3 used for the attack model (Table 8 does not state every step): the non-dense part
x r2' + y r1 + e is a BSC whose x r2' term has weight wr - l0 (Lemma V.3 with Eq. (5)); the occupancy
profile is the Poisson(wx/n1) rounding with sum n1 and sum b = wx.  At TriQ-KEM-128 this reproduces
2^-116.01 against Table 8's 2^-114.32; the tie shift is computed inside the reproduction and is applied
both to the reproduction and to the published value.
"""
import sys, random
from fractions import Fraction
from math import comb, log2
from decimal import Decimal, Context, ROUND_FLOOR, ROUND_CEILING

PREC = 60
LO = Context(prec=PREC, rounding=ROUND_FLOOR, Emin=-10 ** 9, Emax=10 ** 9)
HI = Context(prec=PREC, rounding=ROUND_CEILING, Emin=-10 ** 9, Emax=10 ** 9)


class Iv:
    __slots__ = ('lo', 'hi')

    def __init__(self, lo, hi):
        self.lo, self.hi = lo, hi

    @staticmethod
    def of(x):
        x = Fraction(x)
        n, d = Decimal(x.numerator), Decimal(x.denominator)
        return Iv(LO.divide(n, d), HI.divide(n, d))

    def __add__(a, b):
        return Iv(LO.add(a.lo, b.lo), HI.add(a.hi, b.hi))

    def __mul__(a, b):
        if isinstance(b, int):
            b = Iv(Decimal(b), Decimal(b))
        return Iv(LO.multiply(a.lo, b.lo), HI.multiply(a.hi, b.hi))

    def one_minus(a):
        return Iv(LO.subtract(Decimal(1), a.hi), HI.subtract(Decimal(1), a.lo))


ZERO, ONE = Iv(Decimal(0), Decimal(0)), Iv(Decimal(1), Decimal(1))


def lg(x):
    e = x.adjusted()
    return log2(float(x.scaleb(-e))) + e * log2(10)


# Table 2/3: n, w = wx = wy = wr, we, n1, k1 (bytes), multiplicity; Table 6 natural DFR; Table 8: (l1, l0),
# Tp,bd, DFR, CDFR; Table 7: T_ISD; target eps exponent (p. 11)
SETS = {
    'TriQ-KEM-128': (16301, 67, 106, 42, 16, 3, '121.90', (13, 7), 32.09, '114.32', '34.32', 146.67, 32),
    'TriQ-KEM-256': (50363, 132, 234, 64, 32, 6, '173.35', (17, 9), 48.32, '165.63', '85.63', 277.04, 64),
    'TriQ-KEM-384': (97651, 196, 350, 108, 48, 7, '209.57', (17, 9), 50.70, '204.93', '124.93', 404.13, 96),
    'TriQ-KEM-512': (157627, 260, 475, 136, 64, 9, '230.00', (17, 9), 52.46, '226.56', '146.56', 532.06, 128),
}


def xor(*ps):
    q = Fraction(0)
    for p in ps:
        q = q * (1 - p) + (1 - q) * p
    return q


def eq5(n, wa, wb):  # Lemma V.2 / Eq. (5): Pr[(a b)_k = 1], wt(a) = wa, wt(b) = wb
    return Fraction(sum(comb(wa, l) * comb(n - wa, wb - l) for l in range(1, min(wa, wb) + 1, 2)), comb(n, wb))


def profile(n1, wx):
    from math import exp, factorial
    mu = wx / n1
    z = [int(round(n1 * exp(-mu) * mu ** b / factorial(b))) for b in range(n1 + 1)]
    while sum(z) > n1:
        z[0] -= 1
    while sum(z) < n1:
        z[0] += 1
    S = sum(b * x for b, x in enumerate(z))
    while S != wx:
        if S < wx:
            b = max(range(len(z) - 1), key=lambda b: z[b] - z[b + 1] if z[b] > 0 else -1e9); z[b] -= 1; z[b + 1] += 1
        else:
            b = max(range(1, len(z)), key=lambda b: z[b] - z[b - 1] if z[b] > 0 else -1e9); z[b] -= 1; z[b - 1] += 1
        S = sum(b * x for b, x in enumerate(z))
    return {b: x for b, x in enumerate(z) if x}


def counts(s):
    n, d, q = 128 * s, 64 * s, 32 * s
    Cd = [comb(d, j) for j in range(d + 1)]
    Cq = [comb(q, j) for j in range(q + 1)]
    N = [sum(Cd[j] * Cd[w - j] for j in range(max(q + 1, w - d), min(d, w) + 1)) for w in range(n + 1)]
    M = [Cd[q] * Cd[w - q] if 0 <= w - q <= d else 0 for w in range(n + 1)]
    T3 = [sum(Cq[j] ** 3 * Cq[w - d + j] for j in range(q + 1) if 0 <= w - d + j <= q) for w in range(n + 1)]
    return n, d, N, M, T3


def fail_profiles(s):
    """Per-weight Pfail(C, w) of Theorem V.4 (spec) and with every tie a failure (union), as intervals."""
    n, d, N, M, T3 = counts(s)
    spec, union = [], []
    for w in range(n + 1):
        c = comb(n, w)
        e2 = min(2 * c, 255 * M[w] + 510 * N[w] + comb(255, 2) * T3[w])  # 2 E_w, capped at 2 C(n, w)
        spec.append(Iv.of(Fraction(e2, 2 * c)))
        union.append(ONE if w >= d else Iv.of(Fraction(min(c, 254 * (N[w] + M[w])), c)))
    return spec, union


def powers(x, m):
    out = [ONE]
    for _ in range(m):
        out.append(out[-1] * x)
    return out


def wdist(n2, p, pb, L):  # Eqs. (8)/(9): L positions at rate pb, n2 - L at rate p
    P, Pb = Iv.of(p), Iv.of(pb)
    pp, qp = powers(P, n2), powers(P.one_minus(), n2)
    pbp, qbp = powers(Pb, L), powers(Pb.one_minus(), L)
    A = [pbp[k] * qbp[L - k] * comb(L, k) for k in range(L + 1)]
    B = [pp[k] * qp[n2 - L - k] * comb(n2 - L, k) for k in range(n2 - L + 1)]
    out = [ZERO] * (n2 + 1)
    for i, x in enumerate(A):
        for j, y in enumerate(B):
            out[i + j] = out[i + j] + x * y
    return out


def block(fp, wd):
    tot = ZERO
    for f, x in zip(fp, wd):
        tot = tot + f * x
    return tot


def tail_mixed(pr, prof, t):  # Theorem V.6: Pr[e_rm > t], prod_b (1 - p_b + p_b z)^zeta_b
    poly = [ONE]
    for b, z in prof.items():
        for _ in range(z):
            new = [ZERO] * (len(poly) + 1)
            for j, v in enumerate(poly):
                new[j] = new[j] + v * pr[b].one_minus()
                new[j + 1] = new[j + 1] + v * pr[b]
            poly = new
    tot = ZERO
    for v in poly[t + 1:]:
        tot = tot + v
    return tot


def model(name):
    n, w, we, n1, k1, s, nat, (l1, l0), tpbd, t8dfr, t8cdfr, tisd, eps = SETS[name]
    t = (n1 - k1) // 2
    pu = eq5(n, w, w)
    p = xor(pu, pu, Fraction(we, n))                       # Lemma V.3, honest
    pa = xor(eq5(n, w, w - l0), pu, Fraction(we, n))       # non-dense part, x r2' of weight wr - l0
    pl = Fraction(l0, l1)
    pb = pl * (1 - pa) + pa * (1 - pl)
    return n, w, we, n1, k1, s, nat, l1, l0, tpbd, t8dfr, t8cdfr, tisd, eps, t, p, pa, pb


def bounds():
    bad = 0
    for name in SETS:
        n, w, we, n1, k1, s, nat, l1, l0, tpbd, t8dfr, t8cdfr, tisd, eps, t, p, pa, pb = model(name)
        n2 = 128 * s
        spec_f, union_f = fail_profiles(s)
        # control: Table 6 natural DFR
        prm = block(spec_f, wdist(n2, p, p, 0))
        nat_d = tail_mixed({0: prm}, {0: n1}, t)
        nat_ok = '%.2f' % -lg(nat_d.hi) == nat and '%.2f' % -lg(nat_d.lo) == nat
        bad |= not nat_ok
        # attack model at the maximising (l1, l0) of Table 8
        prof = profile(n1, w)
        sp, un = {}, {}
        for b in prof:
            wd = wdist(n2, pa, pb, min(b * l1, n2))
            sp[b], un[b] = block(spec_f, wd), block(union_f, wd)
        d_sp, d_un = tail_mixed(sp, prof, t), tail_mixed(un, prof, t)
        shift_lo = lg(d_un.lo) - lg(d_sp.hi)
        assert tisd - tpbd >= 80  # q_bd = min(2^80, 2^(T_ISD - Tp,bd)) = 2^80
        q = Fraction(2 ** 80)
        x_lo, x_hi = q * Fraction(d_un.lo), q * Fraction(d_un.hi)
        cdfr_lo = x_lo * (1 - x_hi / 2)                      # 1 - (1 - D)^q >= qD (1 - qD/2)
        own_miss = cdfr_lo > Fraction(1, 2 ** eps)
        anch = -float(t8cdfr) + shift_lo                       # published CDFR moved by the shift
        anch_miss = anch > -eps
        own_hi = lg(HI.multiply(Decimal(2 ** 80), d_un.hi))
        own_meet = own_hi < -eps
        anch_meet = -float(t8cdfr) + (lg(d_un.hi) - lg(d_sp.lo)) < -eps
        print('%s natural DFR (Table 6 control): [2^-%.4f, 2^-%.4f], Table 6 2^-%s %s' % (
            name, -lg(nat_d.hi), -lg(nat_d.lo), nat, 'reproduced' if nat_ok else 'NOT reproduced'))
        print('%s attack (%d,%d), p=%.6f pb=%.6f profile %s: Theorem V.4 chain 2^%.2f (Table 8 2^-%s); every tie a failure 2^%.2f, '
              'shift at least %+.2f bits; tie-safe CDFR bound with q = 2^80: 2^%.2f in this reproduction (lower end of its rounding interval), Table 8 2^-%s moved by the shift (an extrapolation) 2^%.2f; target 2^-%d'
              % (name, l1, l0, float(pa), float(pb), prof, lg(d_sp.lo), t8dfr, lg(d_un.lo), shift_lo,
                 lg(Decimal(cdfr_lo.numerator) / Decimal(cdfr_lo.denominator)), t8cdfr, anch, eps))
        print('RESULT %s nat_ok=%d repro=%.2f union=%.2f shift=%.2f own_cdfr=%.2f anchored_cdfr=%.2f eps=%d own_miss=%d anchored_miss=%d own_meet=%d anchored_meet=%d'
              % (name, nat_ok, lg(d_sp.lo), lg(d_un.lo), shift_lo, lg(Decimal(cdfr_lo.numerator) / Decimal(cdfr_lo.denominator)),
                 anch, eps, own_miss, anch_miss, own_meet, anch_meet))
    return 1 if bad else 0


GAMMA = {'TriQ-KEM-128': 7, 'TriQ-KEM-256': 9, 'TriQ-KEM-384': 9, 'TriQ-KEM-512': 9}   # Table 8 (L_bd, gamma)


def pair_bounds(job):
    name, l1, l0 = job
    n, w, we, n1, k1, s = SETS[name][:6]
    t = (n1 - k1) // 2
    pu = eq5(n, w, w)
    pa = xor(eq5(n, w, w - l0), pu, Fraction(we, n))
    pl = Fraction(l0, l1)
    pb = pl * (1 - pa) + pa * (1 - pl)
    n2 = 128 * s
    spec_f, union_f = fail_profiles(s)
    prof = profile(n1, w)
    sp, un = {}, {}
    for b in prof:
        wd = wdist(n2, pa, pb, min(b * l1, n2))
        sp[b], un[b] = block(spec_f, wd), block(union_f, wd)
    return name, l1, l0, lg(tail_mixed(sp, prof, t).hi), lg(tail_mixed(un, prof, t).hi)


def search(jobs):
    from multiprocessing import Pool
    work = [(name, l1, l0) for name in SETS for l0 in range(1, GAMMA[name] + 1) for l1 in range(l0, 2 * l0)]
    with Pool(jobs) as pool:
        res = pool.map(pair_bounds, work, chunksize=1)
    for name in SETS:
        eps = SETS[name][12]
        rows = [r for r in res if r[0] == name]
        ms = max(rows, key=lambda r: r[3])
        mu = max(rows, key=lambda r: r[4])
        cdfr = mu[4] + 80
        print('%s search over %d pairs: Theorem V.4 chain maximised at (%d,%d), 2^%.2f; every tie a failure maximised at (%d,%d), '
              'DFR bound 2^%.2f, tie-safe CDFR bound with q = 2^80 for every pair 2^%.2f (upper end); target 2^-%d'
              % (name, len(rows), ms[1], ms[2], ms[3], mu[1], mu[2], mu[4], cdfr, eps))
        print('SEARCH %s pairs=%d spec_argmax=%d,%d union_argmax=%d,%d cdfr_hi=%.2f eps=%d meet=%d'
              % (name, len(rows), ms[1], ms[2], mu[1], mu[2], cdfr, eps, cdfr < -eps))
    return 0


def estimate(low7_csv, files):
    """TriQ-KEM-128 (13, 7): per-weight failure probabilities from the Monte Carlo counts inside the
    simulated window, the per-a union bound (254 N_w + 2a M_w) / C(n2, w) below it (within 0.1% of the
    exact value there), 1 for w >= d;
    the dense-interval profile is placed on the blocks uniformly at random (20000 placements)."""
    name = 'TriQ-KEM-128'
    n, w, we, n1, k1, s, nat, l1, l0, tpbd, t8dfr, t8cdfr, tisd, eps, t, p, pa, pb = model(name)
    n2, d = 128 * s, 64 * s
    _, _, N, M, _ = counts(s)
    mc = {}
    for f in files:
        for line in open(f):
            v = line.split()
            if len(v) == 130:
                mc[int(v[0])] = (int(v[1]), [int(x) for x in v[2:]])
    prof = profile(n1, w)
    pa_f, pb_f = float(pa), float(pb)
    spec_f, _ = fail_profiles(s)
    blk, spb = {}, {}
    for b in prof:
        L = min(b * l1, n2)
        A = [comb(L, k) * pb_f ** k * (1 - pb_f) ** (L - k) for k in range(L + 1)]
        B = [comb(n2 - L, k) * pa_f ** k * (1 - pa_f) ** (n2 - L - k) for k in range(n2 - L + 1)]
        wd = [0.0] * (n2 + 1)
        for i, x in enumerate(A):
            for j, y in enumerate(B):
                wd[i + j] += x * y
        spb[b] = sum(float(spec_f[x].lo) * wd[x] for x in range(n2 + 1))
        row = []
        for a in range(128):
            tot = 0.0
            for x in range(n2 + 1):
                if x >= d:
                    f = 1.0
                elif x in mc:
                    f = mc[x][1][a] / mc[x][0]
                else:
                    f = min(1.0, (254 * N[x] + 2 * a * M[x]) / comb(n2, x))
                tot += f * wd[x]
            row.append(tot)
        blk[b] = row

    def tail(ps):
        g = [1.0] + [0.0] * (t + 1)
        for q in ps:
            h = [x * (1 - q) for x in g]
            for k in range(t + 1):
                h[k + 1] += g[k] * q
            h[t + 1] += g[t + 1] * q
            g = h
        return g[t + 1]
    a_list = [int(x) for x in low7_csv.split(',')]
    types = [b for b, z in prof.items() for _ in range(z)]
    rng = random.Random(1)
    acc, R = 0.0, 20000
    for _ in range(R):
        rng.shuffle(types)
        acc += tail([blk[b][a] for b, a in zip(types, a_list)])
    spec = tail([spb[b] for b in types])
    env = tail([blk[b][127] for b in types])
    m = acc / R
    print('ESTIMATE %s (13,7) spec_repro_log2=%.2f message_log2=%.2f (%+.2f) envelope_log2=%.2f (%+.2f) blocks_a127=%d weights_simulated=%d'
          % (name, log2(spec), log2(m), log2(m / spec), log2(env), log2(env / spec), sum(a == 127 for a in a_list), len(mc)))
    print('ESTIMATE %s CDFR with q = 2^80 moved from Table 8: message 2^%.2f, envelope 2^%.2f, target 2^-%d'
          % (name, -float(t8cdfr) + log2(m / spec), -float(t8cdfr) + log2(env / spec), eps))
    return 0


if __name__ == '__main__':
    if sys.argv[1] == 'bounds':
        sys.exit(bounds())
    if sys.argv[1] == 'search':
        sys.exit(search(int(sys.argv[2]) if len(sys.argv) > 2 else 2))
    if sys.argv[1] == 'estimate':
        sys.exit(estimate(sys.argv[2], sys.argv[3:]))
    sys.exit(2)
