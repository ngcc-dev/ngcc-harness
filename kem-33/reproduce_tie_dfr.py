"""QUBE: Table 7 from Propositions 2-5 (physical pp. 15-16) and the same chain with every tie counted
as a decoding failure, in directed-rounding decimal arithmetic (standard library only).

  python3 -B reproduce_tie_dfr.py bounds
      Table 7 reproduction (interval) and the count-every-tie bound for every set.
  python3 -B reproduce_tie_dfr.py estimate SET LOW7_CSV MCFILE...
      Monte Carlo estimate (NGCC_LONG=1) of the counted event for one message (LOW7_CSV = the low 7 bits
      of its Reed-Solomon symbols) and for the envelope with a = 127 on every block.

Block model (Prop. 4): uniform error positions given the weight, weight ~ Bin(n2, p_hat).  For a block whose
sent byte has low 7 bits a, the decoder fails only if some weight-d codeword c' has d(e, c') <= wt(e)
(wt(e) < d), or wt(e) >= d; counting every such codeword gives the union bound 254 (N_w + M_w) / C(n2, w).
"""
import sys
from fractions import Fraction
from math import comb, log2
from decimal import Decimal, Context, ROUND_FLOOR, ROUND_CEILING

PREC = 60
LO = Context(prec=PREC, rounding=ROUND_FLOOR, Emin=-10 ** 9, Emax=10 ** 9)
HI = Context(prec=PREC, rounding=ROUND_CEILING, Emin=-10 ** 9, Emax=10 ** 9)


class Iv:
    """Interval [lo, hi] of non-negative reals with outward (directed) rounding."""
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


ZERO = Iv(Decimal(0), Decimal(0))


def lg(x):
    """log2 of a positive Decimal (display only)."""
    e = x.adjusted()
    return log2(float(x.scaleb(-e))) + e * log2(10)


# Table 1 (r, wx, wy, wf, wg, we), Table 2 (n1, k1, multiplicity), Table 7 (DFR level), security level
SETS = {
    'QUBE-128': ((13109, 74, 76, 29, 27, 83), (34, 16, 3), '137.5', 128),
    'QUBE-192': ((25357, 110, 113, 43, 39, 121), (66, 24, 3), '200.1', 192),
    'QUBE-256': ((41651, 146, 151, 57, 52, 162), (108, 32, 3), '264.3', 256),
    'QUBE-384': ((82757, 219, 226, 85, 78, 244), (128, 48, 5), '392.4', 384),
    'QUBE-512': ((135851, 291, 301, 113, 103, 324), (150, 64, 7), '520.6', 512),
}


def ptilde(r, wu, wv):  # Proposition 2
    s = sum(comb(r, t) * comb(r - t, wu - t) * comb(r - wu, wv - t) for t in range(1, min(wu, wv) + 1, 2))
    return Fraction(s, comb(r, wu) * comb(r, wv))


def xor(*ps):  # Proposition 3
    q = Fraction(0)
    for p in ps:
        q = q * (1 - p) + (1 - q) * p
    return q


def p_hat(r, wx, wy, wf, wg, we):
    return xor(ptilde(r, wx, wf), ptilde(r, wx, wf), ptilde(r, wy, wg), Fraction(we, r))


def counts(s):
    n, d, q = 128 * s, 64 * s, 32 * s
    Cd = [comb(d, j) for j in range(d + 1)]
    Cq = [comb(q, j) for j in range(q + 1)]
    N = [sum(Cd[j] * Cd[w - j] for j in range(max(q + 1, w - d), min(d, w) + 1)) for w in range(n + 1)]
    M = [Cd[q] * Cd[w - q] if 0 <= w - q <= d else 0 for w in range(n + 1)]
    T3 = [sum(Cq[j] ** 3 * Cq[w - d + j] for j in range(q + 1) if 0 <= w - d + j <= q) for w in range(n + 1)]
    return n, d, N, M, T3


def block_bounds(s, p):
    """Return (spec, union) per-block failure intervals.  spec: C_i of Prop. 4 (random-tie factor 1/2);
    union: every tie counted as a failure."""
    n, d, N, M, T3 = counts(s)
    P, Q = Iv.of(p), Iv.of(p).one_minus()
    pw, qw = [Iv(Decimal(1), Decimal(1))], [Iv(Decimal(1), Decimal(1))]
    for _ in range(n):
        pw.append(pw[-1] * P); qw.append(qw[-1] * Q)
    spec, union = ZERO, ZERO
    half = Iv(Decimal('0.5'), Decimal('0.5'))
    for w in range(n + 1):
        t = pw[w] * qw[n - w]
        c2 = min(2 * comb(n, w), 255 * M[w] + 510 * N[w] + comb(255, 2) * T3[w])  # 2 C_w
        spec = spec + t * c2 * half
        u = comb(n, w) if w >= d else min(comb(n, w), 254 * (N[w] + M[w]))
        union = union + t * u
    return spec, union


def rs_tail(b, n1, delta):  # Proposition 5
    nb = b.one_minus()
    tot = ZERO
    for j in range(delta + 1, n1 + 1):
        x = Iv(Decimal(comb(n1, j)), Decimal(comb(n1, j)))
        for _ in range(j):
            x = x * b
        for _ in range(n1 - j):
            x = x * nb
        tot = tot + x
    return tot


def bounds():
    bad = 0
    for name, (prm, (n1, k1, s), table, lam) in SETS.items():
        delta = (n1 - k1) // 2
        p = p_hat(*prm)
        spec, union = block_bounds(s, p)
        d_spec, d_union = rs_tail(spec, n1, delta), rs_tail(union, n1, delta)
        ls_lo, ls_hi = -lg(d_spec.hi), -lg(d_spec.lo)
        trunc = lambda x: '%.1f' % (int(x * 10) / 10)
        ok_table = trunc(ls_lo) == table and trunc(ls_hi) == table
        target = Fraction(1, 2 ** lam)
        misses = Fraction(d_union.lo) > target
        meets = Fraction(d_union.hi) < target
        print('%s p_hat=%.6f n1=%d delta=%d multiplicity=%d: Prop. 4/5 DFR in [2^-%.4f, 2^-%.4f] (Table 7 %s: %s); '
              'every tie a failure: block in [2^%.4f, 2^%.4f], DFR in [2^%.4f, 2^%.4f]; target 2^-%d: %s'
              % (name, float(p), n1, delta, s, ls_lo, ls_hi, table, 'reproduced' if ok_table else 'NOT reproduced',
                 lg(union.lo), lg(union.hi), lg(d_union.lo), lg(d_union.hi), lam,
                 'MISSED' if misses else ('met' if meets else 'undecided')))
        print('RESULT %s table_ok=%d union_lo_log2=%.4f target=%d missed=%d met=%d spec_log2=%.4f'
              % (name, ok_table, lg(d_union.lo), lam, misses, meets, -ls_hi))
        bad |= not ok_table
    return 1 if bad else 0


def estimate(name, low7_csv, files):
    """Monte Carlo estimate; per-weight failure probabilities from the counts in files inside the
    simulated window, the per-a union bound (254 N_w + 2a M_w) / C(n2, w) below it (within 0.1% of the
    exact value there), 1 for w >= d."""
    prm, (n1, k1, s), table, lam = SETS[name]
    delta = (n1 - k1) // 2
    p = float(p_hat(*prm))
    n, d, N, M, T3 = counts(s)
    mc = {}
    for f in files:
        for line in open(f):
            v = line.split()
            if len(v) == 130:
                mc[int(v[0])] = (int(v[1]), [int(x) for x in v[2:]])
    from math import lgamma, exp, log
    lw = [lgamma(n + 1) - lgamma(w + 1) - lgamma(n - w + 1) + w * log(p) + (n - w) * log(1 - p) for w in range(n + 1)]
    prob = [exp(x) for x in lw]
    blk = []
    for a in range(128):
        tot = 0.0
        for w in range(n + 1):
            if w >= d:
                f = 1.0
            elif w in mc:
                f = mc[w][1][a] / mc[w][0]
            else:
                f = min(1.0, (254 * N[w] + 2 * a * M[w]) / comb(n, w))
            tot += f * prob[w]
        blk.append(tot)

    def tail(ps):
        g = [1.0] + [0.0] * (delta + 1)
        for q in ps:
            h = [x * (1 - q) for x in g]
            for k in range(delta + 1):
                h[k + 1] += g[k] * q
            h[delta + 1] += g[delta + 1] * q
            g = h
        return g[delta + 1]
    a_list = [int(x) for x in low7_csv.split(',')]
    m_est, env = tail([blk[a] for a in a_list]), tail([blk[127]] * n1)
    print('ESTIMATE %s message_log2=%.2f envelope_log2=%.2f blocks_a127=%d weights_simulated=%d'
          % (name, log2(m_est), log2(env), sum(a == 127 for a in a_list), len(mc)))
    return 0


if __name__ == '__main__':
    if sys.argv[1] == 'bounds':
        sys.exit(bounds())
    if sys.argv[1] == 'estimate':
        sys.exit(estimate(sys.argv[2], sys.argv[3], sys.argv[4:]))
    sys.exit(2)
