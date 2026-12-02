"""kem-36-12: combine near-codeword probe output into a decoding-failure lower bound.

Reads lines `MODE R ELL TRIALS COUNT` from the probe (stdin), and for each
submitted TRIKE set:
  - checks the controls (sanity weight D, no honest failure);
  - checks the analytic distribution zeta(l) of the largest overlap between an
    honest error vector and the 3R near codewords (Eq. 1 of ePrint 2026/2935)
    against the measured histogram;
  - forms DFR >= sum_l zeta(l) * eps(l), with eps(l) the 95% Clopper-Pearson
    lower limit of the measured failure rate at overlap l (Eq. 3 of the paper),
  - and compares the bound with the DFR stated in Table 1 of the specification.
Prints `ATTACK kem-36-12 TRIKE-x CONFIRMED` when the bound exceeds the stated DFR.
"""
import collections
import math
import sys

# set: (r, column weight d, error weight t, stated DFR exponent) from spec Table 1
SETS = {15581: ('TRIKE-2', 35, 263, 128), 35363: ('TRIKE-5', 55, 429, 256),
        69691: ('TRIKE-7', 83, 659, 384), 114043: ('TRIKE-9', 111, 877, 512)}


def lnc(n, k):
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def zeta(r, d, t):
    """P(largest overlap with any of the 3r near codewords = l), Eq. 1."""
    n = 3 * r
    psi = [math.exp(lnc(d, l) + lnc(n - d, t - l) - lnc(n, t)) for l in range(d + 1)]
    tail = [sum(psi[l + 1:]) for l in range(d + 1)]
    out = {}
    for l in range(1, d + 1):
        a = n * math.log1p(-tail[l]) if tail[l] < 1 else -math.inf
        b = n * math.log1p(-tail[l - 1]) if tail[l - 1] < 1 else -math.inf
        if b == -math.inf:
            out[l] = math.exp(a) if a > -math.inf else 0.0
        elif a - b > 700:
            out[l] = math.exp(a)
        else:
            out[l] = math.exp(b) * math.expm1(a - b)
    return out


def cp_lower(k, n, alpha=0.05):
    """One-sided Clopper-Pearson lower limit for k successes in n trials."""
    if k == 0:
        return 0.0
    def upper_tail(p):
        lp, lq = math.log(p), math.log1p(-p)
        return sum(math.exp(lnc(n, i) + i * lp + (n - i) * lq) for i in range(k, n + 1))
    lo, hi = 1e-15, k / n
    for _ in range(200):
        mid = (lo + hi) / 2
        if upper_tail(mid) < alpha:
            lo = mid
        else:
            hi = mid
    return lo


def main():
    data = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, 0]))
    sanity = collections.defaultdict(set)
    for line in sys.stdin:
        f = line.split()
        if len(f) != 5:
            continue
        mode, r, ell, n, c = f[0], int(f[1]), int(f[2]), int(f[3]), int(f[4])
        if mode == 'sanity':
            sanity[r].add(c)
            continue
        cell = data[(mode, r)][ell]
        if mode == 'ovl':
            cell[0] += c  # histogram count for largest overlap ell
        else:
            cell[0] += n
            cell[1] += c
    ok = True
    for r, (name, d, t, lam) in SETS.items():
        if not any(k[1] == r for k in data):
            continue
        z = zeta(r, d, t)
        print(f'{name}: r={r} d={d} t={t}, stated DFR 2^-{lam}')
        if sanity[r] != {d}:
            print(f'  sanity: near-codeword syndrome weights {sorted(sanity[r])}, expected {{{d}}}')
            ok = False
        else:
            print(f'  sanity: a full near codeword has syndrome weight {d}')
        for mode in ('e2e', 'ctl'):
            n, fl = data[(mode, r)][0]
            if n:
                print(f'  control {mode}: {fl} failures in {n} honest decodings')
                ok &= fl == 0
        nov = sum(v[0] for v in data[('ovl', r)].values())
        if nov:
            parts = []
            for l in sorted(data[('ovl', r)]):
                obs, exp = data[('ovl', r)][l][0], nov * z.get(l, 0.0)
                parts.append(f'{l}:{obs}/{exp:.1f}')
                if exp >= 25 and abs(obs - exp) > 5 * math.sqrt(exp):
                    ok = False
            print(f'  largest overlap of {nov} honest errors, observed/predicted: ' + ' '.join(parts))
        bound = 0.0
        for l in sorted(data[('nc', r)]):
            n, fl = data[('nc', r)][l]
            lo = cp_lower(fl, n)
            bound += z[l] * lo
            term = f'2^{math.log2(z[l] * lo):.1f}' if lo else '0'
            print(f'  overlap {l}: {fl}/{n} failures (95% lower {lo:.3g}), zeta 2^{math.log2(z[l]):.1f}, term {term}')
        if bound <= 0:
            print(f'ATTACK kem-36-12 {name} NOT-CONFIRMED: no near-codeword failures measured')
            ok = False
            continue
        lb = math.log2(bound)
        verdict = 'CONFIRMED' if lb > -lam else 'NOT-CONFIRMED'
        ok &= verdict == 'CONFIRMED'
        print(f'ATTACK kem-36-12 {name} {verdict}: DFR >= 2^{lb:.1f} (95% lower limits), stated 2^-{lam}; '
              f'expected failures in 2^80 decapsulations >= 2^{80 + lb:.1f}')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
