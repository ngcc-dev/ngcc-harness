"""sign-08-9 helper.

  check IMPLDIR          every DARTS sampler table equals the reference DARTS128
                         table; fit it to half-Gaussian interval and point masses
  control IN OUT         write a copy of sampler.c whose table holds point masses
  combine                read driver lines from stdin and print the verdict
"""
import math
import os
import re
import sys

def table(path):
    src = open(path, encoding='utf-8', errors='replace').read().replace('\r', '')
    m = re.search(r'static const uint32_t CDT\[CDTLEN\]\s*=\s*\{([^}]*)\}', src)
    if m:
        return [int(v) for v in m.group(1).split(',') if v.strip()]
    m = re.search(r'CDT_avx\s*=\s*\{\s*\.arr\s*=\s*\{([^}]*)\}', src)
    if m:  # AVX2 copy: pairs repeated four times
        v = [int(x) for x in m.group(1).split(',') if x.strip()]
        return [v[i] for i in range(len(v)) if i % 8 < 2]
    return None


def fit(tab, model):
    n = len(tab)
    def resid(s):
        w = model(s, n + 1); tot = sum(w); c = 0; r = []
        for k in range(n):
            c += w[k] / tot
            r.append(65536 * c - tab[k])
        return max(abs(x) for x in r)
    lo, hi = 5.0, 40.0
    for _ in range(200):
        xs = [lo + (hi - lo) * k / 50 for k in range(51)]
        e, x = min((resid(s), s) for s in xs)
        step = (hi - lo) / 50
        lo, hi = x - step, x + step
    return x, e


def point(s, n):
    return [math.exp(-x * x / (2 * s * s)) for x in range(n)]


def interval(s, n):
    r2 = s * math.sqrt(2)
    return [math.erf((x + 1) / r2) - math.erf(x / r2) for x in range(n)]


def check(impl):
    files = sorted(os.path.join(d, f) for d, _, fs in os.walk(impl) for f in fs
                   if f in ('sampler.c', 'samplerx4.c'))
    ref = table(os.path.join(impl, 'Reference_Implementation/DARTS128/sampler.c'))
    plain = sum(1 for f in files if f.endswith('/sampler.c'))
    for f in files:
        if table(f) != ref:
            print(f'NOT CONFIRMED sign-08-9: table differs in {f}')
            return 1
    print(f'source: one 64-entry table in all {plain} sampler.c and {len(files) - plain} samplerx4.c copies')
    si, ei = fit(ref, interval)
    sp, ep = fit(ref, point)
    print(f'table: interval masses fit at sigma {si:.4f} within {ei:.2f} units of 2^-16; '
          f'best point-mass fit (sigma {sp:.4f}) misses by {ep:.1f}')
    return 0 if ei < 2 and ep > 50 and abs(si - 16) < 0.01 else 1


def control(src_path, out_path):
    src = open(src_path, encoding='utf-8', errors='replace').read()
    w = point(16.0, 65); z = sum(w); c = 0.0; th = []
    for k in range(64):
        c += w[k] / z
        th.append(min(65534, max(0, round(c * 65536) - 1)))
    new = 'static const uint32_t CDT[CDTLEN] = {\n' + ', '.join(map(str, th)) + '\n};'
    out, k = re.subn(r'static const uint32_t CDT\[CDTLEN\] = \{[^}]*\};', new, src)
    if k != 1:
        return 1
    open(out_path, 'w', encoding='utf-8').write(out)
    return 0


def combine():
    acc = {}
    for line in sys.stdin:
        f = line.split()
        if len(f) != 7:
            continue
        arm, mode, n, s, ss, signed, ok = f[0], f[1], int(f[2]), float(f[3]), float(f[4]), int(f[5]), int(f[6])
        a = acc.setdefault((arm, mode), [0, 0.0, 0.0, 0, 0])
        a[0] += n; a[1] += s; a[2] += ss; a[3] += signed; a[4] += ok
    good = True
    for mode, what in (('mask', 'masks'), ('sig', 'signatures')):
        z = {}
        for arm in ('archived', 'control'):
            n, s, ss, cnt, ok = acc[(arm, mode)]
            mean = s / n; se = math.sqrt((ss / n - mean * mean) / n); z[arm] = mean / se
            extra = f', {ok} of {cnt} verified' if mode == 'sig' else ''
            print(f'  {arm:8s} {what}: {cnt}{extra}, {n} pairs, E[cos 4theta] {mean:+.5f} (SE {se:.5f}, z {z[arm]:+.1f})')
            if mode == 'sig' and ok != cnt:
                good = False
        hit = z['archived'] > 6 and abs(z['control']) < 4
        good &= hit
        print(f'ATTACK sign-08-9 DARTS128 {what} {"CONFIRMED" if hit else "NOT-CONFIRMED"}: '
              f'archived table z {z["archived"]:+.1f}, point-mass control z {z["control"]:+.1f}')
    return 0 if good else 1


if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'check':
        sys.exit(check(sys.argv[2]))
    if cmd == 'control':
        sys.exit(control(sys.argv[2], sys.argv[3]))
    sys.exit(combine())
