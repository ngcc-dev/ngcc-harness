#!/usr/bin/env python3
"""kem-40-8 (by Hugo Louiso and Jintai Ding, PQC-X, with AI assistance; GitHub issue #64, finding 8).

YuanYang.KEM: the overflow locator accepts wrong shifts; with them the estimated failure rate is 18 to 59 bits above Table 1.

When one coefficient of the decryption polynomial overflows, ErrCorrection must find its position j.
Algorithm 6 (line 8) keeps every shift i with <u, fbar X^i> = Hamming(u), where fbar = f^-1 mod (p, 2)
and u is the high half of t' = m + fbar X^j. That equality holds as soon as the support of u is
contained in the support of fbar X^i: a containment test, where Algorithm 5 (line 5) tests the
equality High(m') = 0. Every shift that passes is added to a', so one wrong shift that passes makes the
correction wrong. Section 5.5 counts only the event of two overflows.

This script
 1. checks that the six submitted kem.c apply the same test and OR the indices of the shifts that pass;
 2. reads d, q, k and the sampling tables from the submitted sources, checks that the tables are those
    of Table 2 of the specification, and that a coefficient of f is odd with probability exactly 1/2, so
    that fbar is uniform over the vectors of odd weight;
 3. writes the probability that the wrong shift j + delta passes as a product over the chains
    t -> t - delta of the high half, (L + 2) / 2^(L + 1) for a chain of L steps, and checks it for
    every delta, as an equality of integers, by running lines 3 to 8 of Algorithm 6 on all 2^16 vectors
    of n = d/2 = 16;
 4. runs Algorithm 6 on random keys at d = 64 and d = 128 (f drawn from the table of the level 128 set,
    one overflow at a random position) and compares the mean number of wrong shifts that pass with the
    sum of those probabilities;
 5. recomputes the overflow probability of one coefficient: with the Gaussian model of section 5.5 and
    the values of Table 1, which gives the failure rates Table 1 publishes to about a bit, and with the
    exact law of the tables (Chernoff upper bound, and a saddle-point estimate that an exact convolution
    of the same law reproduces to 0.001 bit);
 6. multiplies: failure rate = d * P(one given coefficient overflows) * P(a wrong shift passes).
    This takes the two events as independent. Both depend on f (the shift test on its parities, the
    overflow on its magnitudes), so the product is an estimate; the joint probability is not computed.

The rates are those of the specified scheme. The submitted code does not add the error e (kem-40-1);
for the 512 set the script also gives the rate without e. For the two other sets the code has the
rounding defects of kem-40-4 as well, which are not modelled here.

Standard library only. It runs the locator of Algorithm 6 on bit vectors and evaluates the noise model;
it does not build or run the submitted code.

Run from the harness root as `python3 kem-40/reproduce_overflow_locator.py`, or give the candidate
directory as the first argument. It takes a few seconds.
"""
from math import erfc, exp, gcd, log, log2, pi, sqrt
from pathlib import Path
import random
import re
import sys

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent
# Table 1: sigma_f, sigma_s^2, sigma_e^2 and log2 of the decryption failure rate
TABLE1 = {512: (1.69, 3.0, 2.5, -130.5), 1024: (1.60, 2.0, 1.6, -270.2), 2048: (1.49, 2.0, 1.0, -531.5)}
# Table 2: the tables of sigma_f, sigma_s and sigma_e
TABLE2 = {512: ([30, 81, 111, 123, 127], [30, 79, 109, 123, 127], [32, 85, 114, 125]),
          1024: ([32, 85, 114, 125], [36, 92, 119, 127], [40, 99, 122, 127]),
          2048: ([34, 89, 117, 126], [36, 92, 119, 127], [51, 113, 127])}
# log2 of: P(a wrong shift passes), P(one coefficient overflows), the failure rate
EXPECTED = {512: (-49.0, -72.7, -112.8), 1024: (-102.2, -144.9, -237.1), 2048: (-208.4, -275.5, -472.9)}
LOCATOR = re.compile(r"for\s*\(\s*int\s+i\s*=\s*1\s*;\s*i\s*<\s*h\s*;\s*i\+\+\s*\)\s*\{\s*"
                     r"int32_t\s+dotp\s*=\s*sk->tmp\[h-i\]\s*\+\s*sk->tmp\[2\*h-i\]\s*;\s*"
                     r"int\s+ok\s*=\s*dotp\s*==\s*hamming\s*;\s*overflow\s*\|=\s*ok\s*\*\s*i\s*;\s*\}")

popcount = int.bit_count if hasattr(int, "bit_count") else lambda x: bin(x).count("1")


# ---- the submitted sources

def locator_lines():
    """Line of the test in each kem.c, or None where the loop of the locator is not found."""
    found = {}
    for path in sorted((ROOT / "Implementations").glob("*/yuanyang-*/kem.c")):
        text = path.read_text()
        match = LOCATOR.search(text)
        where = text[:match.start() + match.group(0).index("int ok")].count("\n") + 1 if match else None
        found[f"{path.parent.parent.name}/{path.parent.name}"] = where
    return found


def read_set(d):
    """d, q, k and the three tables (f, s, e) of one set, from its reference sources."""
    tree = ROOT / "Implementations" / "Reference_Implementation" / f"yuanyang-{d}"
    header, kem, keygen = ((tree / name).read_text() for name in ("params.h", "kem.c", "kem-keygen.c"))
    define = lambda key: int(re.search(rf"#define\s+YUANYANG_{key}\s+(\d+)", header).group(1))
    logd = define("LOGD")
    scale = re.search(r"SCALETAB\[\]\s*=\s*\{([^}]*)\}", kem).group(1).split(",")
    table = lambda text, name: [int(v) for v in re.search(
        rf"YUANYANG_LOGD\s*==\s*{logd}\b[^#]*?\b{name}\[\]\s*=\s*\{{([^}}]*)\}}", text).group(1).split(",")]
    return define("D"), define("Q"), int(scale[logd - 9]), [table(keygen, "gauss"), table(kem, "sgauss"),
                                                            table(kem, "egauss")]


def magnitudes(table):
    """Algorithm 1: the magnitude is the number of entries <= r, for the 128 values of r."""
    return [sum(entry <= r for entry in table) for r in range(128)]


def table_law(table):
    law = {}
    for v in magnitudes(table):
        for value in (v, -v):
            law[value] = law.get(value, 0.0) + 1 / 256
    return law


# ---- the locator

def wrong_shift(n, delta):
    """P(the shift j + delta passes) = numerator / 2^exponent, for uniform bits.

    With x = fbar X^j the shift passes iff x[t] <= x[t - delta] for every t of the high half. These
    conditions form chains t -> t - delta -> ... that leave the high half after L steps; the L + 1 bits of
    a chain must be non-decreasing, which L + 2 of their 2^(L + 1) values are.
    """
    half, numerator, exponent, covered = n // 2, 1, 0, 0
    for t in range(half, n):
        if (t + delta) % n >= half:                    # t continues a chain that starts elsewhere
            continue
        steps = 0
        while t >= half:
            t, steps = (t - delta) % n, steps + 1
        numerator, exponent, covered = numerator * (steps + 2), exponent + steps + 1, covered + steps
    assert covered == half                             # the chains cover the high half: there is no cycle
    return numerator, exponent


def log2_wrong_shift_total(n):
    """log2 of the sum over delta of P(the shift j + delta passes): the mean number of wrong shifts."""
    parts = [wrong_shift(n, delta) for delta in range(1, n)]
    top = max(exponent for _, exponent in parts)
    return log2(sum(numerator << (top - exponent) for numerator, exponent in parts)) - top


def passing_shifts(fbar, tprime, n):
    """Lines 3 to 8 of Algorithm 6: the shifts i with <u, fbar X^i> = Hamming(u), and Hamming(u)."""
    mask, half = (1 << n) - 1, n // 2
    u = tprime >> half << half                         # u = t' - Low(t')
    weight = popcount(u)
    return [i for i in range(n) if popcount(u & ((fbar << i | fbar >> (n - i)) & mask)) == weight], weight


def exhaustive(n):
    """Run lines 3 to 8 on every vector fbar of n bits, overflow at j = 0; compare with the chains."""
    counts, odd_counts = [0] * n, [0] * n
    for fbar in range(1 << n):
        shifts, _ = passing_shifts(fbar, fbar, n)      # t' = fbar X^0, the message has no high half
        odd = popcount(fbar) & 1
        for i in shifts:
            counts[i] += 1
            odd_counts[i] += odd
    exact = True
    for delta in range(1, n):
        numerator, exponent = wrong_shift(n, delta)
        exact &= counts[delta] << exponent == numerator << n
        # the keys are the vectors of odd weight: same probability, except for delta = n/2
        exact &= 2 * odd_counts[delta] == (counts[delta] - 1 if delta == n // 2 else counts[delta])
    return exact and counts[0] == 1 << n, sum(counts[1:]) / (1 << n)


def multiply(a, b, n):
    """Product in F2[X]/(X^n + 1), polynomials as integers."""
    r = 0
    while a:
        low = a & -a
        r ^= b * low
        a ^= low
    return (r & ((1 << n) - 1)) ^ (r >> n)


def inverse(a, n):
    """a^(n - 1), the inverse of a unit when n is a power of two (then a^n = a(1) = 1)."""
    result, power = 1, a
    for _ in range(n.bit_length() - 1):
        result, power = multiply(result, power, n), multiply(power, power, n)
    return result


def monte_carlo(d, trials, table, rng):
    """Algorithm 6 on random keys with one overflow: mean number of wrong shifts that pass, and its error."""
    n, values = d // 2, magnitudes(table)
    total = squares = wrong = 0
    for _ in range(trials):
        while True:
            f = rng.choices(values, k=d)               # |f_i|: the sign does not change the parity
            fb = sum(((f[i] + f[i + n]) & 1) << i for i in range(n))   # f mod (p, 2), p = 1 + X^n
            if popcount(fb) & 1:                       # key generation keeps f invertible mod (p, 2)
                break
        fbar = inverse(fb, n)
        assert multiply(fb, fbar, n) == 1
        j, m = rng.randrange(n), rng.getrandbits(n // 2)                # the message sits on the low half
        tprime = multiply(multiply(fb, m, n) ^ (1 << j), fbar, n)       # lines 1 and 2 on t = f m + X^j
        shifts, weight = passing_shifts(fbar, tprime, n)
        assert j in shifts
        total, squares = total + len(shifts) - 1, squares + (len(shifts) - 1) ** 2
        wrong += weight == 0 or shifts != [j]          # a' differs from X^j
    mean = total / trials
    return mean, sqrt((squares / trials - mean * mean) / trials), wrong / trials


# ---- the overflow of one coefficient

def block_law(key_law, other_law, scale=1):
    """Law of scale * (a (y - y') + b (y + y')): y, y' from key_law, a, b from other_law, independent."""
    pairs = {}
    for y1, p1 in key_law.items():
        for y2, p2 in key_law.items():
            pairs[(y1 - y2, y1 + y2)] = pairs.get((y1 - y2, y1 + y2), 0.0) + p1 * p2
    law = {}
    for (minus, plus), pk in pairs.items():
        for a, pa in other_law.items():
            for b, pb in other_law.items():
                value = scale * (a * minus + b * plus)
                law[value] = law.get(value, 0.0) + pk * pa * pb
    return law


def log_mgf(law, theta):
    top = max(theta * v for v in law)
    return top + log(sum(p * exp(theta * v - top) for v, p in law.items()))


def tilted_cumulants(law, theta):
    """Cumulants of order 2, 3 and 4 of the law tilted by exp(theta v)."""
    top = max(theta * v for v in law)
    weights = [(v, p * exp(theta * v - top)) for v, p in law.items()]
    z = sum(w for _, w in weights)
    mean = sum(v * w for v, w in weights) / z
    m2, m3, m4 = (sum((v - mean) ** order * w for v, w in weights) / z for order in (2, 3, 4))
    return m2, m3, m4 - 3 * m2 * m2


def log2_tail(terms, t):
    """log2 of a Chernoff bound and of a saddle-point estimate of P(X >= t), X a sum of integer terms.

    X lives on a lattice of step h. With K the cumulant generating function, theta the minimiser of
    K(theta) - theta t, k2, k3, k4 the cumulants of the tilted law and r = exp(-theta h), the estimate is
        exp(K - theta t) h / ((1 - r) sqrt(2 pi k2))
        * (1 + k4/(8 k2^2) - 5 k3^2/(24 k2^3) - k3 h r/(2 k2^2 (1 - r)) - h^2 r (1 + r)/(2 k2 (1 - r)^2)),
    the lattice form of the saddle-point expansion with its first correction.
    """
    h, origin = 0, 0
    for count, law in terms:                           # the sum lives on origin + h Z
        base = min(law)
        origin += count * base
        for v in law:
            h = gcd(h, v - base)
    t = origin + h * -((origin - t) // h)              # smallest point of that lattice that is >= t

    def exponent(theta):
        return sum(count * log_mgf(law, theta) for count, law in terms) - theta * t
    lo, hi = 1e-6, 1.0                                 # the exponent is convex in theta
    for _ in range(120):
        a, b = lo + (hi - lo) / 3, hi - (hi - lo) / 3
        lo, hi = (lo, b) if exponent(a) < exponent(b) else (a, hi)
    theta = (lo + hi) / 2
    k2, k3, k4 = (sum(count * tilted_cumulants(law, theta)[i] for count, law in terms) for i in range(3))
    r = exp(-theta * h)
    correction = (1 + k4 / (8 * k2 ** 2) - 5 * k3 ** 2 / (24 * k2 ** 3) - k3 * h * r / (2 * k2 ** 2 * (1 - r))
                  - h * h * r * (1 + r) / (2 * k2 * (1 - r) ** 2))
    chernoff = exponent(theta) / log(2)
    return chernoff, chernoff + log2(h * correction / ((1 - r) * sqrt(2 * pi * k2)))


def noise_terms(d, k, f_law, s_law, e_law):
    """Twice one coefficient X of p(g s + f(e + e_cmp)) + f m', as (count, law) of independent terms.

    p = 1 + X^(d/2) pairs the coefficients j and j + d/2, so X is a sum of d/2 independent terms
    s_a (g - g') + s_b (g + g'), of d/2 terms eps_a (f - f') + eps_b (f + f') with eps = e + e_cmp, and
    of d/4 terms f m' with m' = +-1/2 (taken independent of the others). e_cmp is uniform over the k
    centred rounding errors, as in section 5.5. Everything is doubled, to stay in the integers.
    """
    rounding = {2 * i - (k - 1): 1 / k for i in range(k)}              # 2 e_cmp
    eps = {}
    for e, pe in e_law.items():
        for c, pc in rounding.items():
            eps[2 * e + c] = eps.get(2 * e + c, 0.0) + pe * pc
    message = {}
    for f, pf in f_law.items():
        for sign in (1, -1):
            message[sign * f] = message.get(sign * f, 0.0) + pf / 2
    return [(d // 2, block_law(f_law, s_law, 2)), (d // 2, block_law(f_law, eps)), (d // 4, message)]


def overflow(d, q, k, f_law, s_law, e_law):
    """log2 P(|X| > (q - 1)/2) for one coefficient X: Chernoff bound and saddle-point estimate."""
    terms = noise_terms(d, k, f_law, s_law, e_law)
    variance = sum(count * sum(v * v * p for v, p in law.items()) for count, law in terms) / 4
    chernoff, saddle = log2_tail(terms, q)             # |X| > (q - 1)/2 iff |2X| >= q
    return chernoff + 1, saddle + 1, sqrt(variance)    # both signs


def section_5_5(d, q, k, sigma_f, sigma_s2, sigma_e2):
    """The model of section 5.5: log2 of the tail of one coefficient and of P_est, and sigma_dec."""
    sigma_dec = sigma_f * sqrt(d * (2 * sigma_s2 + 2 * sigma_e2 + 2 * (k * k - 1) / 12 + 1 / 16))
    tail = log2(erfc((q - 1) / (2 * sigma_dec) / sqrt(2)))
    return tail, 2 * (1 + tail) + 2 * log2(d), sigma_dec


def main():
    ok = True
    lines = locator_lines()
    ok &= len(lines) == 6 and all(lines.values())
    print(f"kem.c, `int ok=dotp==hamming;` then `overflow|=ok*i;` for i = 1 .. d/2 - 1: "
          f"{sum(1 for v in lines.values() if v)} of {len(lines)} trees, at line "
          f"{', '.join(str(v) for v in sorted(set(lines.values()), key=str))}")

    sets = {}
    for d in (512, 1024, 2048):
        degree, q, k, tables = read_set(d)
        stripped = [[entry for entry in table if entry < 128] for table in tables]
        half_odd = sum(v & 1 for v in magnitudes(tables[0])) == 64
        ok &= degree == d and stripped == list(TABLE2[d]) and half_odd
        sets[d] = (q, k, tables)
        print(f"YuanYang.KEM-{d}: q={q} k={k}, tables f={stripped[0]} s={stripped[1]} e={stripped[2]} "
              f"({'as' if stripped == list(TABLE2[d]) else 'NOT as'} in Table 2); "
              f"P(f_i odd) = {sum(v & 1 for v in magnitudes(tables[0]))}/128")

    exact, mean16 = exhaustive(16)
    ok &= exact and abs(log2(mean16) - log2_wrong_shift_total(16)) < 1e-9
    print(f"n=16, lines 3 to 8 of Algorithm 6 on all 2^16 vectors: the number of vectors for which the shift "
          f"j + delta passes equals the chain product for each of the 15 values of delta: {exact}; "
          f"mean number of wrong shifts that pass {mean16:.4f}")

    rng = random.Random(20261201)
    for d, trials in ((64, 20000), (128, 20000)):
        mean, error, wrong = monte_carlo(d, trials, sets[512][2][0], rng)
        predicted = 2.0 ** log2_wrong_shift_total(d // 2)
        ok &= abs(mean - predicted) < 4 * error
        print(f"d={d}, Algorithm 6 on {trials} random keys with one overflow: mean number of wrong shifts that "
              f"pass {mean:.5f} +- {error:.5f} (chains: {predicted:.5f}); correction wrong in {wrong:.5f} of the runs")

    results = {}
    for d, (q, k, tables) in sets.items():
        f_law, s_law, e_law = (table_law(table) for table in tables)
        sigma_f, sigma_s2, sigma_e2, published = TABLE1[d]
        model_tail, model_rate, sigma_dec = section_5_5(d, q, k, sigma_f, sigma_s2, sigma_e2)
        chernoff, tail, sigma_exact = overflow(d, q, k, f_law, s_law, e_law)
        shift = log2_wrong_shift_total(d // 2)
        rate, rate_model_tail = log2(d) + tail + shift, log2(d) + model_tail + shift
        results[d] = (rate, published)
        ok &= abs(model_rate - published) < 1.5 and tail < chernoff
        ok &= all(abs(a - b) < 0.15 for a, b in zip((shift, tail, rate), EXPECTED[d]))
        ok &= rate > published + 17 and rate_model_tail > published + 14 and rate > -d / 4
        print(f"YuanYang.KEM-{d}:")
        print(f"    section 5.5 with Table 1: sigma_dec = {sigma_dec:.1f}, one coefficient overflows with probability "
              f"2^{model_tail:.1f}, two overflows P_est = 2^{model_rate:.1f} (Table 1: 2^{published})")
        print(f"    exact law of the tables: standard deviation {sigma_exact:.1f}, one coefficient overflows with "
              f"probability <= 2^{chernoff:.1f} (Chernoff), about 2^{tail:.1f} (saddle point)")
        print(f"    a wrong shift passes with probability 2^{shift:.2f}; a key has such a shift at some position "
              f"with probability about 2^{shift + log2(d // 2):.1f}")
        print(f"    failure rate d * P(overflow) * P(wrong shift), taken as independent, = 2^{rate:.1f} (2^{rate_model_tail:.1f} with the "
              f"Gaussian tail of section 5.5): {rate - published:.1f} bits above Table 1, and above 2^-{d // 4}; "
              f"2^{80 + rate:.1f} expected failures in 2^80 decapsulations")
        if k % 2:                                      # odd k: the code differs from the model only by kem-40-1
            _, no_e, _ = overflow(d, q, k, f_law, s_law, {0: 1.0})
            ok &= abs(log2(d) + no_e + shift + 154.3) < 0.15
            print(f"    code as submitted, which does not add e (kem-40-1): one coefficient overflows with probability "
                  f"about 2^{no_e:.1f}, failure rate 2^{log2(d) + no_e + shift:.1f}, below Table 1")
        else:
            print("    code as submitted: no e (kem-40-1) and the rounding defects of kem-40-4, not modelled here")
    if not ok:
        print("NOT CONFIRMED kem-40-8: the sources or the rates differ from the archive this was written for")
        return 1
    print("ATTACK kem-40-8 YuanYang.KEM CONFIRMED: Algorithm 6 and the six kem.c accept every shift whose support contains that of u; "
          "with that event and the overflow taken as independent, the failure rate of the specified scheme is about "
          + " / ".join(f"2^{results[d][0]:.1f}" for d in sets) + ", against "
          + " / ".join(f"2^{results[d][1]}" for d in sets) + " in Table 1, that is "
          + " / ".join(f"{results[d][0] - results[d][1]:.1f}" for d in sets) + " bits above")
    return 0


if __name__ == "__main__":
    sys.exit(main())
