"""Chinith chall3 grind, exact scaled model in GF(2^14) with w grinding bits, for d = 2 and d = 3.
1. A planted residual c_d (D - z_1)...(D - z_d), built from a random degree-d polynomial by shifting
   the coefficients of D^0..D^(d-1) as the forger shifts a0, a1, a2, vanishes at exactly d admissible D.
2. Random-oracle chall3 draws until the top w bits are zero and D is a planted root, compared with
   exhaustive search for a 14-bit key (enumeration without repetition).
Prints per d: <d> <min roots> <max roots> <forgery mean> <key-search mean> <forgery p(2^12)> <key p(2^12)>"""
import random
N, POLY = 14, (1 << 14) | 0x2B          # x^14 + x^5 + x^3 + x + 1, primitive


def mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a >> N:
            a ^= POLY
    return r


def pw(a, e):
    r = 1
    while e:
        if e & 1:
            r = mul(r, a)
        a = mul(a, a)
        e >>= 1
    return r


def ev(c, x):
    r = 0
    for k in reversed(c):
        r = mul(r, x) ^ k
    return r


assert pw(2, (1 << N) - 1) == 1 and all(pw(2, ((1 << N) - 1) // p) != 1 for p in (3, 43, 127))
rng = random.Random(20261211)
T, W, Q = 2000, 4, 1 << (N - 2)
for d in (2, 3):
    roots = []
    for w in (0, 4, 6):
        for _ in range(12):
            c = [rng.randrange(1 << N) for _ in range(d)] + [rng.randrange(1, 1 << N)]
            z = rng.sample(range(1 << (N - w)), d)
            e = [1]                                  # prod (x + z_i), low degree first
            for zi in z:
                e = [mul(zi, e[0])] + [e[k - 1] ^ mul(zi, e[k]) for k in range(1, len(e))] + [e[-1]]
            s = [c[k] ^ mul(c[d], e[k]) for k in range(d)]   # shifts of D^0..D^(d-1)
            cs = [c[k] ^ s[k] for k in range(d)] + [c[d]]
            roots.append(sum(1 for D in range(1 << (N - w)) if ev(cs, D) == 0))
    forge, key = [], []
    for _ in range(T):
        z = set(rng.sample(range(1 << (N - W)), d))
        t = 0
        while True:
            t += 1
            x = rng.getrandbits(N)
            if x >> (N - W) == 0 and x in z:
                break
        forge.append(t)
        key.append(rng.randrange(1 << N) + 1)
    print(d, min(roots), max(roots), round(sum(forge) / T), round(sum(key) / T),
          "%.3f" % (sum(t <= Q for t in forge) / T), "%.3f" % (sum(t <= Q for t in key) / T))
