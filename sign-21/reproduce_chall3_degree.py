"""ReSolveD-alpha chall3 grind, exact scaled model in GF(2^14) with w grinding bits.
1. A planted degree-2 residual E(D-z1)(D-z2) vanishes at exactly two admissible D.
2. Random-oracle chall3 draws until the top w bits are zero and D is a planted root,
   compared with exhaustive search for a 14-bit key (enumeration without repetition).
Prints: <min roots> <max roots> <forgery mean> <key-search mean> <forgery p(2^12)> <key p(2^12)>"""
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
assert pw(2, (1 << N) - 1) == 1 and all(pw(2, ((1 << N) - 1) // p) != 1 for p in (3, 43, 127))
rng = random.Random(20261211)
roots = []
for w in (0, 4, 6):
    for _ in range(20):
        E = rng.randrange(1, 1 << N)
        e1, e0 = rng.randrange(1 << N), rng.randrange(1 << N)
        z1, z2 = rng.sample(range(1 << (N - w)), 2)
        a1 = mul(E, z1 ^ z2) ^ e1
        a0 = mul(E, mul(z1, z2)) ^ e0
        roots.append(sum(1 for D in range(1 << (N - w))
                         if mul(E, mul(D, D)) ^ mul(e1, D) ^ e0 ^ mul(a1, D) == a0))
T, w = 4000, 4
forge, key = [], []
for _ in range(T):
    z = set(rng.sample(range(1 << (N - w)), 2))
    t = 0
    while True:
        t += 1
        c = rng.getrandbits(N)
        if c >> (N - w) == 0 and c in z:
            break
    forge.append(t)
    key.append(rng.randrange(1 << N) + 1)
q = 1 << (N - 2)
print(min(roots), max(roots), round(sum(forge) / T), round(sum(key) / T),
      "%.3f" % (sum(t <= q for t in forge) / T), "%.3f" % (sum(t <= q for t in key) / T))
