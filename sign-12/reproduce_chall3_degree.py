"""Galas chall3 grind, exact scaled model in GF(2^14) with w grinding bits.
1. The forger's residual E*D^3 + e2*D^2 + e1*D + e0 + p0*D + p1*D^2 + c, with the two proof values
   p0, p1 and the committed check c chosen as E(D+z1)(D+z2)(D+z3), vanishes at exactly three
   admissible D (all 2^(14-w) are enumerated); with E = 0 (honest witness) the same freedom plants
   exactly two.
2. Random-oracle chall3 draws until one equals a planted root: the mean is 2^14/3 draws for three
   roots and 2^14/2 for two, whatever w is.
Prints: <min3> <max3> <min2> <max2> <mean3> <mean2>"""
import random
N, POLY = 14, (1 << 14) | 0x2B          # x^14 + x^5 + x^3 + x + 1, primitive
EXP, LOG = [0] * (2 << N), [0] * (1 << N)
a = 1
for i in range((1 << N) - 1):
    EXP[i] = EXP[i + (1 << N) - 1] = a
    LOG[a] = i
    a <<= 1
    if a >> N:
        a ^= POLY
assert a == 1 and len(set(EXP[:(1 << N) - 1])) == (1 << N) - 1
def mul(x, y):
    return EXP[LOG[x] + LOG[y]] if x and y else 0
rng = random.Random(20261211)
r3, r2 = [], []
for w in (0, 4, 6):
    adm = range(1 << (N - w))
    for _ in range(6):
        E = rng.randrange(1, 1 << N)
        e2, e1, e0 = (rng.randrange(1 << N) for _ in range(3))
        z1, z2, z3 = rng.sample(adm, 3)
        s1, s2, s3 = z1 ^ z2 ^ z3, mul(z1, z2) ^ mul(z1, z3) ^ mul(z2, z3), mul(mul(z1, z2), z3)
        p1, p0, c = e2 ^ mul(E, s1), e1 ^ mul(E, s2), e0 ^ mul(E, s3)
        r3.append(sum(1 for D in adm if mul(E, mul(D, mul(D, D))) ^ mul(e2 ^ p1, mul(D, D)) ^ mul(e1 ^ p0, D) ^ e0 == c))
        q1, q0, cc = e2 ^ 1, e1 ^ z1 ^ z2, e0 ^ mul(z1, z2)    # E = 0: shift p1 by 1
        r2.append(sum(1 for D in adm if mul(e2 ^ q1, mul(D, D)) ^ mul(e1 ^ q0, D) ^ e0 == cc))
T, w = 1500, 4
mean = []
for d in (3, 2):
    tot = 0
    for _ in range(T):
        z = set(rng.sample(range(1 << (N - w)), d))
        t = 1
        while rng.getrandbits(N) not in z:
            t += 1
        tot += t
    mean.append(round(tot / T))
print(min(r3), max(r3), min(r2), max(r2), mean[0], mean[1])
