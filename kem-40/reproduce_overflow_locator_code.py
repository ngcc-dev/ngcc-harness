#!/usr/bin/env python3
"""kem-40: inputs for reproduce_overflow_locator_code.c (YuanYang.KEM-512).

Builds a secret f whose fbar = f^-1 mod (X^256 + 1, 2) has a false shift for an overflow at J = 5:
the support of High(fbar X^5) lies inside the support of fbar X^133, so line 8 of Algorithm 6
(spec p. 11) and kem.c:216-220 accept shift 133 as well as 5. Such an f is a possible key: binary
coefficients are in the support of the CDT sampler, f has odd weight (invertible mod 2) and is
invertible mod q. For every overflow position j in 0..255 it crafts a ciphertext whose decryption
value has exactly one overflow, at coefficient j + 256 (message 0, tail u = 0), and predicts the
index the code applies: the OR of the indices 1..255 that pass the containment test.
Standard library only. Writes the driver input to stdout and a summary to stderr.
"""
import random
import sys

D, Q, K, H = 512, 2689, 3, 256
J = 5
rng = random.Random(20261203)


def mul2(a, b):                     # F2[X]/(X^H + 1), bit vectors as integers
    r, mask = 0, (1 << H) - 1
    while a:
        low = a & -a
        s = low.bit_length() - 1
        r ^= ((b << s) | (b >> (H - s))) & mask
        a ^= low
    return r


def inv2(a):                        # a^(H-1) = a^-1 for a unit (a^H = a(1) = 1)
    r, p, e = 1, a, H - 1
    while e:
        if e & 1:
            r = mul2(r, p)
        p, e = mul2(p, p), e >> 1
    return r


def bit(x, i):
    return (x >> (i % H)) & 1


def passing(fb, j):
    """Algorithm 6, lines 3-8: shifts i with <u, fbar X^i> = Hamming(u), u = High(fbar X^j)."""
    u = [t for t in range(H // 2, H) if bit(fb, t - j)]
    return [i for i in range(H) if all(bit(fb, t - i) for t in u)]


def equal_high(fb, j):
    """Algorithm 5, line 5 control: shifts i with High(fbar X^i) = High(fbar X^j)."""
    return [i for i in range(H) if all(bit(fb, t - i) == bit(fb, t - j) for t in range(H // 2, H))]


def polyinv_q(f):
    """Inverse of f in GF(Q)[X]/(X^D + 1) by the extended Euclidean algorithm."""
    def trim(a):
        while a and a[-1] == 0:
            a.pop()
        return a
    r0, r1 = trim([1] + [0] * (D - 1) + [1]), trim(list(f))
    s0, s1 = [], [1]
    while len(r1) > 1:
        q, r = [0] * (len(r0) - len(r1) + 1), list(r0)
        inv = pow(r1[-1], Q - 2, Q)
        for k in range(len(r0) - len(r1), -1, -1):
            c = r[k + len(r1) - 1] * inv % Q
            q[k] = c
            if c:
                for i, v in enumerate(r1):
                    r[k + i] = (r[k + i] - c * v) % Q
        r = trim(r[:len(r1) - 1])
        qs = [0] * (len(q) + len(s1))
        for i, a in enumerate(q):
            if a:
                for t, b in enumerate(s1):
                    qs[i + t] = (qs[i + t] + a * b) % Q
        s = [((s0[i] if i < len(s0) else 0) - qs[i]) % Q for i in range(max(len(s0), len(qs)))]
        r0, r1, s0, s1 = r1, r, s1, trim(s)
    assert len(r1) == 1, "f is not invertible mod q"
    c = pow(r1[0], Q - 2, Q)
    s1 = (s1 + [0] * D)[:D]
    return [v * c % Q for v in s1]


def negamul_check(a, b):
    """a*b in Z_Q[X]/(X^D+1); used once to verify the inverse."""
    r = [0] * D
    for i, x in enumerate(a):
        if x:
            for t, y in enumerate(b):
                k = i + t
                if k < D:
                    r[k] += x * y
                else:
                    r[k - D] -= x * y
    return [v % Q for v in r]


def shift(g, s):                    # X^s * g in Z_Q[X]/(X^D + 1)
    return [g[t - s] if t >= s else (-g[t - s + D]) % Q for t in range(D)]


# fbar X^J = y, whose low half contains the high half shifted by H/2; odd weight
y = [rng.getrandbits(1) for _ in range(H)]
for t in range(H // 2, H):
    y[t - H // 2] |= y[t]
if sum(y) % 2 == 0:
    y[y.index(0)] = 1
fbar = sum(y[(s + J) % H] << s for s in range(H))
fm2 = inv2(fbar)
assert mul2(fm2, fbar) == 1
f = [bit(fm2, i) for i in range(H)] + [0] * H      # f mod (X^256 + 1, 2) = fm2
wt = sum(f)
assert wt % 2 == 1
finv = polyinv_q(f)
assert negamul_check(f, finv) == [1] + [0] * (D - 1)

A, B = int(0.35 * Q), int(0.30 * Q)
# exactly one wrap, at coefficient j + H, whatever the rounding errors (|err * f| <= wt, |fmbias| <= wt/2 + 1)
m = 2 * wt + wt // 2 + 1
assert m < (Q - 1) // 2 and abs(A - B) + m < (Q - 1) // 2
assert A + B - m > (Q - 1) // 2 and A + B + m < (Q - 1) // 2 + Q

pj = passing(fbar, J)
print(f"f: binary, weight {wt}; fbar weight {bin(fbar).count('1')}; overflow at j={J}: Algorithm 6 "
      f"accepts shifts {pj}, Algorithm 5 accepts {equal_high(fbar, J)}", file=sys.stderr)
assert pj == [J, J + H // 2] and equal_high(fbar, J) == [J]

out = [" ".join(map(str, f)), " ".join(str(bit(fbar, i)) for i in range(H))]
for j in range(H):
    cbar = [(a + b) % Q for a, b in zip([A * v % Q for v in shift(finv, j)],
                                         [B * v % Q for v in shift(finv, j + H)])]
    c = [min((Q - 1) // K + 1, (v + K // 2) // K) for v in cbar]
    assert all(abs((K * ci - v + Q // 2) % Q - Q // 2) <= 1 for ci, v in zip(c, cbar))
    orv = 0
    for i in passing(fbar, j):
        orv |= i if i else 0
    out.append(f"{j} {orv} " + " ".join(map(str, c)))
print("\n".join(out))
