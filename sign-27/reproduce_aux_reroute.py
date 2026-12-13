"""sign-27-11 helper: codomain reroute of the auxiliary isogeny of a SQIsignTriangle signature
(ePrint 2026/1305, Proposition 6.1, after De Feo), for the prime l = 3.

Input: the file written by `reproduce_aux_reroute gen` (Montgomery coefficient A of E_aux and the
affine x-coordinates of the decoded auxiliary basis P, Q, P-Q of order 2^e_rsp).
Output: one line per candidate  idx rho rho' new A'' x(P'') x(Q'') x(P''-Q'')  (fp2 encodings).

For each of the four 3-isogenies rho: E_aux -> E_mid it pushes P, Q, P-Q through rho, multiplies them
by 3^-1 mod 2^e_rsp, and pushes them through each of the three 3-isogenies rho': E_mid -> E'' other
than the dual of rho. If rho is the dual of the last 3-step of the honest auxiliary isogeny, the
result is the torsion image of a different auxiliary isogeny of the same degree 2^e_rsp - q, so the
Kani kernel again splits with E_com as a factor. Pure Python, no third-party modules."""
import random
import sys

PRIMES = {128: 5 * 2**248 - 1, 160: 9 * 2**309 - 1, 256: 27 * 2**500 - 1, 512: 113 * 2**1016 - 1}
p = None
ONE, ZERO = (1, 0), (0, 0)


def add(a, b): return ((a[0] + b[0]) % p, (a[1] + b[1]) % p)
def sub(a, b): return ((a[0] - b[0]) % p, (a[1] - b[1]) % p)
def mul(a, b): return ((a[0] * b[0] - a[1] * b[1]) % p, (a[0] * b[1] + a[1] * b[0]) % p)
def smul(k, a): return (k * a[0] % p, k * a[1] % p)


def inv(a):
    n = pow((a[0] * a[0] + a[1] * a[1]) % p, p - 2, p)
    return (a[0] * n % p, -a[1] * n % p)


def is_square(a):  # a in F_p2 is a square iff its norm is a square in F_p
    n = (a[0] * a[0] + a[1] * a[1]) % p
    return n == 0 or pow(n, (p - 1) // 2, p) == 1


def rhs(A, x): return add(mul(mul(x, x), add(x, A)), x)


def j_inv(A):
    t = sub(mul(A, A), (3, 0))
    return mul(smul(256, mul(mul(t, t), t)), inv(sub(mul(A, A), (4, 0))))


def xdbl(X, Z, a24, c24):
    t0 = sub(X, Z); t1 = add(X, Z); t0 = mul(t0, t0); t1 = mul(t1, t1)
    Z2 = mul(c24, t0); X2 = mul(Z2, t1); t1 = sub(t1, t0)
    return X2, mul(add(Z2, mul(a24, t1)), t1)


def xadd(XP, ZP, XQ, ZQ, xd):  # x(P+Q) from P, Q and affine x(P-Q)
    t0 = mul(add(XP, ZP), sub(XQ, ZQ)); t1 = mul(sub(XP, ZP), add(XQ, ZQ))
    X = add(t0, t1); Z = sub(t0, t1)
    return mul(X, X), mul(mul(Z, Z), xd)


def xmul(k, x, A):
    """x([k]P) for affine x(P) on y^2 = x^3 + A x^2 + x (or its twist); None for the point at infinity."""
    a24, c24 = add(A, (2, 0)), (4, 0)
    X0, Z0, X1, Z1 = ONE, ZERO, x, ONE
    for b in bin(k)[2:]:
        if b == '1':
            X0, Z0 = xadd(X0, Z0, X1, Z1, x); X1, Z1 = xdbl(X1, Z1, a24, c24)
        else:
            X1, Z1 = xadd(X0, Z0, X1, Z1, x); X0, Z0 = xdbl(X0, Z0, a24, c24)
    return None if Z0 == ZERO else mul(X0, inv(Z0))


def v3(n):
    v = 0
    while n % 3 == 0:
        n //= 3; v += 1
    return v


def three_torsion(A, rng):
    """x-coordinates of the four subgroups of order 3 (on the curve or its quadratic twist)."""
    xs = set()
    for _ in range(400):
        x = (rng.randrange(p), rng.randrange(p))
        n = p + 1 if is_square(rhs(A, x)) else p - 1
        if n % 3:
            continue
        y = xmul(n // 3 ** v3(n), x, A)
        while y is not None:
            z = xmul(3, y, A)
            if z is None:
                break
            y = z
        if y is not None:
            xs.add(y)
        if len(xs) == 4:
            return sorted(xs)
    raise SystemExit('could not find the 3-torsion')


def iso3(A, x3, xs):
    """Montgomery 3-isogeny with kernel x3: codomain A' and the images of the x-coordinates xs."""
    A2 = mul(add(sub(mul(A, x3), smul(6, mul(x3, x3))), (6, 0)), x3)
    out = []
    for x in xs:
        n = sub(mul(x, x3), ONE); d = sub(x, x3)
        out.append(mul(x, mul(mul(n, n), inv(mul(d, d)))))
    return A2, out


def dec(h):
    b = bytes.fromhex(h); n = len(b) // 2
    return (int.from_bytes(b[:n], 'little'), int.from_bytes(b[n:], 'little')), n


def enc(a, n): return a[0].to_bytes(n, 'little').hex() + a[1].to_bytes(n, 'little').hex()


def main():
    global p
    d = dict(line.split(None, 1) for line in open(sys.argv[1]).read().splitlines())
    p = PRIMES[int(d['level'])]
    e = int(d['e']); q = int(d['q'])
    A, n = dec(d['A'].strip())
    pts = [dec(d[k].strip())[0] for k in ('xP', 'xQ', 'xPmQ')]
    assert (2**e - q) % 3 == 0, 'auxiliary degree not divisible by 3'
    # the decoded basis really has order 2^e_rsp on E_aux
    for x in pts:
        assert xmul(2**(e - 1), x, A) is not None and xmul(2**e, x, A) is None
    k = pow(3, -1, 2**e)
    rng = random.Random(1305)
    j0 = j_inv(A)
    out, idx = [], 0
    T = three_torsion(A, rng)
    for r, x3 in enumerate(T):
        other = [t for t in T if t != x3]
        Am, imgs = iso3(A, x3, pts + other[:1])
        dual = imgs[-1]                      # generates ker(rho^)
        mid = [xmul(k, x, Am) for x in imgs[:-1]]
        for r2, y3 in enumerate(t for t in three_torsion(Am, rng) if t != dual):
            A2, fin = iso3(Am, y3, mid)
            out.append('%d %d %d %d %s %s %s %s' % (idx, r, r2, int(j_inv(A2) != j0), enc(A2, n),
                                                    *(enc(x, n) for x in fin)))
            idx += 1
    open(sys.argv[2], 'w').write('\n'.join(out) + '\n')
    print('  %d candidates from 4 choices of rho and 3 of rho\' each; e_rsp=%d, 3 | 2^e_rsp - q' % (idx, e))


if __name__ == '__main__':
    main()
