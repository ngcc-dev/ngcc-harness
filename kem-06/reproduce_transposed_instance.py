#!/usr/bin/env python3
"""kem-06-8: the transposed BRA key relation is a rank-decoding instance over F_(2^n).

The public key satisfies s = x + h*y in R = F_(2^m)[X]/<P(X)>. P(X) has
coefficients in F_2 and is irreducible of degree n, so F_2[X]/<P> = F_(2^n) is
a subring of R, and multiplication by h commutes with it. Write an element u
of R as the m x n binary matrix of its coefficients in the polynomial basis
b_j = 2^j of F_(2^m). Its rows T(u)_0..T(u)_(m-1) are elements of F_(2^n), and
u = sum_j b_j T(u)_j. Then

    T(h*y) = H T(y),  with H[l][k] = T(h*b_k)_l,

an m x m matrix over F_(2^n). The relation becomes T(s) = T(x) + H T(y): a
two-block rank-decoding instance over F_(2^n) with blocks of length m, whose
solution has the ranks w_x and w_y (transposition keeps the rank). The
transposed supports are the row spaces of the two matrices; for random keys
they are in direct sum, which the script also checks.

For each BRA set, with the implementation's F_(2^m) modulus (rbc_67.h,
rbc_83.h, rbc_127.h) and the specification's P(X), the script draws h and
secrets x, y with the specified ranks and direct-sum supports, computes s by
multiplication in R, and checks that identity and the ranks. As a control, a
generic F_(2^m)-linear map of the same size (the coefficient-wise product with
h, which is not multiplication in R) fails the same identity: for a generic
F_(2^m)-linear code transposition does not give an F_(2^n)-linear code.

A toy instance (m = 5, n = 7, ranks 1 and 1) is then solved from (h, s)
alone in the transposed form, by enumerating the supports in F_(2^7) and
solving x' + H y' = T(s) over F_2, and the solution is mapped back to (x, y).

Standard library only. Exit 0 if every check holds, 1 otherwise.
"""
import random
import sys

# set: (m, F_(2^m) modulus, n, exponents of P(X), (w_x, w_y))
SETS = {
    "BRA-128": (67, (1 << 67) | 0x27, 121, (121, 18, 0), (4, 5)),
    "BRA-256": (83, (1 << 83) | 0x95, 161, (161, 18, 0), (5, 5)),
    "BRA-512": (127, (1 << 127) | 0x3, 221, (221, 8, 6, 2, 0), (6, 6)),
}
TOY = ("toy", (5, (1 << 5) | 0x5, 7, (7, 1, 0), (1, 1)))


def clmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        b >>= 1
    return r


def reduce(a, mod):
    d = mod.bit_length() - 1
    while a.bit_length() - 1 >= d:
        a ^= mod << (a.bit_length() - 1 - d)
    return a


def fmul(a, b, mod):
    return reduce(clmul(a, b), mod)


def ring_mul(u, v, m_mod, p_exps):
    """Product in F_(2^m)[X]/<P> of coefficient lists of length n."""
    n = p_exps[0]
    c = [0] * (2 * n - 1)
    for i, ui in enumerate(u):
        if ui:
            for j, vj in enumerate(v):
                if vj:
                    c[i + j] ^= fmul(ui, vj, m_mod)
    low = p_exps[1:]
    for d in range(2 * n - 2, n - 1, -1):
        if c[d]:
            for e in low:
                c[d - n + e] ^= c[d]
            c[d] = 0
    return c[:n]


def transpose(u, m):
    """Rows of the m x n coefficient matrix, as elements of F_2[X]/<P>."""
    rows = [0] * m
    for i, ui in enumerate(u):
        j = 0
        while ui:
            if ui & 1:
                rows[j] |= 1 << i
            ui >>= 1
            j += 1
    return rows


def untranspose(rows, n):
    u = [0] * n
    for j, r in enumerate(rows):
        i = 0
        while r:
            if r & 1:
                u[i] |= 1 << j
            r >>= 1
            i += 1
    return u


def f2_rank(vectors):
    basis = {}
    for v in vectors:
        while v:
            top = v.bit_length() - 1
            if top not in basis:
                basis[top] = v
                break
            v ^= basis[top]
    return len(basis)


def matvec(H, z, p_mod):
    out = []
    for row in H:
        acc = 0
        for hk, zk in zip(row, z):
            if hk and zk:
                acc ^= clmul(hk, zk)
        out.append(reduce(acc, p_mod))
    return out


def matrix_of(phi, m):
    """H[l][k] = T(phi(b_k))_l for an F_(2^m)-linear map phi on R."""
    cols = [transpose(phi(1 << k), m) for k in range(m)]
    return [[cols[k][l] for k in range(m)] for l in range(m)]


def draw_key(rng, m, n, w):
    """Secrets x, y of ranks w[0], w[1] whose supports are in direct sum."""
    while True:
        basis = [rng.getrandbits(m) for _ in range(w[0] + w[1])]
        if f2_rank(basis) == len(basis):
            break

    def element(part):
        while True:
            u = [0] * n
            for i in range(n):
                for b in part:
                    if rng.getrandbits(1):
                        u[i] ^= b
            if f2_rank(u) == len(part):
                return u

    return element(basis[:w[0]]), element(basis[w[0]:])


def solve_f2(rows, nvars):
    """rows: (mask over nvars, rhs bit). Returns one solution, or None."""
    piv = []
    for mask, rhs in rows:
        for pm, pr, pc in piv:
            if (mask >> pc) & 1:
                mask ^= pm
                rhs ^= pr
        if mask:
            pc = mask.bit_length() - 1
            piv = [((pm ^ mask, pr ^ rhs, c) if (pm >> pc) & 1 else (pm, pr, c)) for pm, pr, c in piv]
            piv.append((mask, rhs, pc))
        elif rhs:
            return None
    sol = 0
    for pm, pr, pc in piv:
        if pr:
            sol |= 1 << pc
    return sol


def toy_solve(H, sT, m, n, p_mod):
    """Find x', y' in F_(2^n)^m of rank 1 each with x' + H y' = sT."""
    found = []
    for ex in range(1, 1 << n):
        for ey in range(1, 1 << n):
            # unknowns: a_j (x'_j = a_j ex), c_k (y'_k = c_k ey), j, k < m
            cols = [[ex if j == l else 0 for l in range(m)] for j in range(m)]
            for k in range(m):
                col = matvec(H, [ey if t == k else 0 for t in range(m)], p_mod)
                cols.append(col)
            rows = []
            for l in range(m):
                for bit in range(n):
                    mask = 0
                    for v, col in enumerate(cols):
                        if (col[l] >> bit) & 1:
                            mask |= 1 << v
                    rows.append((mask, (sT[l] >> bit) & 1))
            sol = solve_f2(rows, 2 * m)
            if sol is None:
                continue
            xs = [ex if (sol >> j) & 1 else 0 for j in range(m)]
            ys = [ey if (sol >> (m + k)) & 1 else 0 for k in range(m)]
            if f2_rank(xs) == 1 and f2_rank(ys) == 1:
                found.append((xs, ys))
    return found


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 20261129
    rng = random.Random(seed)
    ok = True

    def check(label, cond):
        nonlocal ok
        print(f"    {'ok  ' if cond else 'FAIL'} {label}")
        ok &= bool(cond)

    for name, (m, m_mod, n, p_exps, w) in list(SETS.items()) + [TOY]:
        p_mod = sum(1 << e for e in p_exps)
        print(f"{name}: m = {m}, n = {n}, P(X) exponents {p_exps}, ranks {w}")
        h = [rng.getrandbits(m) for _ in range(n)]
        x, y = draw_key(rng, m, n, w)
        hy = ring_mul(h, y, m_mod, p_exps)
        s = [a ^ b for a, b in zip(x, hy)]
        H = matrix_of(lambda b: [fmul(hi, b, m_mod) for hi in h], m)
        xT, yT, sT = transpose(x, m), transpose(y, m), transpose(s, m)
        check("T(h*y) = H T(y) over F_(2^n), with H computed from h alone", transpose(hy, m) == matvec(H, yT, p_mod))
        check("T(s) = T(x) + H T(y)", sT == [a ^ b for a, b in zip(xT, matvec(H, yT, p_mod))])
        check(f"rank of x and y over F_(2^m) is {w[0]} and {w[1]}", (f2_rank(x), f2_rank(y)) == w)
        check("transposed x and y have the same ranks over F_(2^n)", (f2_rank(xT), f2_rank(yT)) == w)
        check(f"their supports in F_(2^n) are in direct sum (joint rank {w[0] + w[1]}), as the two-block model assumes",
              f2_rank(xT + yT) == w[0] + w[1])
        # The coefficient-wise product with h agrees with h* on the constants b_k,
        # so its matrix is H as well; it differs from h* only in not commuting with X.
        gy = [fmul(hi, yi, m_mod) for hi, yi in zip(h, y)]
        check("control: the coefficient-wise product (a generic F_(2^m)-linear map) is not F_(2^n)-linear after transposition",
              transpose(gy, m) != matvec(H, yT, p_mod))
        if name == "toy":
            found = toy_solve(H, sT, m, n, p_mod)
            back = [(untranspose(a, n), untranspose(b, n)) for a, b in found]
            print(f"    transposed toy instance over F_(2^{n}): {len(found)} rank-(1,1) solution(s)")
            check("solving the transposed instance from (h, s) recovers the secret (x, y)", back == [(x, y)])

    if ok:
        print("CONFIRMED kem-06-8: the BRA key relation is an F_(2^n)-linear rank-decoding instance after transposition, "
              "with the same ranks; a generic F_(2^m)-linear map is not")
        return 0
    print("NOT CONFIRMED kem-06-8")
    return 1


if __name__ == "__main__":
    sys.exit(main())
