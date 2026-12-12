#!/usr/bin/env python3
"""sign-10-3: Facto-DSA target classes, salt lengths and wider target spaces.

Prints:
  1. a control of the Table 2 sizes (physical p. 16): public key
     2m*C(r+2, 3) bytes and signature 2r bytes;
  2. the 50% collision cost sqrt(2 ln 2 * N) for equal targets (N = q^m) and
     for targets equal up to a scalar (N = (q^m - 1)/(q - 1)), and the optimal
     work per success, 2.216*sqrt(N);
  3. the smallest salt of b bytes for which a collision prepared for one
     guessed salt costs the level per success at Q signing queries,
     8b >= level - C + log2(Q), with C the 50% cost (and with the optimal work
     per success as a check), and the signature with the salt;
  4. the cost per success of hitting one of Q signed target lines with a
     salt and message of the forger's own, N/Q, which no salt length changes;
  5. the smallest m whose unsalted target classes reach the level, the n that
     the constraint n < m <= D = 2n - 1 then needs with s = D - m >= 1, the
     sizes, and for s = 0 a lower bound on the share of messages that cannot
     be signed: a degree-(2n - 2) target polynomial with an irreducible
     factor of degree n or more has no split with deg A0, deg Y0 < n, and
     sum_{k=n}^{2n-2} I_q(k)/q^k of all such polynomials have one;
  6. the sizes for the salt of at least lambda bits and the m of
     sqrt(q^(m - 1)) >= 2^lambda proposed in GitHub issue #186.

Counts only. It implements no part of the scheme and reads no file.
Run from the repository root: python3 -B sign-10/fixing_cost_projective_targets.py
"""
import sys

sys.dont_write_bytecode = True

from math import comb, log, log2, sqrt

Q_FIELD = 65519
LQ = log2(Q_FIELD)
# Table 2 (physical p. 16): level, n, r, D, m, s, stated public key and signature bytes.
TABLE2 = [(128, 10, 20, 19, 13, 6, 40040, 40),
          (256, 17, 34, 33, 32, 1, 456960, 68),
          (512, 32, 64, 63, 62, 1, 5674240, 128)]
C50 = 0.5 * log2(2 * log(2))          # 50% success: sqrt(2 ln 2 N)


def x_opt():
    """x minimising sqrt(x)/(1 - e^-x): e^x - 1 = 2x."""
    lo, hi = 1.0, 2.0
    for _ in range(100):
        mid = (lo + hi) / 2
        if (2.718281828459045 ** mid - 1) - 2 * mid < 0:
            lo = mid
        else:
            hi = mid
    return lo


XO = x_opt()
COPT = log2(sqrt(2 * XO) / (1 - 2.718281828459045 ** -XO))   # optimal work per success


def log2_classes(m):
    """log2((q^m - 1)/(q - 1)), exactly enough for these sizes."""
    return log2((Q_FIELD ** m - 1) // (Q_FIELD - 1))


def pk_bytes(m, r):
    return 2 * m * comb(r + 2, 3)


def mobius(n):
    res, p, k = 1, 2, n
    while p * p <= k:
        if k % p == 0:
            k //= p
            if k % p == 0:
                return 0
            res = -res
        p += 1
    return -res if k > 1 else res


def irreducible_share(k):
    """I_q(k)/q^k as a float."""
    tot = sum(mobius(a) * Q_FIELD ** (k // a) for a in range(1, k + 1) if k % a == 0)
    return tot / k / Q_FIELD ** k


def salt_bytes(level, cost, qlog):
    need = level - cost + qlog
    b = 0
    while 8 * b < need:
        b += 1
    return need, b


def main():
    print("log2 q = %.6f; 50%% constant %.4f; optimal work per success constant %.4f (x = %.4f)"
          % (LQ, C50, COPT, XO))
    print()
    print("1. Table 2 control")
    for lvl, n, r, D, m, s, pk, sig in TABLE2:
        ok = pk_bytes(m, r) == pk and 2 * r == sig and D == 2 * n - 1 and s == D - m
        print("Facto-DSA-%d: n=%d r=%d D=%d m=%d s=%d  pk %d (stated %d)  sig %d (stated %d)  %s"
              % (lvl, n, r, D, m, s, pk_bytes(m, r), pk, 2 * r, sig, "ok" if ok else "MISMATCH"))

    print()
    print("2. Collision cost (log2 target evaluations)")
    proj = {}
    for lvl, n, r, D, m, s, pk, sig in TABLE2:
        aff, cls = m * LQ, log2_classes(m)
        proj[lvl] = C50 + cls / 2
        print("Facto-DSA-%d: equal targets %.3f bits -> 50%% %.3f; classes %.3f bits -> 50%% %.3f,"
              " optimal per success %.3f" % (lvl, aff, C50 + aff / 2, cls, proj[lvl], COPT + cls / 2))

    print()
    print("3. Salt for a collision prepared for one guessed salt: 8b >= level - C + log2 Q")
    for qlog in (64, 80):
        for lvl, n, r, D, m, s, pk, sig in TABLE2:
            need, b = salt_bytes(lvl, proj[lvl], qlog)
            need_o, b_o = salt_bytes(lvl, proj[lvl] - C50 + COPT, qlog)
            print("Q=2^%d Facto-DSA-%d: 8b >= %.2f -> b = %d (optimal-per-success C: %.2f -> %d);"
                  " cost per success %.2f; signature %d -> %d bytes (+%.1f%%)"
                  % (qlog, lvl, need, b, need_o, b_o, proj[lvl] + 8 * b - qlog,
                     sig, sig + b, 100 * b / sig))

    print()
    print("4. Forger's own salt onto one of Q signed lines: log2(classes) - log2 Q")
    for lvl, n, r, D, m, s, pk, sig in TABLE2:
        cls = log2_classes(m)
        print("Facto-DSA-%d: Q=2^64 %.3f, Q=2^80 %.3f (level %d)" % (lvl, cls - 64, cls - 80, lvl))
    lvl, n, r, D, m, s, pk, sig = TABLE2[0]
    for mm in range(m, 18):
        cls = log2_classes(mm)
        print("  Facto-DSA-128 at m=%d: Q=2^80 %.3f; 50%% collision %.3f; pk %d (+%.1f%%)"
              % (mm, cls - 80, C50 + cls / 2, pk_bytes(mm, r), 100 * (pk_bytes(mm, r) / pk - 1)))

    print()
    print("5. Wider unsalted target classes: smallest m with 50% collision >= level")
    for lvl, n, r, D, m, s, pk, sig in TABLE2:
        mm = m
        while C50 + log2_classes(mm) / 2 < lvl:
            mm += 1
        line = "Facto-DSA-%d: m=%d (collision %.3f, Q=2^80 lines %.3f; m=%d gives %.3f)" % (
            lvl, mm, C50 + log2_classes(mm) / 2, log2_classes(mm) - 80,
            mm - 1, C50 + log2_classes(mm - 1) / 2)
        print(line)
        nn = n
        while 2 * nn - 1 < mm:
            nn += 1
        for n2 in sorted({nn, nn + 1}):
            D2, r2 = 2 * n2 - 1, 2 * n2
            s2 = D2 - mm
            if s2 < 0:
                continue
            p2 = pk_bytes(mm, r2)
            note = ""
            if s2 == 0:
                bound = sum(irreducible_share(k) for k in range(n2, 2 * n2 - 1))
                note = ("; s = 0: one completion per message, >= %.4f of messages unsignable"
                        " (sum 1/k = %.4f)" % (bound, sum(1 / k for k in range(n2, 2 * n2 - 1))))
            print("  n=%d r=%d D=%d s=%d: pk %d (+%.1f%%), signature %d (+%.2f%%)%s"
                  % (n2, r2, D2, s2, p2, 100 * (p2 / pk - 1), 2 * r2, 100 * (2 * r2 / sig - 1), note))

    print()
    print("6. GitHub issue #186 proposals")
    for lvl, n, r, D, m, s, pk, sig in TABLE2:
        b = lvl // 8
        mm = m
        while (mm - 1) * LQ / 2 < lvl:
            mm += 1
        nn = n
        while 2 * nn - 1 - mm < 1:
            nn += 1
        print("Facto-DSA-%d: salt %d bytes, signature +%.1f%%; m with sqrt(q^(m-1)) >= 2^%d: %d,"
              " needs n=%d (s=%d): pk %d (+%.1f%%), signature +%.2f%%"
              % (lvl, b, 100 * b / sig, lvl, mm, nn, 2 * nn - 1 - mm,
                 pk_bytes(mm, 2 * nn), 100 * (pk_bytes(mm, 2 * nn) / pk - 1),
                 100 * (4 * nn / sig - 1)))


if __name__ == "__main__":
    main()
