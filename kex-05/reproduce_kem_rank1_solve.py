"""kex-05: recover s0 from the rank-1 instance A s0 - t = e (mod q), |e| <= 2^(d-1), given by a LoomKEX
KEM public key whose secret is (s0, ..., s0).

Input file (written by the C driver from the public key only):
  line 1: n m q d
  m lines: n matrix entries, then t
Uses the first `rows` equations in a Kannan embedding, runs LLL and then BKZ
with growing block size, and accepts a candidate only if every one of the m
public equations has |A s0 - t mod q| <= 2^(d-1) (or the bound given).
Writes s0 (n integers) to the output file. Needs fpylll.
usage: python3 -B reproduce_kem_rank1_solve.py inst.txt s0.txt [rows] [scale] [ebound] [maxbeta]
FT selects the BKZ floating-point type (default dd).
"""
import os
import sys
import time

from fpylll import BKZ, IntegerMatrix, LLL


def main():
    inst, out = sys.argv[1], sys.argv[2]
    with open(inst) as f:
        n, m, q, d = map(int, f.readline().split())
        rows = [list(map(int, f.readline().split())) for _ in range(m)]
    k = int(sys.argv[3]) if len(sys.argv) > 3 else min(m, n + 64)
    scale = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    ebound = int(sys.argv[5]) if len(sys.argv) > 5 and int(sys.argv[5]) > 0 else (1 << (d - 1))
    maxbeta = int(sys.argv[6]) if len(sys.argv) > 6 else 60
    A = [r[:n] for r in rows]
    t = [r[n] for r in rows]

    def check(s):
        for a, tt in zip(A, t):
            e = (sum(x * y for x, y in zip(a, s)) - tt) % q
            if e > q // 2:
                e -= q
            if abs(e) > ebound:
                return False
        return True

    dim = k + n + 1
    B = IntegerMatrix(dim, dim)
    for i in range(k):
        B[i, i] = q
    for j in range(n):
        for i in range(k):
            B[k + j, i] = A[i][j]
        B[k + j, k + j] = scale
    for i in range(k):
        B[k + n, i] = -t[i]
    B[k + n, k + n] = 1

    def scan():
        for r in range(dim):
            row = [B[r, c] for c in range(dim)]
            if abs(row[-1]) != 1:
                continue
            sgn = row[-1]
            s = [sgn * row[k + j] // scale for j in range(n)]
            if all(sgn * row[k + j] % scale == 0 for j in range(n)) and check(s):
                return s
        return None

    t0 = time.time()
    LLL.reduction(B)
    s = scan()
    beta = 10
    while s is None and beta <= maxbeta:
        BKZ.reduction(B, BKZ.Param(block_size=beta, strategies=BKZ.DEFAULT_STRATEGY, max_loops=4,
                                   flags=BKZ.AUTO_ABORT | BKZ.MAX_LOOPS), float_type=os.environ.get("FT", "dd"))
        s = scan()
        if s is None:
            beta += 5
    dt = time.time() - t0
    if s is None:
        print(f"solve: n={n} rows={k} dim={dim} no solution up to beta={maxbeta} ({dt:.1f} s)")
        sys.exit(1)
    with open(out, "w") as f:
        f.write(" ".join(map(str, s)) + "\n")
    print(f"solve: n={n} rows={k} dim={dim} solved at beta<={beta} in {dt:.1f} s; all {m} public equations within +-{ebound}")


main()
