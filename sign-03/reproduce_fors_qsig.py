#!/usr/bin/env python3
"""sign-03-2: evaluate CEDRUS+C Sec. 3.2, eq. (3.1)-(3.2) (physical p. 45) for all eight sets.

p_Succ(Q) = sum_q C(Q,q) 2^(-h q) (1 - 2^-h)^(Q-q) * (1 - (1 - 2^-a)^q)^k * 2^-a'
is the probability that one public H_msg trial gives a forgery from Q collected
signatures; -log2 p_Succ(Q) is the expected trial count.  The binomial phi is
evaluated exactly in log space.  (h, k, a, a') are read from the submitted
parameter headers of both trees and checked against Table 1.1 (physical p. 38).
Run from the ngcc1 or ngcc-harness root.
"""
import math
import os
import sys

ROOT = os.environ.get("NGCC_ROOT") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
# set: (h, k, a, a', claimed classical level, NGCC level), Table 1.1
TABLE = {"160s": (67, 13, 12, 15, 160, 128), "160f": (66, 30, 7, 9, 160, 128),
         "256s": (65, 22, 13, 14, 256, 256), "256f": (66, 44, 8, 10, 256, 256),
         "384s": (67, 33, 13, 17, 384, 384), "384f": (64, 55, 10, 12, 384, 384),
         "512s": (65, 44, 14, 15, 512, 512), "512f": (67, 59, 11, 12, 512, 512)}
MACROS = ("SPX_FULL_HEIGHT", "SPX_FORS_TREES", "SPX_FORS_HEIGHT", "SPX_FORS_ZERO_LAST_BITS")


def header_params(tree, s):
    path = os.path.join(ROOT, "sign-03", "Implementations", tree, "CEDRUSC-" + s, "params",
                        "params-cedrusc-sm3-" + s + ".h")
    vals = {}
    with open(path, encoding="latin-1") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "#define" and parts[1] in MACROS:
                vals[parts[1]] = int(parts[2])
    return tuple(vals.get(m) for m in MACROS)


def bits(lq, h, k, a, ap):
    Q, p = 2.0 ** lq, 2.0 ** -h
    l1p, lb = math.log1p(-p), math.log1p(-2.0 ** -a)
    mean = Q * p
    logc, terms = 0.0, []
    for q in range(1, int(mean + 40 * math.sqrt(mean) + 200) + 1):
        logc += math.log(Q - (q - 1)) - math.log(q)
        terms.append(logc + q * math.log(p) + (Q - q) * l1p + k * math.log(-math.expm1(q * lb)))
    m = max(terms)
    return ap - (m + math.log(sum(math.exp(t - m) for t in terms))) / math.log(2)


def crossing(h, k, a, ap, target):
    lo, hi = 60.0, 80.0
    for _ in range(40):
        mid = (lo + hi) / 2
        if bits(mid, h, k, a, ap) < target:
            hi = mid
        else:
            lo = mid
    return hi


def main():
    ok = True
    for s, row in TABLE.items():
        for tree in ("Reference_Implementation", "Optimized_Implementation"):
            try:
                got = header_params(tree, s)
            except OSError as exc:
                print("NOT CONFIRMED sign-03-2: cannot read %s %s header: %s" % (tree, s, exc))
                return 1
            if got != row[:4]:
                print("NOT CONFIRMED sign-03-2: %s %s header (h,k,a,a') = %s, Table 1.1 = %s" % (tree, s, got, row[:4]))
                return 1
    print("headers: (h, k, a, a') of all 16 trees match Table 1.1")
    # calibration against the published 160-set values at Q = 2^64
    c160f, c160s = bits(64, *TABLE["160f"][:4]), bits(64, *TABLE["160s"][:4])
    cal = abs(c160f - 160.09) < 0.01 and abs(c160s - 160.49) < 0.01
    print("control: Q = 2^64 gives 2^-%.3f (160f) and 2^-%.3f (160s): %s" % (c160f, c160s, "match" if cal else "MISMATCH"))
    ok &= cal
    print("set   claim | bits at Q=2^64  2^65     2^72     2^80   | below claim from Q = 2^x")
    for s, (h, k, a, ap, claim, ngcc) in TABLE.items():
        b = [bits(q, h, k, a, ap) for q in (64, 65, 72, 80)]
        x = crossing(h, k, a, ap, claim)
        print("%-5s %5d | %8.3f %8.3f %8.3f %8.3f | %.3f" % (s, claim, b[0], b[1], b[2], b[3], x))
        if b[0] < claim:          # the per-key requirement of 2^64 signatures must still hold
            print("NOT CONFIRMED sign-03-2: %s is already below its claim at 2^64" % s)
            ok = False
            continue
        if b[1] < claim:
            print("ATTACK sign-03-2 %s CONFIRMED: below %d bits from 2^%.3f signatures (2^%.2f trials at 2^65), "
                  "%.2f bits at 2^64" % (s, claim, x, b[1], b[0]))
        if ngcc != claim:
            print("  %s against the NGCC %d-bit level: below from 2^%.3f signatures" % (s, ngcc, crossing(h, k, a, ap, ngcc)))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
