#!/usr/bin/env python3
"""kex-07-5: the submitted NEV-AKE-C2 and NEV-AKE-C2* draw (chi_f, chi_g) = (B1, T1/8), as Table 2
prints them, and with that assignment the failure bound of section 4.2 is about 2^-141.6, not the
published 2^-162.

The script checks the selectors ETA_F and ETA_G of the PARAMS == 8 (NEV-AKE-C2) and PARAMS == 2
(NEV-AKE-C2*) blocks in every submitted params.h, then evaluates the union bound of section 4.2,
eqs. (3)-(6) (physical pp. 24-25): for each sign vector y in {+-1}^4 the exact law of <e''_j, y> for one
column of four coefficients (g r for the n/4 columns, f' m for the other columns, f' m + e' for the
column itself), by direct convolution, then the union over the 16 y and the n/4 columns; failure is
||e''_j||_1 >= k(q - 1)/4 = q - 1 (k = 4, pack.c poly_tomsg).
Controls: NEV-AKE-C1 (PARAMS == 7, published 2^-160) and NEV-AKE-C2 with chi_f and chi_g exchanged
(published 2^-162).  For NEV-AKE-C2* the compression error of pack.c plays the role of r.
Requires numpy.  Run from the repository root: python3 -B kex-07/reproduce_failure_rate.py
"""
import os, re, sys
from itertools import product
from math import comb, log2
from pathlib import Path

ID = "kex-07-5"
SUB = Path("kex-07") / "Implementations and Test_Vectors" / "Implementations"
here = Path(__file__).resolve().parent
ROOT = next((r for r in (Path(os.environ.get("NGCC_ROOT", here.parent)), Path.cwd())
             if (r / SUB).is_dir()), here.parent)
IMPL = ROOT / SUB
for var in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(var, "1")
try:
    import numpy as np
except ImportError:
    print(f"SKIP {ID}: numpy is required for the exact convolution"); sys.exit(77)


def cbd(eta): return {v: comb(2 * eta, eta + v) / 4.0 ** eta for v in range(-eta, eta + 1)}
def ternary(p): return {-1: p, 0: 1 - 2 * p, 1: p}
def law(sel): return ternary(1 / 8) if sel == 8 else ternary(1 / 3) if sel == 9 else cbd(sel)   # sample.c


def block(text, pid):
    m = re.search(rf"#(?:el)?if \(PARAMS == {pid}\)", text)
    body = text[m.end():]
    body = body[:re.search(r"#elif|#else|#endif", body).start()]
    get = lambda k: (lambda r: int(r.group(1)) if r else None)(re.search(rf"#define {k}\s+(\d+)", body))
    return {k: get(k) for k in ("PARAM_N", "PARAM_Q", "ETA_F", "ETA_G", "ETA_R", "ETA_E", "COMPRESS")}


def compression_error(q):
    """Decompress(Compress(x)) - x (pack.c), x uniform in [0, q-1], centred."""
    out = {}
    for x in range(q):
        t = ((x * 341 + 469) >> 10) & 0xff
        d = (((t * q + 128) >> 8) - x + q // 2) % q - q // 2
        out[d] = out.get(d, 0.0) + 1.0 / q
    return out


def twist(y): return [[y[(s + u) % 4] * (-1 if s + u >= 4 else 1) for u in range(4)] for s in range(4)]


def term(a_law, b_law, M, shift=None):
    """Law of a^T M b (+ shift(b)) for a, b with four i.i.d. coefficients: <a b, y> in Z[Y]/(Y^4 + 1)."""
    out, vals = {}, sorted(b_law)
    for b in product(vals, repeat=4):
        pb = b_law[b[0]] * b_law[b[1]] * b_law[b[2]] * b_law[b[3]]
        w = [sum(M[s][u] * b[u] for u in range(4)) for s in range(4)]
        part = {0: pb}
        for s in range(4):
            nxt = {}
            for v, pv in part.items():
                for a, pa in a_law.items():
                    nxt[v + a * w[s]] = nxt.get(v + a * w[s], 0.0) + pv * pa
            part = nxt
        off = shift(b) if shift else 0
        for v, pv in part.items():
            out[v + off] = out.get(v + off, 0.0) + pv
    return out


def own_column(y):
    """<e'_j, y>: e'_i = (u_i - M_j)/2, u_i = sum_{t<=i} m_t - sum_{t>i} m_t, M_j its parity (Lemma 3)."""
    def shift(m):
        bit = sum(m) % 2
        return sum(((sum(m[:i + 1]) - sum(m[i + 1:]) - bit) // 2) * y[i] for i in range(4))
    return shift


def arr(d):
    lo = min(d); p = np.zeros(max(d) - lo + 1)
    for k, v in d.items(): p[k - lo] += v
    return lo, p


def conv(A, B, L=4000):
    lo, p = A[0] + B[0], np.convolve(A[1], B[1])
    a, b = max(0, -L - lo), min(len(p), L - lo + 1)
    return lo + a, p[a:b]


def power(A, n):
    R, B = (0, np.array([1.0])), A
    while n:
        if n & 1: R = conv(R, B)
        n >>= 1
        if n: B = conv(B, B)
    return R


def rate(n, q, f, g, r, e):
    cols, total = n // 4, 0.0
    for y in product((1, -1), repeat=4):
        M = twist(y)
        S = conv(power(arr(term(g, r, M)), cols), power(arr(term(f, e, M)), cols - 1))
        lo, p = conv(S, arr(term(f, e, M, own_column(y))))
        total += float(p[max(0, q - 1 - lo):].sum())
    return log2(total * cols)


def main():
    if not IMPL.is_dir():
        print(f"NOT CONFIRMED {ID}: {IMPL} not found"); return 1
    copies = sorted(IMPL.rglob("params.h"))
    sel = set()
    for t in copies:
        text = t.read_text()
        b2, b8 = block(text, 2), block(text, 8)
        sel.add((b8["ETA_F"], b8["ETA_G"], b2["ETA_F"], b2["ETA_G"]))
    print(f"{len(copies)} params.h copies; (ETA_F, ETA_G) of PARAMS 8 (C2) and 2 (C2*): {sorted(sel)}")
    if len(copies) != 18 or sel != {(1, 8, 1, 8)}:
        print(f"NOT CONFIRMED {ID}: the C2 key selectors are not (1, 8) in all 18 copies"); return 1
    ref = IMPL / "Reference_Implementation"
    for d, pid in (("NEV-AKE-C2", 8), ("NEV-AKE-C2-c", 2), ("NEV-AKE-C1", 7)):
        if not (ref / d / "Makefile").is_file():
            continue  # the public harness omits the submitted Makefiles; the mapping is checked where present
        mk = (ref / d / "Makefile").read_text()
        kat = re.search(r"^KAT_TARGETS = (\S+)", mk, re.M)
        if not kat or not re.search(rf"^{re.escape(kat.group(1))}:[^\n]*\n[^\n]*-DPARAMS={pid} ", mk, re.M):
            print(f"NOT CONFIRMED {ID}: {d}/Makefile does not build its KAT with PARAMS={pid}"); return 1
    sc = (ref / "NEV-AKE-C2" / "sample.c").read_text()
    for needle in ("#if ETA_F == 1\n    poly_binomial_dist1(f, seed, nonce);",
                   "#elif ETA_G == 8\n\tpoly_bias8_ternary(g, seed, nonce);"):
        if needle not in sc:
            print(f"NOT CONFIRMED {ID}: sample.c no longer maps the selectors as cited"); return 1
    text = (ref / "NEV-AKE-C2" / "params.h").read_text()
    c1, c2, c2s = block(text, 7), block(text, 8), block(text, 2)
    e = cbd(c2["ETA_E"])
    r1 = rate(c1["PARAM_N"], c1["PARAM_Q"], law(c1["ETA_F"]), law(c1["ETA_G"]), law(c1["ETA_R"]), cbd(c1["ETA_E"]))
    swap = rate(c2["PARAM_N"], c2["PARAM_Q"], law(c2["ETA_G"]), law(c2["ETA_F"]), law(c2["ETA_R"]), e)
    asis = rate(c2["PARAM_N"], c2["PARAM_Q"], law(c2["ETA_F"]), law(c2["ETA_G"]), law(c2["ETA_R"]), e)
    star = rate(c2s["PARAM_N"], c2s["PARAM_Q"], law(c2s["ETA_F"]), law(c2s["ETA_G"]),
                compression_error(c2s["PARAM_Q"]), cbd(c2s["ETA_E"]))
    print(f"control NEV-AKE-C1 (PARAMS 7): 2^{r1:.2f} (published 2^-160)")
    print(f"control NEV-AKE-C2 with chi_f, chi_g exchanged to (T1/8, B1): 2^{swap:.2f} (published 2^-162)")
    print(f"NEV-AKE-C2 as submitted (PARAMS 8, (B1, T1/8)): 2^{asis:.2f}; "
          f"NEV-AKE-C2* as submitted (PARAMS 2): 2^{star:.2f}")
    if abs(r1 + 160) < 3 and abs(swap + 162) < 3 and asis > -150 and star > -150:
        print(f"ATTACK {ID} NEV-AKE-C2 CONFIRMED: failure bound 2^{asis:.1f} with the submitted key "
              f"distributions, against the published 2^-162")
        print(f"ATTACK {ID} NEV-AKE-C2* CONFIRMED: failure bound 2^{star:.1f} with the submitted key "
              f"distributions, against the published 2^-162")
        return 0
    print(f"NOT CONFIRMED {ID}: the rates differ from those this witness was written for"); return 1


if __name__ == "__main__":
    sys.exit(main())
