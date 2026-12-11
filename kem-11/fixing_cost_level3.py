#!/usr/bin/env python3
"""Fixing-cost estimate for kem-11-6 (COMPASS-KEM-384, Lead).

The finding's model is the lattice-estimator's MATZOV dual hybrid, which is
not run here.  The script prints the figures the note uses instead:

1. the stated sizes from the parameters (control against Table 2, physical
   p. 18), and the sizes at module rank k = 4 with the level-3 d2;
2. the relative deficit of the report's 2^378.8 against 384 bits;
3. the scaling law E = c * k*n*log2(q) / log2(q/sigma)^2, with
   sigma = sqrt(sigma_s * sigma_e), fitted to the report's four dual-hybrid
   figures, and its factor when eta_s = eta_2 goes from 3 to 4;
4. as a cross-check, the primal uSVP block size of the 2016 estimate (GSA)
   at eta 3 and 4 and at k = 4;
5. the failure rate of specification section 3.3 (physical p. 19) at those
   parameters, with the variance of the compression error (Table 3's model)
   and with its second moment (kem-11-5);
6. the sampler output and hash blocks per operation.

It reads params.h from both trees, prints numbers only and implements no
scheme.  Run from the repository root:  python3 -B kem-11/fixing_cost_level3.py
"""
import math
import re
from pathlib import Path

IMPL = Path("kem-11/Implementations and Test_Vectors/Implementations")
TREES = ("Reference_Implementation", "Optimized_Implementation")
TABLE2 = {128: (672, 768), 256: (1312, 1472), 384: (2144, 2432), 512: (2848, 3264)}
TABLE3 = {128: -189.27, 256: -181.13, 384: -404.51, 512: -250.31}
REPORT_DH = {128: 137.9, 256: 265.1, 384: 378.8, 512: 520.0}  # kem-11-6, MATZOV dual hybrid


def levels(tree):
    text = (IMPL / tree / "COMPASS-KEM-384" / "params.h").read_text()
    out = {}
    for lv, blk in re.findall(r"SECURITY_LEVEL == (\d+)\)(.*?)(?=#elif|#else|#endif)", text, re.S):
        out[int(lv)] = {key: int(re.search(rf"#define COMPASS_KEM_{key}\s+(\d+)", blk).group(1))
                        for key in ("K", "L", "N", "Q", "ETA1", "ETA2", "D", "D1", "D2")}
    return out


def sizes(p, k=None):
    k = p["K"] if k is None else k
    bits = math.ceil(math.log2(p["Q"]))
    pk = k * p["N"] * (bits - p["D"]) // 8 + 32
    ct = k * p["N"] * (bits - p["D1"]) // 8 + p["N"] * (bits - p["D2"]) // 8
    return pk, ct


# ---- compression error law, section 2.3.3 (physical pp. 11-12) ----
def rounding(q, d):
    out = {}
    for x in range(q):
        y = (x - (1 if x > 0 else 0)) >> d
        e = (y << d) + (1 << (d - 1)) - x
        out[e] = out.get(e, 0) + 1 / q
    return out


def moments(law):
    m = sum(e * p for e, p in law.items())
    s = sum(e * e * p for e, p in law.items())
    return m, s, s - m * m


def dfr(p, k, eta, second_moment):
    """Section 3.3 Gaussian model, union bound over n coefficients."""
    n, q = p["N"], p["Q"]
    i = 1 if second_moment else 2
    vt = moments(rounding(q, p["D"]))[i]
    v1 = moments(rounding(q, p["D1"]))[i]
    e2 = rounding(q, p["D2"])
    vs = eta / 2
    sigma = math.sqrt(n * (k * vt * vs + k * v1 * vs))
    t = (q - 1) / 4
    tail = lambda x: 0.5 * math.erfc(x / (sigma * math.sqrt(2)))
    per = sum(pr * (tail(t - e) + tail(t + e)) for e, pr in e2.items())
    return math.log2(per) + math.log2(n)


# ---- scaling law ----
SIGMA_E = math.sqrt(moments(rounding(7681, 2))[2])   # uniform on four values, sd sqrt(1.25)


def law(k, n, q, eta):
    s = math.sqrt(math.sqrt(eta / 2) * SIGMA_E)
    return k * n * math.log2(q) / math.log2(q / s) ** 2


# ---- 2016 primal uSVP estimate (GSA), secret rescaled to the error ----
def delta(b):
    return ((math.pi * b) ** (1 / b) * b / (2 * math.pi * math.e)) ** (1 / (2 * (b - 1)))


def usvp_beta(n, q, ss, se, mmax):
    best = None
    lnu = math.log(se / ss)
    for m in range(64, mmax + 1, 8):
        d = m + n + 1
        lv = (m * math.log(q) + n * lnu) / d
        for b in range(60, d):
            if math.log(se) + 0.5 * math.log(b) <= (2 * b - d) * math.log(delta(b)) + lv:
                if best is None or b < best:
                    best = b
                break
    return best


def blocks(inp, out, b):
    return math.ceil((inp + 1) / b) + math.ceil(out / b) - 1


def main():
    lv = levels(TREES[0])
    if levels(TREES[1]) != lv:
        raise SystemExit("params.h differs between the trees")
    p3 = lv[384]
    print("1. sizes (pk, ct) from params.h, against Table 2:")
    for level, p in sorted(lv.items()):
        print(f"   COMPASS-KEM-{level}: k={p['K']} n={p['N']} q={p['Q']} eta={p['ETA1']}/{p['ETA2']} "
              f"d2={p['D2']}: {sizes(p)}  Table 2 {TABLE2[level]}")
    pk0, ct0 = sizes(p3)
    pk4, ct4 = sizes(p3, k=4)
    print(f"   COMPASS-KEM-384 at k=4, d2={p3['D2']}: pk {pk4} ({100 * (pk4 / pk0 - 1):+.1f}%), "
          f"ct {ct4} ({100 * (ct4 / ct0 - 1):+.1f}%)")

    print("2. relative deficit of the report's dual hybrid:")
    print(f"   (384 - {REPORT_DH[384]}) / 384 = {100 * (384 - REPORT_DH[384]) / 384:.2f}%; "
          f"needed factor {384 / REPORT_DH[384]:.4f}")

    print(f"3. law E = c * k n log2 q / log2(q/sigma)^2, sigma = sqrt(sd_s * sd_e), sd_e = {SIGMA_E:.4f}:")
    for level, p in sorted(lv.items()):
        base = law(p["K"], p["N"], p["Q"], p["ETA1"])
        print(f"   COMPASS-KEM-{level}: law {base:.2f}, report 2^{REPORT_DH[level]}, c = {REPORT_DH[level] / base:.4f}")
    f4 = law(3, 512, 7681, 4) / law(3, 512, 7681, 3)
    print(f"   COMPASS-KEM-384, eta 3 -> 4: factor {f4:.4f}, 2^{REPORT_DH[384] * f4:.1f}")

    print("4. cross-check, 2016 primal uSVP block size (GSA):")
    b3 = usvp_beta(1536, 7681, math.sqrt(1.5), SIGMA_E, 1536)
    b4 = usvp_beta(1536, 7681, math.sqrt(2.0), SIGMA_E, 1536)
    bk = usvp_beta(2048, 7681, math.sqrt(1.5), SIGMA_E, 2048)
    print(f"   k=3 eta=3: beta {b3}; eta=4: beta {b4} (factor {b4 / b3:.4f}, 2^{REPORT_DH[384] * b4 / b3:.1f}); "
          f"k=4 eta=3: beta {bk}")

    print("5. failure rate, section 3.3 model, union over n coefficients (log2):")
    for label, k, eta in (("k=3 eta=3 (submitted)", 3, 3), ("k=3 eta=4", 3, 4), ("k=4 eta=3", 4, 3)):
        print(f"   {label}: variance {dfr(p3, k, eta, False):.2f}, second moment {dfr(p3, k, eta, True):.2f}")
    print(f"   Table 3: {TABLE3[384]}")

    print("6. sampler, per polynomial eta*n/4 bytes; blocks per call ceil((in+1)/b)+ceil(out/b)-1:")
    for eta in (3, 4):
        out = eta * 512 // 4
        print(f"   eta={eta}: {out} bytes; b=64: {blocks(33, out, 64)} (32-byte seed), "
              f"{blocks(65, out, 64)} (64-byte seed); b=136: {blocks(33, out, 136)}, {blocks(65, out, 136)}")


if __name__ == "__main__":
    main()
