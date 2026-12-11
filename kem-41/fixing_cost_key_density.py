#!/usr/bin/env python3
"""Fixing-cost estimate for kem-41-6 (ZEN-512 and ZEN-512-backup, Lead).

The finding's model is the lattice-estimator's primal BDD attack under Z-shape
basis models, which is not run here.  The script prints the figures the note
uses instead:

1. the parameters and stated sizes read from ZEN_512/params.h and the key
   sampler, against Table 3 (physical p. 25);
2. the relative deficit of the report's 2^497.1 (ZGSA) and 2^508.6 (CN11)
   against 512 bits;
3. the scaling law beta ~ 1/log2(q/sigma)^2 at fixed n and q, with
   sigma = sqrt(sd_f * sd_g), checked on the two n = 512 rows of Table 1
   (physical p. 24), which differ only in the key distributions, and its
   factor for denser key distributions from the family of section 2.1;
4. the averaged decryption-failure model of section 5.3 as implemented by
   the kem-41-1 witness (kem-41/reproduce_dfr_model.py), recomputed here
   without NumPy for the submitted and the denser keys, for ZEN-512
   (769 -> 256) and ZEN-512-backup (769 -> 769);
5. the hash blocks of key generation, with an ideal XOF and as built.

It prints numbers only and implements no scheme.  Run from the repository
root:  python3 -B kem-41/fixing_cost_key_density.py   (about 25 seconds on
14 cores; set NGCC_JOBS to limit the processes).
"""
import math
import os
import re
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

REF = Path("kem-41/Implementations/Reference_Implementation/ZEN_512")
Q, N, SEED = 769, 2048, 64                                 # params.h: ZEN_Q, ZEN_N, SEED_LEN_BYTES
REPORT = {"ZGSA": 497.1, "CN11": 508.6, "GSA": 530.5}           # kem-41-6, MATZOV primal BDD
TABLE1_N512 = {"ZEN-light": (139.4, 118.6), "ZEN-128": (148.7, 128.5)}  # NTRU MATZOV, CoreSVP

# ---- coefficient laws of section 2.1 (physical p. 6) ----
def S(a):
    return {-1: a, 0: 1 - 2 * a, 1: a}


def B(k):
    return {x: math.comb(2 * k, x + k) / 4 ** k for x in range(-k, k + 1)}


def conv(A, Bl):
    C = {}
    for a, pa in A.items():
        for b, pb in Bl.items():
            C[a + b] = C.get(a + b, 0) + pa * pb
    return C


def var(D):
    m = sum(x * p for x, p in D.items())
    return sum((x - m) ** 2 * p for x, p in D.items())


# (label, Dg, Df, XOF bits per coefficient of g and of f)
KEYS = (
    ("S3/32, S3/32 (submitted)", S(3 / 32), S(3 / 32), 5, 5),
    ("S1/8, S1/8", S(1 / 8), S(1 / 8), 3, 3),
    ("S3/32+S1/16, S3/32", conv(S(3 / 32), S(1 / 16)), S(3 / 32), 9, 5),
    ("S3/16, S3/32", S(3 / 16), S(3 / 32), 4, 5),
    ("S1/8, S3/32", S(1 / 8), S(3 / 32), 3, 5),
)
ROWS = (("ZEN-512", 256), ("ZEN-512-backup", None))
DS = DE = S(1 / 8)                                               # Table 3, ZEN-512 rows


# ---- section 5.3 failure model, as in kem-41/reproduce_dfr_model.py ----
def modswitch(x, q, rq):
    return int((x * rq + q / 2) / q)


def centered(x, q):
    a = x % q
    return a if a < q / 2 else a - q


def modswitch_error(q, rq):
    D = {}
    for x in range(q):
        d = centered(x - modswitch(modswitch(x, q, rq), rq, q), q)
        D[d] = D.get(d, 0) + 1 / q
    return D


def prune(D, t=2. ** -500):
    return {x: p for x, p in D.items() if p > t}


def power(A, i):
    D = {0: 1.0}
    for ch in bin(i)[2:]:
        D = prune(conv(D, D))
        if ch == "1":
            D = prune(conv(D, A))
    return D


def row(v, x, y, u):
    """y0*(x M)[u0] + y1*(x M)[u1], M the rows v, rot(v), rot^2(v), rot^3(v)."""
    s1, s2, s3, s4 = v
    M = ((s1, s2, s3, s4), (-s4, s1, s2, s3), (-s3, -s4, s1, s2), (-s2, -s3, -s4, s1))
    r = [sum(x[i] * M[i][j] for i in range(4)) for j in range(4)]
    return y[0] * r[u[0]] + y[1] * r[u[1]]


def quads(D):
    for a, pa in D.items():
        for b, pb in D.items():
            for c, pc in D.items():
                for d, pd in D.items():
                    yield (a, b, c, d), pa * pb * pc * pd


def l1_tgr(Dg, Dr, y, u):
    out = {}
    rq = list(quads(Dr))
    for v, pv in quads(Dg):
        for (e1, e2, e3, e4), pe in rq:
            t = row(v, (e1 - e3, e2 - e4, e1 + e3, e2 + e4), y, u)
            out[t] = out.get(t, 0) + pv * pe
    return out


def l1_tfe(Df, De, y, u):
    out = {}
    eq = list(quads(De))
    for v, pv in quads(Df):
        for (e1, e2, e3, e4), pe in eq:
            for m in (0, 1):
                t = row(v, (e1 - e3, e2 - e4, e1 + e3 + m, e2 + e4 + m), y, u)
                out[t] = out.get(t, 0) + pv * pe * 0.5
    return out


Y_LIST = ((1, 1), (1, -1), (-1, 1), (-1, -1))
U_LIST = ((0, 1), (0, 3), (1, 2), (2, 3))


def task(args):
    ki, rq, y, u = args
    _, Dg, Df, _, _ = KEYS[ki]
    De = conv(DE, modswitch_error(Q, rq)) if rq else DE
    D = power(conv(l1_tfe(Df, De, y, u), l1_tgr(Dg, DS, y, u)), N // 4)
    tail = sum(p for x, p in D.items() if x >= Q)
    return ki, rq, tail * N / 4


def main():
    params = (REF / "params.h").read_text()
    for pat in (r"#define ZEN_N 2048\b", r"#define ZEN_Q 769\b",
                r"ZEN_INDCPA_PUBLICKEY_LEN_BYTES 2458", r"ZEN_INDCPA_CIPHERTEXT_LEN_BYTES 2048"):
        if not re.search(pat, params):
            raise SystemExit(f"params.h no longer matches {pat}")
    poly = (REF / "poly.c").read_text()
    if "tenary3_32(a, buf);" not in poly or "tenary1_8(a, buf);" not in poly:
        raise SystemExit("poly.c no longer samples f, g with tenary3_32 and s, e with tenary1_8")
    print("1. ZEN_512: n 2048, q 769, pk 2458 B, ct 2048 B (backup row: ct 2458 B), Table 3: 2458 / 2048 / 2458")

    print("2. relative deficit against 512:")
    for k in ("ZGSA", "CN11"):
        print(f"   {k}: (512 - {REPORT[k]}) / 512 = {100 * (512 - REPORT[k]) / 512:.2f}%, "
              f"needed factor {512 / REPORT[k]:.4f}")

    def L(Dg, Df):
        s = math.sqrt(math.sqrt(var(Dg)) * math.sqrt(var(Df)))
        return math.log2(Q / s)

    print("3. law beta ~ 1/log2(q/sigma)^2, sigma = sqrt(sd_f sd_g):")
    light, z128 = (conv(B(1), S(1 / 16)), S(1 / 8)), (conv(B(1), S(1 / 8)), B(1))
    lawr = (L(*light) / L(*z128)) ** 2
    (m1, c1), (m2, c2) = TABLE1_N512["ZEN-light"], TABLE1_N512["ZEN-128"]
    print(f"   Table 1, n = 512: ZEN-light -> ZEN-128 law {lawr:.4f}; "
          f"MATZOV {m2}/{m1} = {m2 / m1:.4f}; CoreSVP {c2}/{c1} = {c2 / c1:.4f}")
    base = L(KEYS[0][1], KEYS[0][2])
    for label, Dg, Df, _, _ in KEYS:
        f = (base / L(Dg, Df)) ** 2
        print(f"   (Dg, Df) = ({label}): var_g {var(Dg):.4f}, var_f {var(Df):.4f}, factor {f:.4f}, "
              f"ZGSA 2^{REPORT['ZGSA'] * f:.1f}, CN11 2^{REPORT['CN11'] * f:.1f}")

    print("4. averaged failure model of section 5.3 (log2), union over n/4 blocks:")
    jobs = int(os.environ.get("NGCC_JOBS", os.cpu_count() or 1))
    tasks = [(ki, rq, y, u) for ki in range(len(KEYS)) for _, rq in ROWS for y in Y_LIST for u in U_LIST]
    tot = {}
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        for ki, rq, v in pool.map(task, tasks):
            tot[ki, rq] = tot.get((ki, rq), 0) + v
    for ki, (label, *_rest) in enumerate(KEYS):
        cells = ", ".join(f"{name} 2^{math.log2(tot[ki, rq] + 2. ** -500):.2f}" for name, rq in ROWS)
        print(f"   ({label}): {cells}")
    print("   Table 3: ZEN-512 -179 (Table 2: -179.6), ZEN-512-backup -339 (Table 2: -339.6); "
          "kem-41-1 witness: -179.51, -338.83")

    print("5. key generation hashing: expected 2 draws of f (pke.c:28-51, check_poly_inv_Z2 passes with"
          " probability 1/2), 1 draw of g, and the 512-bit hash of the 2458-byte public key:")
    seed, pk = SEED + 1, 2458                      # zen_pseudoXOF appends a nonce byte to the 64-byte seed

    def ideal(inp, out, b):                        # blocks of an ideal sponge or XOF of rate b
        return math.ceil((inp + 1) / b) + math.ceil(out / b) - 1

    def sm3(nbytes):                               # SM3 compressions for nbytes of input
        return math.ceil((nbytes + 9) / 64)

    def as_built(out):                             # pseudoXOF: one SM3 call per 32 output bytes,
        return (out // 32) * sm3(seed + 4)         # on the seed, nonce and a 4-byte counter
    # pseudohash_512 (auxfunc.c:224-279): HMAC over 0x0200 || pk, SM3 of pk || 0x0200, SM3 of 64 bytes
    hpk = sm3(64 + 2 + pk) + sm3(64 + 32) + sm3(pk + 2) + sm3(64)
    for label, _, _, bg, bf in KEYS:
        og, of = bg * N // 8, bf * N // 8
        b64 = 2 * ideal(seed, of, 64) + ideal(seed, og, 64) + ideal(pk, 64, 64)
        b136 = 2 * ideal(seed, of, 136) + ideal(seed, og, 136) + ideal(pk, 64, 136)
        c = 2 * as_built(of) + as_built(og) + hpk
        print(f"   ({label}): XOF bits {bg}n per g, {bf}n per f; ideal blocks b=64 {b64}, b=136 {b136}; "
              f"as-built SM3 compressions {c} (public-key hash {hpk})")


if __name__ == "__main__":
    main()
