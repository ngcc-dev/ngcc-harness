#!/usr/bin/env python3
"""Fixing-cost counts for sign-13 (GreatWall). Stdlib only; prints numbers.

1. Control: signature sizes of all eight profiles from the signature tuple
   of Algorithm 2 against Tables 10 and 11 (physical p. 60).
2. Keccak-f[1600] calls per signature at GreatWall-512s/f in the submitted
   code, and the calls added when H1 absorbs at a rate of 576 bits
   (capacity 1024) instead of SHAKE256's 1088 bits (capacity 512).
3. Upper bounds on the Keccak share of 512s/512f signing (Tables 10, 11).
4. sign-13-9: the probability P_open that a decoded chall3 gives an opening
   of at most T_open seeds, sampled with a fixed seed over the submitted
   tree layout and threshold rule; expected chall3 hash calls with w_grind
   zero bits and with one more zero bit outside Delta; at 128s also with
   T_open raised by one or two seeds.
5. Keccak-f[1600] calls and AES key expansions and blocks of one reference
   signature in all eight sets, with the grinding at both bit counts.
6. The time per Keccak-f call that the 512s and 512f rows of Table 11 allow,
   and the grinding share and the added share of signing in each set.

Nothing here implements the scheme.
Run: python3 -B sign-13/fixing_cost_keccak_count.py   (about 40 s)
"""

import random
from math import ceil, sqrt

B = 16
# name, lambda, witness bits, tau, w_grind, T_open, k0, k1, tau0, signature bytes
# (tau, w, T_open and sizes: Tables 10/11; witness bits l = 16*ceil(n/8) for
#  w = (pt, x1), n from Table 2, as WITNESS_BITS in owf_proof.h:10-36;
#  k0, k1, tau0 from Algorithm 18 with lambda - w_grind challenge bits)
SETS = [
    ("128s", 128, 288, 11, 7, 100, 11, 11, 0, 2758),
    ("128f", 128, 288, 16, 8, 108, 8, 7, 8, 3396),
    ("192s", 192, 400, 16, 8, 183, 12, 11, 8, 6804),
    ("192f", 192, 400, 24, 8, 184, 8, 7, 16, 8012),
    ("256s", 256, 528, 22, 6, 246, 12, 11, 8, 12236),
    ("256f", 256, 528, 32, 7, 248, 8, 7, 25, 14260),
    ("512s", 512, 1056, 44, 0, 512, 12, 11, 28, 50012),
    ("512f", 512, 1056, 64, 0, 512, 8, 8, 0, 57812),
]


def absorb_calls(nbytes, rate_bytes):
    """Keccak-f calls to absorb nbytes plus padding and give one output block."""
    return nbytes // rate_bytes + 1


def main():
    print("1. Signature size control (bytes)")
    for (name, lam, ell, tau, w, topen, k0, k1, tau0, spec) in SETS:
        assert tau0 * k0 + (tau - tau0) * k1 == lam - w, name
        ellhat = ell + 2 * lam + B
        bits = ((tau - 1) * ellhat + (lam + B) + ell + lam
                + (2 * tau + topen) * lam + lam + 128 + 32)
        assert bits % 8 == 0 and bits // 8 == spec, name
        print("   GreatWall-%s  %6d" % (name, bits // 8))

    print()
    print("2. Keccak-f[1600] calls per signature at lambda = 512")
    lam = 512
    seed, iv = lam // 8, 16
    assert seed + iv + 1 < 136            # PRG input fits one SHAKE256 block
    totals = {}
    for (name, lam_, ell, tau, w, topen, k0, k1, tau0, spec) in SETS:
        if lam_ != 512:
            continue
        sizes = [2 ** k0] * tau0 + [2 ** k1] * (tau - tau0)
        leaves = sum(sizes)
        ellhat = ell + 2 * lam + B
        # tree PRG: 2*lambda bits per node in SHAKE256 calls of 32 bytes
        tree = (leaves - 1) * ((2 * lam // 8) // 32)
        # leaf H0: one SHAKE256 call squeezing 3*lambda bits = 192 bytes
        leaf = leaves * ceil((3 * lam // 8) / 136)
        # VOLE PRG: ceil(l_hat / 128) SHAKE256 calls of 16 bytes per leaf seed
        vole = leaves * ceil(ellhat / 128)
        # H1 over the leaf commitments of each vector (2*lambda bits each, one
        # domain byte), then over the tau digests
        def h1(rate):
            n = sum(absorb_calls(s * 2 * lam // 8 + 1, rate) for s in sizes)
            return n + absorb_calls(tau * 2 * lam // 8 + 1, rate)
        base = tree + leaf + vole + h1(136)
        added = h1(72) - h1(136)
        totals[name] = base
        print("   GreatWall-%s: leaves %6d; tree %7d, leaf %7d, VOLE %8d, H1 %6d"
              % (name, leaves, tree, leaf, vole, h1(136)))
        print("        total %8d; H1 at rate 72 bytes %6d; added %6d = +%.2f%%"
              % (base, h1(72), added, 100.0 * added / base))

    print()
    print("3. Upper bounds on the Keccak share of signing from stated timings (ms)")
    for label, s_ms, f_ms in (("Table 11, reference", 6087.004, 2424.320),
                              ("Table 10, optimized", 392.83, 80.90)):
        calls_s, calls_f = totals["512s"], totals["512f"]
        per_call = s_ms / calls_s            # if all of 512s signing were Keccak
        share_f = calls_f * per_call / f_ms
        other = f_ms * (1.0 - share_f)       # non-Keccak work at 512f, at least
        share_s = (s_ms - other) / s_ms
        print("   %s: 512f at most %.0f%%, 512s at most %.0f%%"
              % (label, 100 * share_f, 100 * share_s))

    grind(totals)


# ---------------------------------------------------------------------------
# sign-13-9: chall3 grinding.

# public-key and secret-key bytes (faest.h:26-27; Tables 10/11), SHAKE rate in
# bytes (hash.h:14-21: SHAKE128 for lambda <= 128, else SHAKE256), signing
# time in ms (Table 11, reference; Table 10, optimized), sampler sample counts
PK = {128: 36, 192: 50, 256: 66, 512: 132}
RATE = {128: 168, 192: 136, 256: 136, 512: 136}
SIGN_REF = {"128s": 111.114, "128f": 27.973, "192s": 304.655, "192f": 90.280,
            "256s": 565.605, "256f": 208.265, "512s": 6087.004, "512f": 2424.320}
SIGN_OPT = {"128s": 4.59, "128f": 1.04, "192s": 12.08, "192f": 2.57,
            "256s": 14.57, "256f": 4.26, "512s": 392.83, "512f": 80.90}
SAMPLES = {"128s": 1000000, "128f": 200000}
SAMPLES_OTHER = 20000
MSG = 64                       # message bytes, as in the submitted benchmark


def opening_sizes(lam, tau, w, n, seed):
    """Histogram of the number of opened seeds T over n uniform chall3.

    Tree layout of vector_com.h:9-15 (heap of 2L-1 nodes, leaf (a, j) at
    L-1 + tau*j + a for j < 2^k1, else L-1 + tau1*2^k1 + tau0*j + a) and the
    count of vector_com.c:706-730: T = hidden nodes - 2*tau + 1, which is |S|
    of Algorithm 12 (physical p. 23).
    """
    nch = lam - w
    k0, k1 = -(-nch // tau), nch // tau
    tau0 = nch % tau
    tau1 = tau - tau0
    L = tau1 * (1 << k1) + tau0 * (1 << k0)
    short = 1 << k1
    depth = [k0 if a < tau0 else k1 for a in range(tau)]
    mark = bytearray(2 * L - 1)
    rng = random.Random(seed)
    hist = {}
    for _ in range(n):
        touched = []
        for a in range(tau):
            j = rng.getrandbits(depth[a])
            p = L - 1 + (tau * j + a if j < short else tau1 * short + tau0 * j + a)
            mark[p] = 1
            touched.append(p)
            while p > 0:
                q = (p - 1) >> 1
                if mark[q]:
                    break
                mark[q] = 1
                touched.append(q)
                p = q
        for p in touched:
            mark[p] = 0
        t = len(touched) - 2 * tau + 1
        hist[t] = hist.get(t, 0) + 1
    return hist, L


def calls(nbytes, rate):
    """Keccak-f calls to absorb nbytes plus padding (one output block)."""
    return nbytes // rate + 1


def squeeze_extra(nbytes, rate):
    return (nbytes - 1) // rate


def x4_grind_calls(p):
    """Expected Keccak-f calls of force_vector_open: four lanes per batch,
    one permutation per lane (vector_com.c:615-689), until a lane succeeds."""
    return 4.0 / (1.0 - (1.0 - p) ** 4)


def sign_counts(lam, ell, tau, L, sizes):
    """Keccak-f calls and AES work of one reference signature (faest.c)."""
    r = RATE[lam]
    vole_rows = ell + 2 * lam + 16                 # VOLE_ROWS, vole_params.h
    col_len = ceil(vole_rows / 128)                # COL_LEN = VOLE_COL_BLOCKS
    k = {}
    k["leaf"] = L * (1 + squeeze_extra(3 * lam // 8, r))
    k["H1"] = (sum(calls(s * 2 * lam // 8 + 1, r) for s in sizes)
               + calls(tau * 2 * lam // 8 + 1, r))
    k["mu"] = calls(PK[lam] + MSG + 1, r)
    k["H3"] = calls(PK[lam] + 2 * lam // 8 + lam // 8 + 8 + 1, r)
    chal1 = (5 * lam + 64) // 8
    k["chall1"] = (calls(2 * lam // 8 + 2 * lam // 8 + (vole_rows // 8) * (tau - 1)
                         + 16 + 1, r) + squeeze_extra(chal1, r))
    k["hV"] = calls(lam * (lam // 8 + 2) + 1, r)
    chal2 = (3 * lam + 64) // 8
    k["chall2"] = (calls(chal1 + lam // 8 + 2 + 2 * lam // 8 + ell // 8 + 1, r)
                   + squeeze_extra(chal2, r))
    k["prefix"] = 4 * ((chal2 + 2 * lam // 8) // r)
    assert (chal2 + 2 * lam // 8) % r + 5 < r     # one call per attempt
    if lam == 512:
        k["tree"] = (L - 1) * ((2 * lam // 8) // 32)
        k["VOLE"] = L * col_len
        aes = {"keys": 0, "blocks": 0}
    else:
        aes = {"keys": (L - 1) + L,
               "blocks": (L - 1) * (2 * lam // 128) + L * col_len}
    base = sum(k.values())
    return base, k, aes, col_len


def grind(totals):
    print()
    print("4. sign-13-9: opening acceptance and expected chall3 hash calls")
    print("   set   L        samples  P_open   (s.e.)    T range  median  "
          "calls 2^w/P  -> 2^(w+1)/P  opens 1/P")
    res = {}
    for (name, lam, ell, tau, w, topen, k0, k1, tau0, spec) in SETS:
        n = SAMPLES.get(name, SAMPLES_OTHER)
        hist, L = opening_sizes(lam, tau, w, n, 2026)
        acc = sum(v for t, v in hist.items() if t <= topen)
        p_open = acc / n
        se = sqrt(p_open * (1 - p_open) / n)
        res[name] = (L, p_open, hist, n)
        # median T of the accepted openings (sign-13-3 quotes KAT medians)
        run, med = 0, None
        for t in sorted(hist):
            if t > topen:
                break
            run += hist[t]
            if med is None and 2 * run >= acc:
                med = t
        print("   %s  %6d  %8d  %.5f  (%.5f)  %3d-%3d   %3d    %9.1f  -> %9.1f  %7.2f"
              % (name, L, n, p_open, se, min(hist), max(hist), med,
                 2 ** w / p_open, 2 ** (w + 1) / p_open, 1 / p_open))
    L, p0, hist, n = res["128s"]
    print("   128s with T_open raised (signature +%d bytes per seed):" % (128 // 8))
    for d in (0, 1, 2):
        acc = sum(v for t, v in hist.items() if t <= 100 + d)
        p = acc / n
        print("     T_open %d: P_open %.5f; calls 2^7/P %8.1f, 2^8/P %8.1f; "
              "signature %d bytes"
              % (100 + d, p, 2 ** 7 / p, 2 ** 8 / p, 2758 + 16 * d))

    print()
    print("5. Keccak-f[1600] calls and AES work of one reference signature")
    print("   (64-byte message; grinding at w_grind and at w_grind + 1)")
    keccak = {}
    for (name, lam, ell, tau, w, topen, k0, k1, tau0, spec) in SETS:
        L, p_open, hist, n = res[name]
        sizes = [2 ** k0] * tau0 + [2 ** k1] * (tau - tau0)
        assert sum(sizes) == L
        p_att = p_open / 2 ** w
        base, k, aes, col_len = sign_counts(lam, ell, tau, L, sizes)
        g0, g1 = x4_grind_calls(p_att), x4_grind_calls(p_att / 2)
        keccak[name] = (base + g0, g1 - g0, g0)
        parts = ", ".join("%s %d" % (key, val) for key, val in k.items())
        print("   %s: %s" % (name, parts))
        print("        grinding %.1f -> %.1f; total %.0f; added %.1f = +%.2f%% of "
              "Keccak-f calls" % (g0, g1, base + g0, g1 - g0,
                                  100 * (g1 - g0) / (base + g0)))
        if lam < 512:
            print("        AES-%d: %d key expansions, %d blocks (tree %d per node, "
                  "VOLE %d per leaf)" % (lam, aes["keys"], aes["blocks"],
                                         2 * lam // 128, col_len))
    # section 2 left out the small hashes and chall3: about 400 calls
    for name in ("512s", "512f"):
        assert 0 < keccak[name][0] - totals[name] < 500

    print()
    print("6. Time per Keccak-f call allowed by Table 11, and grinding shares")
    for label, table in (("Table 11, reference", SIGN_REF),
                         ("Table 10, optimized (context)", SIGN_OPT)):
        dk = keccak["512s"][0] - keccak["512f"][0]
        t_k = (table["512s"] - table["512f"]) / dk      # ms per call, at most
        print("   %s: (%.3f - %.3f) ms / %d calls = %.4f us per call at most"
              % (label, table["512s"], table["512f"], dk, 1000 * t_k))
        for (name, lam, ell, tau, w, topen, k0, k1, tau0, spec) in SETS:
            tot, added, g0 = keccak[name]
            print("     %s: grinding %5.1f%% of signing; one more zero bit +%5.2f%%"
                  % (name, 100 * g0 * t_k / table[name],
                     100 * added * t_k / table[name]))
        L, p0, hist, n = res["128s"]
        g0 = x4_grind_calls(p0 / 2 ** 7)
        for d in (1, 2):
            p = sum(v for t, v in hist.items() if t <= 100 + d) / n
            g1 = x4_grind_calls(p / 2 ** 8)
            print("     128s, one more zero bit and T_open %d: %+.2f%% of signing"
                  % (100 + d, 100 * (g1 - g0) * t_k / table["128s"]))


if __name__ == "__main__":
    main()
