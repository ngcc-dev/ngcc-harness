#!/usr/bin/env python3
"""Fixing-cost counts for sign-05 (Chinith). Stdlib only; prints numbers.

1-2. Control: signature sizes from the formula of specification section 10.1
   (physical p. 113) against Table 16, and the leaves L of Table 3.
3. GF(2^512) multiplications of the Vistrutith QuickSilver prover and
   verifier, as submitted and with the three coefficient vectors that
   Vistrutith.OWFProve specifies (physical p. 90).
4. sign-05-9: SM3 compressions per signature of the submitted reference code,
   the expected chall3 grinding attempts (with a Monte Carlo estimate of the
   BAVC.Open acceptance), and the change when chall3 is hashed to
   lambda_F + ceil(log2 d) bits with the extra bits required to be zero,
   alone and with the a~0 bytes of the sign-05-1 repair; the hash share of
   signing from Figs. 5 to 9 and Tables 19 and 20. The longer output is
   counted with an ideal XOF (no further pass); the submitted pseudoXOF
   dispatch as built is printed for context.

Nothing here implements the scheme. Run: python3 -B sign-05/fixing_cost_counts.py
Options: --samples N (Monte Carlo samples per set, default 100000), --seed S.
"""

import random
import sys

# name, lambda, lambda_F, ell, tau, w_grind, T_open, B, d, lambda_iv, N_block
# (specification Table 1, physical p. 12), signature bytes (Table 16, p. 113)
SETS = [
    ("SM4th-d3-128s-lo", 128, 128, 1808, 11, 7, 102, 16, 3, 128, 128, 5056),
    ("SM4th-d3-128f-lo", 128, 128, 1808, 16, 8, 110, 16, 3, 128, 128, 6724),
    ("SM4th-EM-d2-128s-lo", 128, 128, 1024, 11, 7, 103, 16, 2, 128, 128, 3818),
    ("SM4th-EM-d2-128f-lo", 128, 128, 1024, 16, 8, 112, 16, 2, 128, 128, 4932),
    ("SM4th-d3-128s-ti", 128, 160, 1808, 14, 7, 131, 16, 3, 256, 256, 9176),
    ("SM4th-d3-128f-ti", 128, 160, 1808, 21, 8, 138, 16, 3, 256, 256, 11864),
    ("SM4th-EM-d2-128s-ti", 128, 160, 1024, 14, 7, 132, 16, 2, 256, 256, 7556),
    ("SM4th-EM-d2-128f-ti", 128, 160, 1024, 21, 8, 140, 16, 2, 256, 256, 9450),
    ("uBlockith-d3-256s", 256, 256, 4608, 22, 6, 245, 16, 3, 256, 256, 24144),
    ("uBlockith-d3-256f", 256, 256, 4608, 32, 8, 246, 16, 3, 256, 256, 31556),
    ("uBlockith-EM-d3-256s", 256, 256, 3072, 22, 6, 218, 16, 3, 256, 256, 19056),
    ("uBlockith-EM-d3-256f", 256, 256, 3072, 32, 8, 234, 16, 3, 256, 256, 25028),
    ("Vistrutith-d3-512s", 512, 512, 6912, 44, 5, 480, 16, 3, 256, 512, 83004),
    ("Vistrutith-d3-512f", 512, 512, 6912, 64, 8, 481, 16, 3, 256, 512, 106788),
]


def sizes_and_hash_bytes():
    print("1-2. Signature size control and leaves")
    print("%-22s %7s %7s" % ("set", "sig", "L"))
    for (name, lam, lf, ell, tau, w, topen, b, d, liv, nb, spec) in SETS:
        ellhat = ell + d * lf + b
        bits = tau * ellhat + topen * nb + 2 * nb * tau + lf + liv + 32
        assert bits % 8 == 0 and bits // 8 == spec, name
        # leaves (Table 3 formulas, physical p. 13)
        tau1 = (lf - w) % tau
        tau0 = tau - tau1
        k = (lf - w) // tau + 1
        leaves = tau1 * 2 ** k + tau0 * 2 ** (k - 1)
        print("%-22s %7d %7d" % (name, bits // 8, leaves))
    print("   Bytes and SM3 compressions hashed per signature: see section 4.")


def vistrutith_multiplications():
    print()
    print("3. Vistrutith GF(2^512) multiplications per signature")
    print("   (bf512_mul = 1, bf512_mul_64 = 1/8; 576 S-boxes per layer type)")
    sboxes = 576              # 9 ForwardByNorm calls x 64 bytes, same for Append
    zk = 1.0 + 1.0 / 8.0      # one zk_hash update of one coefficient
    comb = 7                  # bf512_byte_combine: 7 multiplications

    # Submitted prover (vistrutith_constraints.c, (val, tag) tracks)
    fwd_sub = 8 * comb + 12 + 4 + 16 + 32 + 16 + 2 * comb
    app_sub = 2 * comb + 4
    prov_sub = sboxes * (fwd_sub + app_sub) + 577 * 3 * zk

    # Corrected prover, values kept in GF(2^8): coefficients a0, a1 of every
    # degree-2 value and a0, a1, a2 of every degree-3 constraint.
    fwd_min = 8 * comb + 12 + 8 + 8 * 3 + 32 + 16 + 2 * comb
    app_min = 2 * comb + 5 + 5
    prov_min = sboxes * (fwd_min + app_min) + 1729 * 3 * zk

    # Corrected prover, direct extension of the submitted code: its value
    # track kept in GF(2^512) and a third full-width track added.
    fwd_dir = 8 * comb + 12 + 9 + 8 * 4 + 48 + 24 + 2 * comb
    app_dir = 2 * comb + 5 + 5
    prov_dir = sboxes * (fwd_dir + app_dir) + 1729 * 3 * zk

    # Verifier (one key track)
    fwd_ver = 8 * comb + 12 + 2 + 8 + 16 + 8 + 2 * comb
    app_ver = 2 * comb + 2
    ver_sub = sboxes * (fwd_ver + app_ver) + 576 * (2 + zk) + 1 + zk
    ver_fix = sboxes * (fwd_ver + app_ver) + 1 + 1729 * zk

    print("   prover, submitted            %9.0f" % prov_sub)
    print("   prover, corrected (minimal)  %9.0f  x%.3f  +%d" %
          (prov_min, prov_min / prov_sub, round(prov_min - prov_sub)))
    print("   prover, corrected (direct)   %9.0f  x%.3f  +%d" %
          (prov_dir, prov_dir / prov_sub, round(prov_dir - prov_sub)))
    print("   verifier, submitted          %9.0f" % ver_sub)
    print("   verifier, corrected          %9.0f  x%.3f" %
          (ver_fix, ver_fix / ver_sub))

    # Share of the prover in signing.
    # Optimized build: Fig. 9 (physical p. 120), ZKP share of running time.
    zkp_opt = {"512s": 0.02314, "512f": 0.14698}
    # Reference build: Table 19 (physical p. 118), Mcyc. If the whole gap
    # between signing and verification is the prover's extra multiplications,
    # the gap bounds the cost of one multiplication from above.
    sign = {"512s": 6329.695, "512f": 1210.835}
    verify = {"512s": 6236.407, "512f": 1100.714}
    gap_mults = prov_sub - ver_sub
    print("   prover minus verifier        %9.0f multiplications" % gap_mults)
    for g in ("512f", "512s"):
        cyc = (sign[g] - verify[g]) * 1e6 / gap_mults
        print("   reference build, %s gap: at most %.0f cycles per multiplication"
              % (g, cyc))
        for s_ in ("512s", "512f"):
            ref_share = prov_sub * cyc / (sign[s_] * 1e6)
            print("     %s: prover share of signing %.1f%% (Fig. 9) to at most %.1f%%"
                  % (s_, 100 * zkp_opt[s_], 100 * ref_share))
            for label, fixed in (("minimal", prov_min), ("direct", prov_dir)):
                r = fixed / prov_sub - 1.0
                print("          signing, %-7s: +%.1f%% to +%.1f%%"
                      % (label, 100 * r * zkp_opt[s_], 100 * r * ref_share))

    # For section 4: the minimal repair's growth of the prover and its share
    # of signing, optimized (Fig. 9) and reference (512f gap bound).
    cyc = (sign["512f"] - verify["512f"]) * 1e6 / gap_mults
    return (prov_min / prov_sub - 1.0,
            {"Vistrutith-d3-512" + s_[-1]: (zkp_opt[s_],
                                             prov_sub * cyc / (sign[s_] * 1e6))
             for s_ in ("512s", "512f")})


# ---------------------------------------------------------------------------
# 4. sign-05-9: lambda_F + ceil(log2 d) chall3 bits, the extra bits zero.
# ---------------------------------------------------------------------------
# SM3 compressions of the submitted reference code. sm3_bit (auxfunc.c:122-161)
# compresses floor(8n/512) blocks and one or two padding blocks.
def sm3_blocks(n):
    return (8 * n + 65 + 511) // 512


def hash_blocks(out_bits, n):
    """Compressions of one hash_with_domain_sep call (random_oracle.c:67-96)
    on n bytes, the domain byte included, with out_bits output bits."""
    if out_bits == 256:
        return sm3_blocks(n)                        # sm3hash
    if out_bits in (512, 768, 1024):                # pseudohash, auxfunc.c:224-444
        extra = {512: 4, 768: 10, 1024: 20}[out_bits]
        return sm3_blocks(n + 66) + sm3_blocks(n + 2) + extra
    if out_bits < 256:                              # one SM3 call, 4-byte suffix
        return sm3_blocks(n + 4)
    return -(-out_bits // 256) * sm3_blocks(n + 4)  # pseudoXOF, auxfunc.c:482-530


# Per family: OWF block bytes, IV_PRE bytes, IV bytes, leaf commitment bytes,
# H1 output bits, mu output bits, H3 output bits, hcom bytes in chall1.
FAMILY = {
    "lo": (16, 16, 16, 32, 256, 256, 256, 32),
    "ti": (16, 32, 32, 64, 512, 256, 512, 64),
    "ub": (32, 32, 32, 64, 512, 512, 512, 64),
    "vi": (64, 32, 32, 128, 1024, 1024, 768, 128),
}


def family(name):
    if name.startswith("SM4th"):
        return "ti" if name.endswith("-ti") else "lo"
    return "ub" if name.startswith("uBlock") else "vi"


def tree_shape(lf, w, tau):
    """Table 3 (physical p. 13): k, tau1 and the leaves N_i of each tree."""
    m = lf - w
    k = m // tau + 1
    tau1 = m % tau
    return k, tau1, [2 ** k] * tau1 + [2 ** (k - 1)] * (tau - tau1)


def open_accept(lf, w, tau, topen, samples, rng):
    """Monte Carlo estimate of Pr[n_h - 2 tau + 1 <= T_open] for uniform
    indices: pos_in_tree (bavc.c:174-183) and the bound (bavc.c:487)."""
    k, tau1, sizes = tree_shape(lf, w, tau)
    L = sum(sizes)
    half = 2 ** (k - 1)
    ok = 0
    for _ in range(samples):
        marked = set()
        for i, n_i in enumerate(sizes):
            j = rng.randrange(n_i)
            if j < half:
                a = L - 1 + tau * j + i
            else:
                a = L - 1 + tau * half + tau1 * (j - half) + i
            while a not in marked:
                marked.add(a)
                if a == 0:
                    break
                a = (a - 1) >> 1
        if len(marked) - 2 * tau + 1 <= topen:
            ok += 1
    return ok / samples


def mean_opening(lf, w, tau):
    """Exact E[n_h] - 2 tau + 1 for uniform indices: a node is on the union
    of the opened paths unless every tree's index avoids its subtree."""
    k, tau1, sizes = tree_shape(lf, w, tau)
    L = sum(sizes)
    half = 2 ** (k - 1)
    unmarked = {}
    for i, n_i in enumerate(sizes):
        cnt = {}
        for j in range(n_i):
            if j < half:
                a = L - 1 + tau * j + i
            else:
                a = L - 1 + tau * half + tau1 * (j - half) + i
            while True:
                cnt[a] = cnt.get(a, 0) + 1
                if a == 0:
                    break
                a = (a - 1) >> 1
        for v, m in cnt.items():
            unmarked[v] = unmarked.get(v, 1.0) * (1.0 - m / n_i)
    return sum(1.0 - q for q in unmarked.values()) - 2 * tau + 1


def attempt_blocks(lf, d, extra_in, out_bits):
    """One grinding hash: chall2 || a~_1..a~_(d-1) [|| a~_0] || ctr || domain
    (sig_impl.c:104-113, random_oracle.c:283-370)."""
    n = (3 * lf // 8 + 8) + (d - 1) * lf // 8 + extra_in + 4 + 1
    return hash_blocks(out_bits, n)


def chall3_bits(lf, c):
    """Output length in whole bytes, as H2_output_len (random_oracle.c:232-245)."""
    return 8 * (-(-(lf + c) // 8))


def expected_attempts(p):
    """Hashes per signature: the loop hashes four counters per batch
    (sig_impl.c:470-500) and stops at the first lane that passes."""
    return 4.0 / (1.0 - (1.0 - p) ** 4)


def fixed_blocks(name, lam, lf, ell, tau, w, d, msglen=56):
    """Compressions outside the grinding loop for a 56-byte message:
    signing, verification, and the H1, chall1 and chall2 parts."""
    owf, ivpre, iv, com, h1out, muout, h3out, hcom = FAMILY[family(name)]
    lb = lam // 8
    ellhat = ell + d * lf + 16
    _, _, sizes = tree_shape(lf, w, tau)
    mu = hash_blocks(muout, 2 * owf + msglen + 1)
    h3 = hash_blocks(h3out, 4 * lb + 1)
    h4 = hash_blocks(8 * iv, ivpre + 1)
    h1 = sum(hash_blocks(h1out, n_i * com + 1) for n_i in sizes)
    h1 += hash_blocks(h1out, tau * h1out // 8 + 1)
    c1 = hash_blocks(8 * (5 * lf // 8 + 8),
                     2 * lb + hcom + (tau - 1) * ellhat // 8 + iv + 1)
    c2 = hash_blocks(8 * (3 * lf // 8 + 8),
                     (5 * lf // 8 + 8) + (lf // 8 + 2) + lf * (lf // 8 + 2)
                     + ell // 8 + 1)
    return mu + h3 + h4 + h1 + c1 + c2, mu + h4 + h1 + c1 + c2, h1, c1, c2


# Stated figures. Table 20 (physical p. 119), optimized build on Intel, and
# Table 19 (physical p. 118), reference build: signing and verification Mcyc.
T20 = {
    "SM4th-d3-128s-lo": (78.209, 66.565), "SM4th-d3-128f-lo": (10.805, 9.876),
    "SM4th-EM-d2-128s-lo": (73.450, 66.891), "SM4th-EM-d2-128f-lo": (9.958, 9.453),
    "SM4th-d3-128s-ti": (124.918, 110.259), "SM4th-d3-128f-ti": (18.047, 15.835),
    "SM4th-EM-d2-128s-ti": (112.916, 103.383), "SM4th-EM-d2-128f-ti": (14.461, 13.550),
    "uBlockith-d3-256s": (312.614, 312.270), "uBlockith-d3-256f": (42.756, 41.544),
    "uBlockith-EM-d3-256s": (299.861, 282.958), "uBlockith-EM-d3-256f": (38.449, 37.258),
    "Vistrutith-d3-512s": (1150.404, 1144.536), "Vistrutith-d3-512f": (179.236, 166.249),
}
T19 = {
    "SM4th-d3-128s-lo": (245.426, 204.257), "SM4th-d3-128f-lo": (91.526, 60.444),
    "SM4th-EM-d2-128s-lo": (134.316, 127.408), "SM4th-EM-d2-128f-lo": (20.675, 19.751),
    "SM4th-d3-128s-ti": (306.258, 245.434), "SM4th-d3-128f-ti": (143.016, 88.371),
    "SM4th-EM-d2-128s-ti": (169.638, 162.817), "SM4th-EM-d2-128f-ti": (25.228, 24.086),
    "uBlockith-d3-256s": (850.291, 860.909), "uBlockith-d3-256f": (159.644, 169.479),
    "uBlockith-EM-d3-256s": (716.432, 709.134), "uBlockith-EM-d3-256f": (128.247, 135.849),
    "Vistrutith-d3-512s": (6329.695, 6236.407), "Vistrutith-d3-512f": (1210.835, 1100.714),
}
# Hash share of the optimized Intel running time, Figs. 5, 7, 8 and 9
# (physical pp. 119-120). Both builds hash with the same auxfunc.c and
# random_oracle.c, so the hash cycles are taken as equal in the two builds.
HASH_SHARE = {
    "SM4th-EM-d2-128s-lo": 0.27397, "SM4th-EM-d2-128f-lo": 0.24444,
    "SM4th-EM-d2-128s-ti": 0.74247, "SM4th-EM-d2-128f-ti": 0.74433,
    "uBlockith-EM-d3-256s": 0.60022, "uBlockith-EM-d3-256f": 0.60072,
    "Vistrutith-d3-512s": 0.64189, "Vistrutith-d3-512f": 0.61771,
}
# A set without a figure takes the mean cycles per compression of the figure
# sets of its family.
CALIB_FROM = {"lo": ("SM4th-EM-d2-128s-lo", "SM4th-EM-d2-128f-lo"),
              "ti": ("SM4th-EM-d2-128s-ti", "SM4th-EM-d2-128f-ti"),
              "ub": ("uBlockith-EM-d3-256s", "uBlockith-EM-d3-256f"),
              "vi": ("Vistrutith-d3-512s", "Vistrutith-d3-512f")}
# The ten sets of sign-05-9; the -ti sets have lambda_F = 160.
AFFECTED = ("SM4th-d3-128s-lo", "SM4th-d3-128f-lo", "SM4th-EM-d2-128s-lo",
            "SM4th-EM-d2-128f-lo", "uBlockith-d3-256s", "uBlockith-d3-256f",
            "uBlockith-EM-d3-256s", "uBlockith-EM-d3-256f", "Vistrutith-d3-512s",
            "Vistrutith-d3-512f")


def chall3_degree(samples, seed, prover):
    r_prov, prov_share = prover
    rng = random.Random(seed)
    print()
    print("4. sign-05-9: chall3 of lambda_F + c bits, c = ceil(log2 d) extra zero bits")
    print("   SM3 compressions of the reference code; alpha = Pr[BAVC.Open accepts],")
    print("   Monte Carlo, %d samples per set, seed %d" % (samples, seed))
    print("   E[open] = exact mean of n_h - 2 tau + 1; E[att] = expected hashes;")
    print("   a(...) = compressions per attempt: submitted, with a~0, with")
    print("   lambda_F + c output bits, with both. The longer output is counted with")
    print("   an ideal XOF (FIXING_COST_ANALYSIS.md, Speed): it costs no further pass,")
    print("   so a(+c) = a(sub) and a(both) = a(+a0), the a~0 input counted as built.")
    print("   The last two columns give the submitted dispatch as built (pseudoXOF")
    print("   one pass per 256 output bits), for context only.")
    rows = {}
    print("%-21s %2s %4s %6s %5s %7s %6s %7s %6s %6s %6s %6s | %6s %6s" %
          ("set", "k", "tau1", "L", "Topen", "E[open]", "alpha", "E[att]",
           "a(sub)", "a(+a0)", "a(+c)", "a(both)", "built+c", "built"))
    for (name, lam, lf, ell, tau, w, topen, b, d, liv, nb, spec) in SETS:
        k, tau1, sizes = tree_shape(lf, w, tau)
        c = (d - 1).bit_length()            # ceil(log2 d) for d = 2, 3
        alpha = open_accept(lf, w, tau, topen, samples, rng)
        p = alpha / 2 ** w
        e0 = expected_attempts(p)
        e9 = expected_attempts(p / 2 ** c)
        a0 = attempt_blocks(lf, d, 0, lf)
        a1 = attempt_blocks(lf, d, lf // 8, lf)
        a9, a19 = a0, a1                    # ideal XOF: the output length is free
        a9b = attempt_blocks(lf, d, 0, chall3_bits(lf, c))
        a19b = attempt_blocks(lf, d, lf // 8, chall3_bits(lf, c))
        fs, fv, h1, c1, c2 = fixed_blocks(name, lam, lf, ell, tau, w, d)
        rows[name] = dict(c=c, alpha=alpha, e0=e0, e9=e9, a0=a0, a1=a1, a9=a9,
                          a19=a19, a9b=a9b, a19b=a19b, fs=fs, fv=fv, h1=h1,
                          c1=c1, c2=c2)
        print("%-21s %2d %4d %6d %5d %7.1f %6.4f %7.1f %6d %6d %6d %6d | %6d %6d" %
              (name, k, tau1, sum(sizes), topen, mean_opening(lf, w, tau),
               alpha, e0, a0, a1, a9, a19, a9b, a19b))

    print()
    print("   Compressions per signature (verification: fixed part + one chall3 hash)")
    print("%-21s %7s %6s %6s %7s %7s | %8s %8s %8s | %8s | %6s %7s" %
          ("set", "H1", "chal1", "chal2", "grind", "sign", "+a0", "+c", "both",
           "built", "grind%", "verify"))
    for name in rows:
        r = rows[name]
        g0 = r["e0"] * r["a0"]
        s0 = r["fs"] + g0
        s1 = r["fs"] + r["e0"] * r["a1"]
        s9 = r["fs"] + r["e9"] * r["a9"]
        s19 = r["fs"] + r["e9"] * r["a19"]
        s19b = r["fs"] + r["e9"] * r["a19b"]
        r.update(s0=s0, inc1=s1 / s0 - 1, inc9=s9 / s0 - 1, inc19=s19 / s0 - 1,
                 inc19b=s19b / s0 - 1, v0=r["fv"] + r["a0"])
        print("%-21s %7d %6d %6d %7.0f %7.0f | %+7.2f%% %+7.2f%% %+7.2f%% | %+7.2f%% | %5.1f%% %7d" %
              (name, r["h1"], r["c1"], r["c2"], g0, s0, 100 * r["inc1"],
               100 * r["inc9"], 100 * r["inc19"], 100 * r["inc19b"],
               100 * g0 / s0, r["v0"]))

    # Hash cycles of the optimized Intel build, and cycles per compression.
    for name, share in HASH_SHARE.items():
        rows[name]["cpc"] = share * T20[name][0] * 1e6 / rows[name]["s0"]
    print()
    print("   Hash share of signing: Figs. 5, 7, 8, 9 or, without a figure, the")
    print("   family's cycles per compression; reference share = the same hash")
    print("   cycles over the Table 19 signing cycles. Signing changes: hash change")
    print("   times share, (opt/ref); verification: added compressions with a~0")
    print("%-21s %9s %8s %8s | %14s %14s %8s" %
          ("set", "cyc/comp", "opt", "ref", "+c (opt/ref)", "both (opt/ref)",
           "verify"))
    for name in rows:
        r = rows[name]
        fam = family(name)
        if "cpc" in r:
            cpc, src = r["cpc"], "Fig"
        else:
            cpc = sum(rows[n]["cpc"] for n in CALIB_FROM[fam]) / 2
            src = "cal"
        hash_cyc = cpc * r["s0"]
        r["cpc_used"] = cpc
        r["sh_opt"] = hash_cyc / (T20[name][0] * 1e6)
        r["sh_ref"] = hash_cyc / (T19[name][0] * 1e6)
        dv = (r["a19"] - r["a0"]) / r["v0"]
        mark = "" if name in AFFECTED else "  (not affected)"
        print("%-21s %5.0f %3s %7.1f%% %7.1f%% | %+6.1f%% %+6.1f%% %+6.1f%% %+6.1f%% %+6.2f%%%s" %
              (name, cpc, src, 100 * r["sh_opt"], 100 * r["sh_ref"],
               100 * r["inc9"] * r["sh_opt"], 100 * r["inc9"] * r["sh_ref"],
               100 * r["inc19"] * r["sh_opt"], 100 * r["inc19"] * r["sh_ref"],
               100 * dv, mark))

    print()
    print("   Check: Table 20 signing minus verification against the counted")
    print("   grinding (expected attempts x compressions x cycles per compression)")
    for name in rows:
        r = rows[name]
        gap = T20[name][0] - T20[name][1]
        grind = r["e0"] * r["a0"] * r["cpc_used"] / 1e6
        print("%-21s gap %8.3f Mcyc   grinding %8.3f Mcyc" % (name, gap, grind))

    print()
    print("   Combined signing, sign-05-1 and sign-05-9 (hash part above, plus the")
    print("   Vistrutith prover +%.1f%% times its share: Fig. 9 / reference bound)"
          % (100 * r_prov))
    best = None
    for name in AFFECTED:
        r = rows[name]
        opt = r["inc19"] * r["sh_opt"]
        ref = r["inc19"] * r["sh_ref"]
        if name in prov_share:
            opt += r_prov * prov_share[name][0]
            ref += r_prov * prov_share[name][1]
        mid = (opt + ref) / 2
        print("%-21s reference %+5.1f%%  optimized %+5.1f%%  centre %+5.1f%%" %
              (name, 100 * ref, 100 * opt, 100 * mid))
        if best is None or mid > best[1]:
            best = (name, mid)
    print("   largest centre: %s %+.1f%%" % (best[0], 100 * best[1]))

    print()
    print("   Context only, the submitted dispatch as built (pseudoXOF passes for")
    print("   the longer output), both repairs, signing (reference/optimized)")
    for name in AFFECTED:
        r = rows[name]
        if r["a19b"] == r["a19"]:
            continue
        opt = r["inc19b"] * r["sh_opt"]
        ref = r["inc19b"] * r["sh_ref"]
        if name in prov_share:
            opt += r_prov * prov_share[name][0]
            ref += r_prov * prov_share[name][1]
        print("%-21s hash %+6.2f%%  signing %+5.1f%% to %+5.1f%%" %
              (name, 100 * r["inc19b"], 100 * ref, 100 * opt))


if __name__ == "__main__":
    samples, seed = 100000, 1
    args = sys.argv[1:]
    if "--samples" in args:
        samples = int(args[args.index("--samples") + 1])
    if "--seed" in args:
        seed = int(args[args.index("--seed") + 1])
    sizes_and_hash_bytes()
    prover = vistrutith_multiplications()
    chall3_degree(samples, seed, prover)
