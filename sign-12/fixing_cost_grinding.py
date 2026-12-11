#!/usr/bin/env python3
"""Fixing-cost counts for sign-12-9 (Galas chall3 two bits longer).

Counts, per Galas parameter set, the expected HFS3 grinding attempts of one
signature in the reference code, with the submitted acceptance rule (the last
w_grind bits of the lambda-bit Delta zero, and the BAVC opening within T_open
seeds) and with two more zero-checked bits outside Delta, which multiplies the
expected attempts by 4.  It sets the added SM3 compressions against the other
work of reference signing: the SM3 compressions of the tree, leaf, VOLE and
Fiat-Shamir hashing, and the GF(2^lambda) multiplications of the QuickSilver
prover, under a stated operation-count model.

Nothing is measured and no part of the scheme is implemented.  The opening
acceptance probability is sampled (fixed seed) from the index decoding and the
seed count of the reference BAVC.Open.  Controls: the signature-size formula
against Table 9, and the modelled seed count of each of the 80 submitted KAT
signatures against the nonzero seed slots of its opening.  The grinding
counters of the KAT signatures are printed beside the sampled mean.

Inputs (the eight reference trees hold byte-identical copies), under
sign-12/Implementations/Reference_Implementation/Galas-256F/:
  galas/instances.c:6-54        (lambda, tau, w_grind, T_open), k, tau1, L
  galas/challenge.c:19-50       grinding check and index decoding
  galas/bavc.c:39-48,166-198    leaf positions and the T_open test (nh-2tau+1)
  galas/bavc.c:50-164           tree PRG, leaf commitments, Hcom
  galas/vole.c:18-40,46-68,86-105   VOLE PRG: one 16-byte pseudoXOF per block
  galas/xof.c:51-93, xof.h:71-75   hash domains: the whole buffer is passed to
                                pseudohash once per output block; PRG domains:
                                pseudoXOF
  galas/random_oracle.c:41-74   separator bytes; H3 squeezed twice
  ngcc/SIG_AlgorithmInstance.c:167-223,289-367   the hash calls of signing and
                                the grinding loop (HFS3 rebuilt per attempt)
  galas/vole_check_ref.c:127-145   VOLEHash output appended to HFS2
  galas/qs_proof_ref.c:202-315,403-615,617-685   QuickSilver multiplications
  galas/gf2n.c:16-22,74-136     bit-serial gf_mul / gf_sqr and reduction
  ngcc/auxfunc.c:50-160,187-480,482-529   SM3, HMAC, pseudohash, pseudoXOF
  Implementations/kat/galas-*.txt   ten KAT signatures per set
Specification sign-12/sign-12-spec.pdf: Section 3.1.3 (physical p. 8),
Table 5 (p. 13), Table 6 (p. 14), Algorithm 21 (p. 30), Table 9 (p. 32),
Table 10 (p. 33).

Run from the repository root: python3 -B sign-12/fixing_cost_grinding.py
Option --samples N (default 100000) sets the opening samples per set.
"""

import argparse
import os
import random
import re
import sys
from math import ceil, sqrt

REF = os.path.join("sign-12", "Implementations", "Reference_Implementation",
                   "Galas-256F")
KAT = os.path.join("sign-12", "Implementations", "kat")
ORDER = ["160S", "160F", "256S", "256F", "384S", "384F", "512S", "512F"]

EXTRA_BITS = 2          # zero-checked bits outside Delta (sign-12-9 Fix line)
IV = 20                 # GALAS_IV_SIZE
B_BYTES = 2             # universal-hash tail B = 16 bits
MSG = 64                # self-evaluation message length (bench.c:45-48)
NTERMS = 4              # low terms of each field polynomial (gf2n.c:16-22)

# Table 9 (physical p. 32): signature bytes.  Table 10 (p. 33) and
# Self_Evaluation/results_reference.csv: reference signing and verification
# cycles, one run each.
TABLE9 = {"160S": 4812, "160F": 5964, "256S": 12114, "256F": 15950,
          "384S": 27784, "384F": 33384, "512S": 49516, "512F": 59416}
TABLE10 = {"160S": (2067032145, 1220781988), "160F": (1609587079, 894847715),
           "256S": (9734251066, 6313541664), "256F": (6964385696, 3437992315),
           "384S": (31088643244, 18171015656), "384F": (25646418152, 10865450339),
           "512S": (69946484245, 39943090550), "512F": (59777825373, 29615907456)}


# ---------------------------------------------------------------- parameters
def read_params():
    src = open(os.path.join(REF, "galas", "instances.c")).read()
    out = {}
    for m in re.finditer(r"GALAS_(\d+)([SF])_PS =\s*\{ \{ (\d+), (\d+), (\d+), (\d+),", src):
        lam, tau, w, topen = (int(m.group(i)) for i in (3, 4, 5, 6))
        k = (lam - w) // tau + 1
        tau1 = (lam - w) % tau
        L = tau1 * (1 << k) + (tau - tau1) * (1 << (k - 1))
        out[m.group(1) + m.group(2)] = dict(lam=lam, tau=tau, w=w, topen=topen,
                                            k=k, tau1=tau1, L=L)
    return out


def lengths(p):
    lam = p["lam"]
    lb = lam // 8
    wb = 5 * lam // 16                        # witness bytes, 5*lambda/2 bits
    ell_hat = 5 * lam // 2 + 3 * lam + 16
    return lb, wb, ell_hat, ceil(ell_hat / 8), lb + B_BYTES


def signature_bits(p):
    """Section 3.1.3: (tau-1)l^ + (lambda+B) + l + 2 lambda
    + (2 tau + T_open) lambda + lambda + 160 + 32."""
    lam, tau, topen = p["lam"], p["tau"], p["topen"]
    ell = 5 * lam // 2
    return ((tau - 1) * (ell + 3 * lam + 16) + (lam + 16) + ell + 2 * lam
            + (2 * tau + topen) * lam + lam + 160 + 32)


# ------------------------------------------------------------ SM3 accounting
def sm3(nbytes):
    """Compressions of sm3_bit over nbytes (auxfunc.c:122-160)."""
    return nbytes // 64 + (1 if (nbytes % 64) * 8 <= 512 - 65 else 2)


def hmac(nbytes):
    """auxfunc.c:187-222: SM3(K1 || msg), then SM3(K2 || H1) over 96 bytes."""
    return sm3(64 + nbytes) + sm3(64 + 32)


def pseudohash(bits, nbytes):
    """auxfunc.c:224-444 for a message of nbytes."""
    base = hmac(nbytes + 2) + sm3(nbytes + 2)          # k1 and h1
    if bits == 512:
        return base + sm3(64)                           # h2
    if bits == 768:
        return base + hmac(32) + sm3(64) + sm3(64)      # k2, h2, h3
    return (base + hmac(32) + sm3(64) + hmac(32) + sm3(64)
            + hmac(32) + sm3(96))                       # k2 h2 k3 h3 k4 h4


def ph_bits(lam):
    return 512 if lam <= 256 else (768 if lam <= 384 else 1024)


def hash_call(lam, buf, out_bytes):
    """xof.c:51-73: one pseudohash over buf || u32 counter per digest block."""
    ph = ph_bits(lam)
    return ceil(out_bytes / (ph // 8)) * pseudohash(ph, buf + 4)


def pseudoxof(out_bytes, buf):
    """auxfunc.c:482-529: one SM3(buf || ct) per 256 output bits."""
    return ceil(out_bytes * 8 / 256) * sm3(buf + 4)


def tree_prg(lb):
    """bavc.c:50-82: 2*lb bytes in 16-byte blocks, first call 4-(b&1) blocks."""
    total = 2 * lb
    blocks = ceil(total / 16)
    first = min(4 - (blocks & 1), blocks)
    done, ctr, comp = 0, 0, 0
    while done < total:
        nb = min(first if ctr == 0 else 2, blocks - ctr)
        comp += pseudoxof(nb * 16, lb + IV + 4 + 4)
        done += nb * 16
        ctr += nb
    return comp


def grind_attempt(p):
    """HFS3 per attempt (SIG_AlgorithmInstance.c:211-223): chall2, chi_QS,
    pi_QS, ctr and the separator, plus the 4-byte block counter of xof.c."""
    lb = p["lam"] // 8
    buf = (3 * lb + 8) + lb + 2 * lb + 4 + 1
    return buf + 4, hash_call(p["lam"], buf, lb)


def leaves_of(p, i):
    return 1 << (p["k"] if i < p["tau1"] else p["k"] - 1)


def sign_hash(p):
    """SM3 compressions of one reference signature, grinding excluded."""
    lam, tau, L = p["lam"], p["tau"], p["L"]
    lb, wb, ell_hat, eb, hbytes = lengths(p)
    hs = 2 * lb + lb + 1                      # k || mu || separator
    return {
        "Hmsg": hash_call(lam, 2 * lb + MSG + 1, 2 * lb),
        "Hseed+Hiv": (hash_call(lam, hs, lb) + hash_call(lam, hs, lb + IV)
                      + hash_call(lam, IV + 1, IV)),
        "tree": (L - 1) * tree_prg(lb),
        "leaf": L * pseudoxof(3 * lb, lb + IV + 4 + 1),
        "Hcom": (sum(hash_call(lam, leaves_of(p, i) * 2 * lb + 1, 2 * lb)
                     for i in range(tau))
                 + hash_call(lam, tau * 2 * lb + 1, 2 * lb)),
        "VOLE": L * ceil(eb / 16) * pseudoxof(16, lb + IV + 4 + 4),
        "HFS1": hash_call(lam, 4 * lb + (tau - 1) * eb + IV + 1, 5 * lb + 8),
        "HFS2": hash_call(lam, (5 * lb + 8) + hbytes * (1 + lam) + wb + 1,
                          3 * lb + 8),
    }


def verify_hash(p, mean_nh):
    """SM3 compressions of one reference verification (one HFS3, no grinding)."""
    lam, tau, L = p["lam"], p["tau"], p["L"]
    lb, wb, ell_hat, eb, hbytes = lengths(p)
    v = sign_hash(p)
    v["tree"] = (L - 1 - (mean_nh - tau)) * tree_prg(lb)     # bavc.c:268-277
    v["leaf"] = (L - tau) * pseudoxof(3 * lb, lb + IV + 4 + 1)
    v["VOLE"] = (L - tau) * ceil(eb / 16) * pseudoxof(16, lb + IV + 4 + 4)
    v["Hseed+Hiv"] = hash_call(lam, IV + 1, IV)
    v["HFS3"] = grind_attempt(p)[1]
    return v


# ----------------------------------------------------------- field accounting
def qs_muls(n):
    """gf_mul calls of qs_proof_ref.c; witness values have degree 1.
    Prover: C1 4+6, k_frob 2n^2, a_frob 3*2n^2, sigma_frob 3*(n*n/2)*2,
    C2 3*16, linear_from_a 3*7n, L3(k) 2n, C3 12, finalize 6.
    Verifier: Delta powers 2, C1 5, k_frob n^2, rho 3n, a_frob 3n^2,
    sigma_frob 1.5n^2, C2 15, linear_from_a 6n, L3(k) n, C3 5, finalize 4."""
    return 11 * n * n + 23 * n + 76, 11 * n * n // 2 + 10 * n + 31


def gf_mul_ops(n):
    """gf2n.c:74-123 with a dense multiplier: 3 operations per multiplier bit
    (shift, and, compare); 6 per limb for each set bit (two shifts, two XORs,
    a subtraction, a compare); low_terms 3 per bit; reduction 3 per high bit
    and 4 + 4 per low term for each set high bit."""
    limbs = (n + 63) // 64
    return (3 * n + (n / 2) * 6 * limbs + 3 * n + 3 * (n - 1)
            + ((n - 1) / 2) * (4 + 4 * NTERMS))


SM3_OPS = 96 + 52 * 10 + 64 + 16 * 26 + 48 * 30 + 8
# auxfunc.c:50-120, a rotation counted as one operation: 16 word loads of 6,
# 52 expansion words of 10, 64 W' XORs, 16 rounds of 26 and 48 of 30 (two
# compares, SS1 6, SS2 2, TT1 5 or 8, TT2 5 or 6, C, G and P0 6), 8 final
# XORs: 2,544 operations.


# --------------------------------------------------------------- opening rate
def hidden_nodes(p, idx):
    """Nodes on the paths of the tau hidden leaves (bavc.c:39-48,178-193)."""
    tau, k, tau1, L = p["tau"], p["k"], p["tau1"], p["L"]
    short = 1 << (k - 1)
    seen = set()
    for i in range(tau):
        j = idx[i]
        a = (L - 1 + tau * j + i if j < short
             else L - 1 + tau * short + tau1 * (j & (short - 1)) + i)
        while a not in seen:
            seen.add(a)
            if a == 0:
                break
            a = (a - 1) >> 1
    return len(seen)


def sample_open(p, samples, rng):
    tau, topen = p["tau"], p["topen"]
    sizes = [leaves_of(p, i) for i in range(tau)]
    ok = nh_ok = 0
    for _ in range(samples):
        nh = hidden_nodes(p, [rng.randrange(s) for s in sizes])
        if nh - 2 * tau + 1 <= topen:
            ok += 1
            nh_ok += nh
    pr = ok / samples
    return pr, sqrt(pr * (1 - pr) / samples), nh_ok / ok


def kat_check(name, p):
    """Grinding counters and opening seed counts of the KAT signatures."""
    lam, tau, w, topen = p["lam"], p["tau"], p["w"], p["topen"]
    lb, wb, ell_hat, eb, hbytes = lengths(p)
    off_decom = (tau - 1) * eb + hbytes + wb + 2 * lb
    off_delta = off_decom + tau * 2 * lb + topen * lb
    attempts, agree, n = [], 0, 0
    for line in open(os.path.join(KAT, "galas-%s.txt" % name.lower())):
        if not line.startswith("Sn = "):
            continue
        s = bytes.fromhex(line.split("=", 1)[1].strip())
        n += 1
        attempts.append(int.from_bytes(s[-4:], "little") + 1)
        d = s[off_delta:off_delta + lb]
        bit = lambda i: (d[i >> 3] >> (i & 7)) & 1
        idx, pos = [], 0
        for i in range(tau):
            ki = p["k"] if i < p["tau1"] else p["k"] - 1
            idx.append(sum(bit(pos + t) << t for t in range(ki)))
            pos += ki
        seeds = s[off_decom + tau * 2 * lb:off_delta]
        used = sum(1 for t in range(topen) if any(seeds[t * lb:(t + 1) * lb]))
        grind_ok = all(bit(i) == 0 for i in range(lam - w, lam))
        if grind_ok and hidden_nodes(p, idx) - 2 * tau + 1 == used:
            agree += 1
    return attempts, agree, n


# ----------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", type=int, default=100000)
    args = ap.parse_args()
    if not os.path.exists(os.path.join(REF, "galas", "instances.c")):
        sys.exit("run from the repository root")
    params = read_params()
    rng = random.Random(20261211)
    mult = 2 ** EXTRA_BITS

    print("sign-12-9: chall3 %d bits longer, zero-checked outside Delta; Galas "
          "reference signing, counts per signature" % EXTRA_BITS)
    print("unit costs: SM3 compression %d operations; gf_mul by field below" % SM3_OPS)
    print()
    print("Controls")
    rows = {}
    for name in ORDER:
        p = params[name]
        att, agree, n = kat_check(name, p)
        rows[name] = dict(p=p, kat=att)
        print("  Galas-%s: lambda %d tau %d w_grind %d T_open %d k %d tau1 %d L %d; "
              "signature %d bytes (Table 9 %d); KAT seed counts as modelled %d/%d"
              % (name, p["lam"], p["tau"], p["w"], p["topen"], p["k"], p["tau1"],
                 p["L"], signature_bits(p) // 8, TABLE9[name], agree, n))
    print()

    print("Grinding (expected HFS3 attempts = 2^w_grind / p_open; the repair "
          "multiplies them by %d)" % mult)
    print("  set   p_open (se)        attempts  after   KAT mean (min-max)    "
          "bytes  SM3/att  grind SM3   added SM3")
    for name in ORDER:
        r = rows[name]
        p = r["p"]
        pr, se, nh = sample_open(p, args.samples, rng)
        att = (1 << p["w"]) / pr
        gbytes, gcomp = grind_attempt(p)
        r.update(pr=pr, nh=nh, att=att, gcomp=gcomp, g0=att * gcomp,
                 added=(mult - 1) * att * gcomp)
        k = r["kat"]
        print("  %s  %.4f (%.4f)  %8.0f %7.0f   %6.0f (%d-%d)  %9d %6d %8d %10.0f %11.0f"
              % (name, pr, se, att, mult * att, sum(k) / len(k), min(k), max(k),
                 gbytes, ph_bits(p["lam"]), gcomp, r["g0"], r["added"]))
    print("  (bytes: one pseudohash of that digest size over the whole input "
          "per attempt; BAVC.Open runs 1/p_open times, unchanged)")
    print()

    print("Other SM3 compressions of signing")
    for name in ORDER:
        r = rows[name]
        s = sign_hash(r["p"])
        r["other"] = sum(s.values())
        r["vhash"] = sum(verify_hash(r["p"], r["nh"]).values())
        print("  %s  %9d  (%s)" % (name, r["other"],
                                   ", ".join("%s %d" % kv for kv in s.items())))
    print()

    print("Signing work and the repair (operation model: SM3 %d per compression, "
          "gf_mul as below; QuickSilver prover gf_mul only)" % SM3_OPS)
    print("  set   +SM3 work  prover gf_mul  ops/gf_mul   SM3 ops   gf_mul ops  "
          "added ops  +signing  | verification SM3")
    for name in ORDER:
        r = rows[name]
        n = r["p"]["lam"]
        pm, vm = qs_muls(n)
        mo = gf_mul_ops(n)
        h_ops = (r["other"] + r["g0"]) * SM3_OPS
        f_ops = pm * mo
        a_ops = r["added"] * SM3_OPS
        r.update(pm=pm, vm=vm)
        print("  %s  %+7.1f%%  %12d  %10.0f  %9.3g  %10.3g  %9.3g  %+6.2f%%  | %d + 0"
              % (name, 100 * r["added"] / (r["other"] + r["g0"]), pm, mo, h_ops,
                 f_ops, a_ops, 100 * a_ops / (h_ops + f_ops), r["vhash"]))
    print("  (verification: one HFS3 call of %s compressions before and after; "
          "the extra bits fit the same digest)"
          % "/".join(str(rows[x]["gcomp"]) for x in ("160S", "256S", "384S", "512S")))
    print("  Galas-160S/F are not affected by sign-12-9 and need no change; "
          "their rows show the same change for comparison.")
    print()

    print("Context from Table 10 (one run each; not a basis): cycles per SM3 "
          "compression from the S and F verification")
    print("times of one lambda, and the expected grinding at that rate as a share "
          "of the stated signing time")
    for lam in (160, 256, 384, 512):
        rs, rf = rows["%dS" % lam], rows["%dF" % lam]
        ch = ((TABLE10["%dS" % lam][1] - TABLE10["%dF" % lam][1])
              / (rs["vhash"] - rf["vhash"]))
        for nm, r in (("%dS" % lam, rs), ("%dF" % lam, rf)):
            sc = TABLE10[nm][0]
            print("  %s  %4.0f cycles/compression; grinding %.2f%% of signing, "
                  "repair adds %.2f%%" % (nm, ch, 100 * ch * r["g0"] / sc,
                                          100 * ch * r["added"] / sc))


if __name__ == "__main__":
    main()
