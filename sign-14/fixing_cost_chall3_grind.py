#!/usr/bin/env python3
"""sign-14-9: chall3 grinding work of Lynxer signing with one more zero-checked
bit outside Delta.

Prints, per parameter set:
  1. L, the VOLE row length and a control of Eq. (4) (physical p. 22) against
     the stated signature sizes;
  2. the probability p that BAVC.Open accepts a decoded chall3 (bavc.c:178-194,
     leaf positions of bavc.c:102-111), sampled with a fixed seed, and the
     expected FSHash3 calls 2^w/p before and 2^(w+1)/p after;
  3. what one attempt hashes: bytes, SM3 compressions of the submitted
     pseudoXOF, Keccak-f[1600] calls of the Table 6 sponge, re-hashed or with
     the prefix state copied;
  4. the rest of signing: block-cipher calls and the other hash work;
  5. the added work as a share of signing work, with the grind re-hashed
     (pseudoXOF build) or streamed (Keccak build), in two cost models, and the
     pseudoXOF build as built;
  6. as context, shares bounded from the stated cycles of Tables 9 and 10
     (physical pp. 58-59).

Counts only. It implements no part of the scheme and runs no candidate code.
Run from the repository root: python3 -B sign-14/fixing_cost_chall3_grind.py
"""
import sys

sys.dont_write_bytecode = True

import math
import os
import random
import re

REF = "sign-14/Implementations/Reference_Implementation/Lynxer-256s"
HEADER = REF + "/parameters.h"
B_BYTES = 2            # UNIVERSAL_HASH_B (instances.h:19)
IV_BYTES = 15          # IV_SIZE (instances.h:21)
MSG_BYTES = 32         # a short message for MsgHash
SEED = 20261211
SAMPLES = {"160S": 50000, "160F": 20000, "256S": 20000, "256F": 20000,
           "384S": 50000, "384F": 20000, "512S": 200000, "512F": 20000}
# Keccak[2*lambda] rates (Table 6, physical p. 57; hash_shake.h:236-247).
RATE = {160: 136, 256: 136, 384: 104, 512: 72}
# Block bytes of Enc (Table 7, physical p. 57).
BLOCK = {160: 16, 256: 16, 384: 32, 512: 32}
# Stated cycles (keygen, sign, verify), reference implementation: Table 9
# (pseudoXOF) and Table 10 (Keccak), physical pp. 58-59.
T9 = {"160S": (11193073, 298223203, 268146993), "160F": (11192790, 66815847, 43698671),
      "256S": (80648028, 953617576, 764062613), "256F": (80486250, 315060748, 153045542),
      "384S": (343202554, 3079135372, 2273219402), "384F": (343332965, 1251954581, 559068163),
      "512S": (995638604, 4274712003, 2127331127), "512F": (995809393, 3132962358, 1137106054)}
T10 = {"160S": (789897, 246232129, 240891287), "160F": (783100, 33180796, 31147235),
       "256S": (819676, 644474352, 640267948), "256F": (818377, 70075662, 68115108),
       "384S": (2366195, 1795126894, 1777913939), "384F": (2381213, 207059186, 199720269),
       "512S": (4620356, 791192223, 768911377), "512F": (4630352, 114379675, 105704733)}


def read_params():
    text = open(HEADER, encoding="utf-8").read()
    sets = {}
    for name, field, val in re.findall(
            r"#define\s+LYNXER_(\d+[SF])_(CSP|POW_LEVEL|TAU|T_OPEN|LENWIT|SIG_SIZE)\s+(\d+)", text):
        sets.setdefault(name, {})[field] = int(val)
    return sets


def derive(p):
    lam, w, tau = p["CSP"], p["POW_LEVEL"], p["TAU"]
    k = (lam - w) // tau + 1                                # instances.c:37
    tau1 = (lam - w) % tau                                  # instances.c:31
    L = tau1 * (1 << k) + (tau - tau1) * (1 << (k - 1))     # instances.c:33-35
    ellhat = p["LENWIT"] + 2 * lam + 8 * B_BYTES            # voleith_impl.c:22-24
    return lam, w, tau, k, tau1, L, ellhat


def sig_bits(lam, tau, lenwit, topen):
    """Eq. (4) with d = 2 and B = 16."""
    return (lenwit + (tau - 1) * (lenwit + 2 * lam + 16) + (topen + 2 * tau) * lam
            + lam + (lam + 16) + lam + 120 + 32)


def open_accept(lam, w, tau, k, tau1, L, topen, n, seed):
    """Fraction of uniform decoded chall3 values that bavc_open accepts."""
    rng = random.Random(seed)
    half = 1 << (k - 1)
    acc = 0
    for _ in range(n):
        marked = set()
        nh = 0
        for i in range(tau):
            j = rng.randrange((1 << k) if i < tau1 else half)
            a = (L - 1 + tau * j + i) if j < half else \
                (L - 1 + tau * half + tau1 * (j & (half - 1)) + i)
            marked.add(a)
            nh += 1
            while a > 0:
                a = (a - 1) >> 1
                if a in marked:
                    break
                marked.add(a)
                nh += 1
        if nh - 2 * tau + 1 <= topen:
            acc += 1
    return acc / n


def sm3_built(inb, outb):
    """pseudoXOF (auxfunc.c:482-529): one SM3 pass over msg || ct per 32 output bytes."""
    return (outb + 31) // 32 * ((inb + 4 + 9 + 63) // 64)


def sm3_ideal(inb, outb):
    """Ideal XOF in 64-byte blocks: input absorbed once, output once."""
    return (inb + 1 + 63) // 64 + (outb + 63) // 64 - 1


def keccak(inb, outb, rate):
    return inb // rate + 1 + max(0, -(-outb // rate) - 1)


def cipher_counts(lam, L, ellhat):
    lb, nb, hb = lam // 8, BLOCK[lam], ellhat // 8
    if lam == 384:                       # PRG from TCCR, 2 Rijndael-256 calls each
        c_leaf, c_vole = 2 * -(-2 * lb // lb), 2 * -(-hb // lb)
    else:                                # counter mode (prg.c:24-73)
        c_leaf, c_vole = -(-2 * lb // nb), -(-hb // nb)
    tree = 2 * (3 * L // 2 - 1)          # bavc.c:50-71, tccr.c:41-50
    return tree, c_leaf, c_vole, tree + L * (c_leaf + c_vole)


def other_hash(lam, tau, k, tau1, ellhat, lenwit):
    """(input bytes, output bytes requested by each squeeze) of every XOF call of
    signing other than FSHash3 and the matrix expansions."""
    lb = lam // 8
    calls = [(1 + 2 * lb + MSG_BYTES, [3 * lb]),                            # voleith_impl.c:139-156
             (1 + 3 * lb + lb, [lb, IV_BYTES])]                             # :158-175
    for i in range(tau):                                                    # bavc.c:142-154
        calls.append(((1 << (k if i < tau1 else k - 1)) * 2 * lb, [2 * lb]))
    calls.append((1 + 3 * lb + tau * 2 * lb + IV_BYTES, [2 * lb]))         # bavc.c:156
    calls.append((1 + 2 * lb + (tau - 1) * (ellhat // 8), [5 * lb + 8]))   # :177-188
    calls.append((1 + 6 * lb + 8 + B_BYTES + lam * (lb + B_BYTES) + lenwit // 8,
                  [3 * lb + 8]))                                           # :190-217
    return calls


def matrix_calls(lam):
    """One lynx_init (lynx_matrices.c:462-493): input bytes and squeeze sizes."""
    words = (lam + 63) // 64
    per_matrix = 8 * lam * (words + 1)           # 8-byte reads, sample_matrix:371-396
    sq = [256] * (3 * -(-per_matrix // 256)) + [lam // 8] * (3 if lam >= 256 else 2)
    return 24 + lam // 8, sq


def work(lam, calls, built_fn, ideal_fn):
    """As built (each squeeze re-requests the stream, xof.h:98-112) and streamed."""
    built = ideal = bytes_ = 0
    for inb, outs in calls:
        tot = 0
        for o in outs:
            tot += o
            built += built_fn(inb, tot)
        ideal += ideal_fn(inb, tot)
        bytes_ += inb + tot
    return built, ideal, bytes_


def main():
    if not os.path.exists(HEADER):
        sys.exit("run from the repository root")
    sets = read_params()
    order = sorted(sets, key=lambda s: (int(s[:-1]), s[-1] == "F"))

    print("1. Parameters and Eq. (4) control")
    print("set    lam tau  w Topen  k tau1      L ellhat   Eq.(4) bytes  stated")
    for s in order:
        p = sets[s]
        lam, w, tau, k, tau1, L, ellhat = derive(p)
        print("%-5s %4d %3d %2d %5d %2d %4d %6d %6d   %12d %7d"
              % (s, lam, tau, w, p["T_OPEN"], k, tau1, L, ellhat,
                 sig_bits(lam, tau, p["LENWIT"], p["T_OPEN"]) // 8, p["SIG_SIZE"]))

    print()
    print("2. BAVC.Open acceptance p (sampled, seed %d), expected FSHash3 calls" % SEED)
    print("set   samples        p  s.e.%   1/p   E=2^w/p  E'=2^(w+1)/p  E/L   specification 6.2")
    E = {}
    for s in order:
        p = sets[s]
        lam, w, tau, k, tau1, L, ellhat = derive(p)
        n = SAMPLES[s]
        acc = open_accept(lam, w, tau, k, tau1, L, p["T_OPEN"], n, SEED)
        E[s] = 2 ** w / acc
        se = 100 * math.sqrt((1 - acc) / (acc * n))
        tgt = ("E in [L/6, L/4] = [%d, %d]" % (L // 6, L // 4) if s.endswith("S")
               else "p >= 2/3; 2^w = %d <= L/10 = %d" % (2 ** w, L // 10))
        print("%-5s %7d  %.5f  %4.1f %6.1f %8.0f %13.0f  %.3f  %s"
              % (s, n, acc, se, 1 / acc, E[s], 2 * E[s], E[s] / L, tgt))

    print()
    print("3. One FSHash3 attempt (13 + 5 lambda/8 input bytes, voleith_impl.c:219-238)")
    print("set   in  out     SM3 built  SM3-ideal blocks  Keccak re-hash  Keccak prefix copied")
    for s in order:
        lam = sets[s]["CSP"]
        n3, lb, rate = 13 + 5 * lam // 8, lam // 8, RATE[lam]
        copied = 1 if (n3 - 4) % rate + 4 < rate else 2
        print("%-5s %3d  %2d->%2d %6d %12d %16d %16d"
              % (s, n3, lb, lb + 1, sm3_built(n3, lb), sm3_ideal(n3, lb),
                 keccak(n3, lb, rate), copied))
    print("   (the 1-byte longer output adds no Keccak call: lambda/8 + 1 <= rate; with"
          " 64-byte ideal blocks it would add one at 512)")

    print()
    print("4. Rest of signing: cipher calls (tree, per leaf LeafHash and VOLE PRG), other")
    print("   hash input, and three matrix expansions (owf_N, lynx_extend_witness, prover)")
    print("set     tree  leaf vole  cipher calls  cipher MB  other hash in MB |"
          " matrix SM3 built  ideal  Keccak")
    rows = {}
    for s in order:
        p = sets[s]
        lam, w, tau, k, tau1, L, ellhat = derive(p)
        tree, c_leaf, c_vole, cipher = cipher_counts(lam, L, ellhat)
        rate = RATE[lam]
        oc = other_hash(lam, tau, k, tau1, ellhat, p["LENWIT"])
        o_built, o_ideal, o_bytes = work(lam, oc, sm3_built, sm3_ideal)
        _, o_kecc, _ = work(lam, oc, sm3_built, lambda i, o: keccak(i, o, rate))
        m_in, m_sq = matrix_calls(lam)
        mc = [(m_in, m_sq)] * 3
        m_built, m_ideal, m_bytes = work(lam, mc, sm3_built, sm3_ideal)
        _, m_kecc, _ = work(lam, mc, sm3_built, lambda i, o: keccak(i, o, rate))
        rows[s] = dict(cipher=cipher, cbytes=cipher * BLOCK[lam],
                       o_built=o_built, o_ideal=o_ideal, o_bytes=o_bytes, o_kecc=o_kecc,
                       m_built=m_built, m_ideal=m_ideal, m_bytes=m_bytes, m_kecc=m_kecc)
        print("%-5s %7d  %4d %4d %13d %10.2f %16.2f | %16d %6d %7d"
              % (s, tree, c_leaf, c_vole, cipher, cipher * BLOCK[lam] / 1e6,
                 sum(i for i, _ in oc) / 1e6, m_built, m_ideal, m_kecc))

    print()
    print("5. Added work / submitted signing work (only increases; cipher calls and hashing")
    print("   counted, field arithmetic, key schedules and XORs not counted)")
    print("   re-hash: every attempt absorbs its whole input, as the pseudoXOF build passes it")
    print("   to the one-shot pseudoXOF; other calls absorbed once, matrix stream produced once.")
    print("   stream: Keccak build, prefix absorbed once and copied (xof.h:159).")
    print("   calls model: one Keccak-f[1600] of the Table 6 sponge = one cipher call;")
    print("   bytes model: one hash input or output byte = one cipher output byte.")
    print("   as built: the submitted grind as a share of the pseudoXOF build as built, SM3")
    print("   compressions = cipher calls, matrix stream re-requested at every squeeze; the")
    print("   repair adds the same again at the submitted output width.")
    print("set   re-hash: calls  bytes | stream: calls  bytes | as built: grind")
    for s in order:
        p = sets[s]
        lam = p["CSP"]
        r, e, lb, rate = rows[s], E[s], lam // 8, RATE[lam]
        n3 = 13 + 5 * lb
        g_k = keccak(n3, lb, rate)
        g_b = n3 + lb
        base = r["cipher"] + r["o_kecc"] + r["m_kecc"] + e * g_k
        rh_calls = e * g_k / base
        base_b = r["cbytes"] + r["o_bytes"] + r["m_bytes"] + e * g_b
        rh_bytes = (2 * e * (g_b + 1) - e * g_b) / base_b   # one more output byte
        copied = 1 if (n3 - 4) % rate + 4 < rate else 2
        st_base = r["cipher"] + r["o_kecc"] + r["m_kecc"] + (n3 - 4) // rate + e * copied
        st_calls = e * copied / st_base
        st_bb = r["cbytes"] + r["o_bytes"] + r["m_bytes"] + (n3 - 4) + e * (4 + lb)
        st_bytes = (2 * e * (4 + lb + 1) - e * (4 + lb)) / st_bb
        g_s = sm3_built(n3, lb)
        ab = r["cipher"] + r["o_built"] + r["m_built"] + e * g_s
        print("%-5s %14.1f%% %5.1f%% | %12.1f%% %5.1f%% | %12.1f%%"
              % (s, 100 * rh_calls, 100 * rh_bytes, 100 * st_calls, 100 * st_bytes,
                 100 * e * g_s / ab))

    print()
    print("6. Context from stated cycles (reference implementation)")
    print("   c = Table 9 keygen / SM3 compressions of one matrix expansion as built: an upper")
    print("   bound on cycles per compression. sign-only = (sign - verify - 2 keygen) / sign,")
    print("   which bounds grinding, BAVC.Open retries and prover-only steps. weighted: the")
    print("   re-hash share with each ideal 64-byte block at c cycles and the rest of Table 9")
    print("   signing kept (an upper bound, increasing in c).")
    print("set     c  sign-only T9  sign-only T10  weighted re-hash")
    for s in order:
        p = sets[s]
        lam = p["CSP"]
        r, e, lb = rows[s], E[s], lam // 8
        n3 = 13 + 5 * lb
        kg, sg, vf = T9[s]
        c = kg / (r["m_built"] / 3)
        built = r["o_built"] + r["m_built"] + e * sm3_built(n3, lb)
        ideal = r["o_ideal"] + r["m_ideal"] + e * sm3_ideal(n3, lb)
        rest = sg - built * c
        add = e * sm3_ideal(n3, lb) * c
        k10, s10, v10 = T10[s]
        print("%-5s %4.0f %12.2f%% %13.2f%% %15.1f%%"
              % (s, c, 100 * (sg - vf - 2 * kg) / sg, 100 * (s10 - v10 - 2 * k10) / s10,
                 100 * add / (rest + ideal * c)))


if __name__ == "__main__":
    main()
