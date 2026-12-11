#!/usr/bin/env python3
"""sign-21-9: third-challenge grinding work of ReSolveD-alpha signing with
w_grind zero bits (submitted) and with one more zero-checked bit outside Delta
(the report's fix), against a lower bound on the rest of signing.

Prints, per parameter set:
- k, tau1, L (instances.c:33-37) and the BAVC opening acceptance probability
  P_open of the reference code's interleaved tree (bavc.c:105-114,165-194),
  sampled with a fixed seed, beside the bounds of spec 5.3 (physical p. 54);
- expected FSHash3 attempts 2^w/P_open, before and after the fix, and
  BAVC.Open calls 1/P_open (unchanged);
- the hash work of one attempt (voleith_impl.c:228-247,352-375): as built
  with the contest pseudoXOF (xof.h, auxfunc.c:482-520), which re-hashes the
  whole input on every attempt, in SM3 compressions; and with an ideal XOF of
  the dimensions of spec Table 5 (Keccak[2*lambda], physical p. 56) either
  re-hashing the same input (one call, same bytes) or streaming from the
  cached prefix as the Keccak build does;
- a lower bound on the rest of signing in word operations: block-cipher calls
  of BAVC.Commit, LeafHash, VOLE.ConvertToVOLE and two RSD.SampleNoise
  (bavc.c, vole.c, rsd.c, prg.c, tccr.c, enc.c) and the XOF work of
  SampleMatrix, BAVCHash, MsgHash, CoinHash, FSHash1 and FSHash2;
- the signing increase from doubling the attempts, for the three hash models,
  and the SHACAL-2 cost at which the 512s figure would reach 10%.
The 160-bit sets, which sign-21-9 does not affect, are printed as controls.

Costing aid only: counts work; implements no part of the scheme.
Run from the repository root: python3 -B sign-21/fixing_cost_chall3_grind.py
"""
import sys

sys.dont_write_bytecode = True

import math
import os
import random
import re

TREE = "sign-21/Implementations/Reference_Implementation/ReSolveD-alpha-512s"
HEADER = TREE + "/parameters.h"
PREFIX = "RESOLVED_ALPHA"
IV = 15                          # instances.h:21
B_BYTES = 2                      # UNIVERSAL_HASH_B, instances.h:19
SEED = 20261211
SAMPLES = {"S": 1_000_000, "F": 200_000}

# Word operations, one per C-level arithmetic, logic, shift, rotate or table
# lookup; memory copies, calls and loop control are not counted.
KECCAK_F = 24 * 155              # theta 55, rho 24, chi 75, iota 1 per round
SM3_CF = 16 * 6 + 52 * 10 + 64 + 16 * 24 + 48 * 28 + 8   # auxfunc.c:50-120
SHACAL2 = 24 * 6 + 48 * 13 + 64 * 26 + 8 * 3   # enc.c:499-548: loads 6, schedule 13,
                                                 # round 26, stores 3
BF8_MUL_CALL = 3 + 7 * 11        # fields.c:47-55, not inlined (as written)
XTIME, X3 = 6, 7                 # bf8_mul by 0x02 / 0x03 with rhs folded


def aes_ops(nk_words, nb_words, rounds, mul2, mul3):
    """enc.c:231-247 aes_encrypt, without key expansion (enc.c:559-576 cache)."""
    col = 4 * mul2 + 4 * mul3 + 12                         # enc.c:109-119
    return ((rounds - 1) * nb_words * col                  # MixColumns
            + rounds * 4 * nb_words                        # SubBytes lookups
            + (rounds + 1) * 4 * nb_words)                 # AddRoundKey XORs


CIPHER = {  # lambda: (name, block bytes, ops folded, ops as written)
    160: ("AES-192", 16, aes_ops(6, 4, 12, XTIME, X3),
          aes_ops(6, 4, 12, BF8_MUL_CALL, BF8_MUL_CALL)),
    256: ("AES-256", 16, aes_ops(8, 4, 14, XTIME, X3),
          aes_ops(8, 4, 14, BF8_MUL_CALL, BF8_MUL_CALL)),
    384: ("Rijndael-256", 32, aes_ops(8, 8, 14, XTIME, X3),
          aes_ops(8, 8, 14, BF8_MUL_CALL, BF8_MUL_CALL)),
    512: ("SHACAL-2", 32, SHACAL2, SHACAL2),
}
RATE = {160: 136, 256: 136, 384: 104, 512: 72}   # hash_shake.h hash_init


def read_params(path, prefix):
    text = open(path, encoding="utf-8").read()
    sets = {}
    for name, field, val in re.findall(
            r"#define\s+%s_(\d+[SF])_([A-Z_]+)\s+(\d+)\s*$" % prefix, text, re.M):
        sets.setdefault(name, {})[field] = int(val)
    return sets


def derive(p):
    lam, w, tau = p["CSP"], p["POW_LEVEL"], p["TAU"]
    k = (lam - w) // tau + 1
    tau1 = (lam - w) % tau
    tau0 = tau - tau1
    L = tau1 * (1 << k) + tau0 * (1 << (k - 1))
    return lam, w, tau, k, tau1, tau0, L


def prg_cipher_calls(lam, nbytes):
    """Block-cipher calls of prg() for nbytes of output (prg.c:24-110)."""
    if lam == 384:                       # TCCR mode: lambda/8 bytes, 2 calls each
        return 2 * math.ceil(nbytes / (lam // 8))
    return math.ceil(nbytes / CIPHER[lam][1])


def sm3_blocks(nbytes):
    return (8 * nbytes + 64 + 1 + 511) // 512


def pseudoxof_cf(out_bits, in_bytes):
    """SM3 compressions of one pseudoXOF call (auxfunc.c:482-520)."""
    return math.ceil(out_bits / 256) * sm3_blocks(in_bytes + 4)


def sponge_perms(absorb, squeeze, rate):
    """Keccak-f calls of one XOF call with SHAKE-style padding."""
    return absorb // rate + 1 + max(0, math.ceil(squeeze / rate) - 1)


def open_accept(p, n, rng):
    """P(nh - 2 tau + 1 <= T_open) for uniform hidden leaves (bavc.c:165-194)."""
    lam, w, tau, k, tau1, tau0, L = derive(p)
    D = (2 * L - 1).bit_length() - 1          # depth of the deepest leaves
    half = 1 << (k - 1)
    keys = []                                 # per instance: (aligned << 1) | shallow
    for i in range(tau):
        Ni = 1 << (k if i < tau1 else k - 1)
        row = []
        for j in range(Ni):
            if j < half:
                alpha = L - 1 + tau * j + i
            else:
                alpha = L - 1 + tau * half + tau1 * (j & (half - 1)) + i
            h = alpha + 1                     # 1-indexed heap id
            d = h.bit_length() - 1
            row.append(((h << (D - d)) << 1) | (D - d))
        keys.append(row)
    bits = [k if i < tau1 else k - 1 for i in range(tau)]
    limit = p["T_OPEN"] + 2 * tau - 1
    acc = 0
    for s in range(n):
        ks = sorted(keys[i][rng.getrandbits(bits[i])] for i in range(tau))
        prev = ks[0] >> 1
        nh = D + 1 - (ks[0] & 1)
        for x in ks[1:]:
            a = x >> 1
            nh += (a ^ prev).bit_length() - (x & 1)
            prev = a
        if s < 200:                           # control: direct union of root paths
            seen = set()
            for x in ks:
                h = (x >> 1) >> (x & 1)
                while h and h not in seen:
                    seen.add(h)
                    h >>= 1
            assert len(seen) == nh
        acc += nh <= limit
    return acc / n, acc


def rest_of_signing(p, ideal):
    """Lower bound on signing work outside the FSHash3 loop, in word operations."""
    lam, w, tau, k, tau1, tau0, L = derive(p)
    lb = lam // 8
    ell_hat = p["LENWIT"] + 2 * lam + 8 * B_BYTES          # voleith_impl.c:23-25
    ehb = (ell_hat + 7) // 8
    lwb = (p["LENWIT"] + 7) // 8
    tccr = 3 * L // 2 - 1                                  # bavc.c:50-69
    calls = {
        "TCCR tree": 2 * tccr,                             # tccr.c:36-47
        "LeafHash": L * prg_cipher_calls(lam, 2 * lb),     # bavc.c:84-90,133-142
        "ConvertToVOLE": L * prg_cipher_calls(lam, ehb),   # vole.c:30-38,82-86
        "SampleNoise x2": 2 * p["RSD_NOISE_WEIGHT"] * prg_cipher_calls(lam, lb),  # rsd.c:31-45
    }
    ncalls = sum(calls.values())
    cipher_ops = ncalls * CIPHER[lam][2]
    mat_bytes = ((p["RSD_CODE_LENGTH"] - p["RSD_DIMENSION"]) * p["RSD_DIMENSION"] + 7) // 8
    owf = (p["OWF_INPUT_SIZE"], p["OWF_OUTPUT_SIZE"])
    # (absorbed bytes, squeezed bytes) of each XOF call
    xof = [(1 + owf[0], mat_bytes)] * 2                    # rsd.c:47-64: rsd_owf, prover
    xof += [(1 + owf[0] + owf[1], 3 * lb)]                 # MsgHash, empty message
    xof += [(1 + lb + 2 * lb + lb, lb + IV)]               # CoinHash
    for i in range(tau):                                   # bavc.c:116-150
        Ni = 1 << (k if i < tau1 else k - 1)
        xof.append((Ni * 2 * lb, 2 * lb))
    xof.append((1 + 2 * lb + lb + tau * 2 * lb + IV, 2 * lb))
    xof.append((1 + 2 * lb + (tau - 1) * ehb, 5 * lb + 8))                 # FSHash1
    xof.append((1 + 5 * lb + 8 + (lam + 1) * (lb + B_BYTES) + lwb, 3 * lb + 8))  # FSHash2
    if ideal:
        units = sum(sponge_perms(a, s, RATE[lam]) for a, s in xof)
        hash_ops = units * KECCAK_F
    else:
        units = sum(pseudoxof_cf(8 * s, a) for a, s in xof)
        hash_ops = units * SM3_CF
    return calls, ncalls, cipher_ops, units, hash_ops


def attempt_work(lam):
    lb = lam // 8
    prefix = 1 + (3 * lb + 8) + lb + lb          # voleith_impl.c:228-239
    n_in = prefix + 4                            # + ctr, :241-247
    rate = RATE[lam]
    built = pseudoxof_cf(lam, n_in)              # SM3 compressions per attempt
    built_fix = pseudoxof_cf(lam + 1, n_in)      # one more output bit
    rehash = sponge_perms(n_in, lb, rate)        # ideal XOF, whole input
    stream_ok = (prefix % rate) + 4 + 1 <= rate and lb <= rate
    stream = 1 if stream_ok else None
    return n_in, built, built_fix, rehash, stream, prefix // rate


def main():
    if not os.path.exists(HEADER):
        sys.exit("run from the repository root")
    sets = read_params(HEADER, PREFIX)
    order = sorted(sets, key=lambda s: (int(s[:-1]), s[-1] == "F"))
    rng = random.Random(SEED)

    print("Unit costs (word operations): Keccak-f[1600] %d, SM3 compression %d, SHACAL-2 %d,"
          % (KECCAK_F, SM3_CF, SHACAL2))
    for lam in (160, 256, 384):
        print("  %s block %d with bf8_mul by 2 and 3 folded, %d as written (bf8_mul calls of %d)"
              % (CIPHER[lam][0], CIPHER[lam][2], CIPHER[lam][3], BF8_MUL_CALL))
    print()
    print("set   lam  w tau  k tau1      L | P_open (accepted/samples)   spec 5.3 bound | "
          "attempts before -> after | Open calls")
    res = {}
    for s in order:
        p = sets[s]
        lam, w, tau, k, tau1, tau0, L = derive(p)
        n = SAMPLES[s[-1]]
        po, acc = open_accept(p, n, rng)
        A = 2 ** w / po
        if s.endswith("S"):
            bound = "attempts in [L/6, L/4] = [%d, %d]" % (L // 6, L // 4)
        else:
            bound = "rejection <= 1/3: attempts <= %d" % (3 * 2 ** w // 2)
        print("%-5s %3d %2d %3d %2d %4d %6d | %.5f (%7d/%7d) %s | %9.0f -> %9.0f | %6.1f"
              % (s, lam, w, tau, k, tau1, L, po, acc, n, bound, A, 2 * A, 1 / po))
        res[s] = (p, po, A)
    print()
    print("One FSHash3 attempt: input bytes; as built SM3 compressions (with the fix's lambda+1 output);"
          " ideal Keccak[2 lambda] permutations re-hashing the input / streaming from the cached prefix")
    for lam in (160, 256, 384, 512):
        n_in, built, built_fix, rehash, stream, pre = attempt_work(lam)
        print("  lambda %3d: %3d bytes; pseudoXOF %2d SM3 (%2d with lambda+1 bits); rate %3d: "
              "re-hash %d, stream %s (prefix absorbs %d full blocks once)"
              % (lam, n_in, built, built_fix, RATE[lam], rehash, stream, pre))
    print()
    print("Rest of signing, lower bound (cipher calls with folded cost + XOF work), and the signing"
          " increase from doubling the attempts, added work / (rest + submitted grinding), with"
          " [attempts at the 5.3 bounds]; the 160-bit sets are not affected by sign-21-9:")
    for s in order:
        p, po, A = res[s]
        lam = p["CSP"]
        n_in, built, built_fix, rehash, stream, pre = attempt_work(lam)
        calls, ncalls, cops, perms, hops_i = rest_of_signing(p, True)
        _, _, _, cfs, hops_b = rest_of_signing(p, False)
        rest_i = cops + hops_i
        rest_b = cops + hops_b
        g_rehash = A * rehash * KECCAK_F
        g_built = A * built * SM3_CF
        g_built_fix = 2 * A * built_fix * SM3_CF
        L = derive(p)[6]
        if s.endswith("S"):
            lo, hi = L / 6, L / 4
        else:
            lo, hi = 2 ** p["POW_LEVEL"], 1.5 * 2 ** p["POW_LEVEL"]

        def inc(g, rest):
            return 100 * g / (rest + g)

        print("%-5s cipher calls %s = %d (%s, %.3g ops); XOF %d Keccak-f (%.3g ops) or %d SM3 (%.3g ops)"
              % (s, "+".join(str(v) for v in calls.values()), ncalls, CIPHER[lam][0], cops,
                 perms, hops_i, cfs, hops_b))
        r = []
        for label, per, unit, rest in (("ideal re-hash", rehash, KECCAK_F, rest_i),
                                        ("ideal stream", stream, KECCAK_F, rest_i),
                                        ("as built", built, SM3_CF, rest_b)):
            g = A * per * unit
            r.append("%s %+.2f%% [%+.2f%%, %+.2f%%]"
                     % (label, inc(g, rest), inc(lo * per * unit, rest), inc(hi * per * unit, rest)))
        extra = 100 * (g_built_fix - g_built) / (rest_b + g_built)
        print("      signing " + "; ".join(r) + "; as built with lambda+1-bit output %+.2f%%" % extra)
        if lam == 512 and s.endswith("S"):
            # SHACAL-2 cost, in Keccak-f units, at which the ideal re-hash increase reaches 10%
            other = hops_i
            need = g_rehash / 0.10 - g_rehash - other
            print("      ideal re-hash reaches +10%% only if a SHACAL-2 call costs <= %.0f operations"
                  " (%.2f Keccak-f)" % (need / ncalls, need / ncalls / KECCAK_F))
    print()
    print("Verification: one FSHash3 call; an ideal XOF gives lambda+1 bits at the same permutation count;"
          " as built, pseudoXOF needs one more SM3 pass at lambda 256 and 512.")


if __name__ == "__main__":
    main()
