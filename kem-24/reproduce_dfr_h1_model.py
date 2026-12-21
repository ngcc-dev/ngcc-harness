#!/usr/bin/env python3
"""kem-24-1: exact one-coefficient decryption-noise law of a Scabbard reference set.

Read off the shipped reference code (scabbard<L>/indcpa.c, polyvec.c, cbd.c):

  keygen  2^su b  = A^T s + e1,  e1 = h1 - ((A^T s + h1) mod 2^su),  su = eq - ep
  enc     2^su u  = A s'  - rho, rho = (A s') mod 2^su                  (shipped: truncation)
          2^su u  = A s'  + eu,  eu = h1 - ((A s' + h1) mod 2^su)       (Algorithm 10 line 5)
          2^sv v  = v_q - m - sigma, sigma = (v_q - m) mod 2^sv,  sv = eq - (et + b)
  dec     noise   = -<rho,s> - <e1,s'> + sigma   (shipped)
                  = +<eu,s>  - <e1,s'> + sigma   (as specified)

with k*n atoms of each product type and s, s' ~ CBD(2).  Both 2^su<u,s> and v_q are
multiples of 2^su, so <rho,s> + <e1,s'> == 0 (mod 2^su) exactly; --cond imposes that.
All coefficient arithmetic is exact integer arithmetic (J.C.P. Miller recurrence for
A(x)^n), so the printed probability is exact for the model, not a float estimate.

Usage: reproduce_dfr_h1_model.py KN SU SV EQ FLO FHI MODE [--cond] [--vnearest]
  MODE: floor (shipped u) | nearest (specified u)
Prints: MODEL <mode> <cond> <vnearest> mean <m> sd <s> log2p <x>
"""
import sys
from math import comb, log2


def atom_weights(su, mode):
    """Unnormalised weights of one atom u*z - b*zp (denominator 2^(2 su) * 256)."""
    h1 = 1 << (su - 1)
    if mode == "floor":
        us = range(-((1 << su) - 1), 1)        # -rho, rho uniform on {0 .. 2^su - 1}
    else:
        us = range(-(h1 - 1), h1 + 1)          # eu = h1 - ((x + h1) mod 2^su)
    bs = range(-(h1 - 1), h1 + 1)              # e1, nearest rounding at every level
    w = {}
    for u in us:
        for b in bs:
            for z in range(-2, 3):
                for zp in range(-2, 3):
                    e = u * z - b * zp
                    w[e] = w.get(e, 0) + comb(4, z + 2) * comb(4, zp + 2)
    return w


def pow_coeffs(a, n):
    """Exact coefficients of (sum a[i] x^i)^n by the Miller recurrence; needs a[0] == 1."""
    d = len(a) - 1
    if a[0] != 1:
        raise SystemExit("atom support is not unique at its minimum")
    c = [1]
    terms = [(j, x) for j, x in enumerate(a) if j and x]
    for k in range(1, d * n + 1):
        s = 0
        for j, x in terms:
            if j > k:
                break
            s += ((n + 1) * j - k) * x * c[k - j]
        q, r = divmod(s, k)
        if r or q < 0:
            raise SystemExit("exact recurrence lost integrality")
        c.append(q)
    return c


def main():
    kn, su, sv, eq = (int(x) for x in sys.argv[1:5])
    flo, fhi = int(sys.argv[5]), int(sys.argv[6])
    mode = sys.argv[7]
    flags = sys.argv[8:]
    cond = "--cond" in flags
    vnear = "--vnearest" in flags
    Q, U, V = 1 << eq, 1 << su, 1 << sv
    off = (V // 2 - U // 2) if vnear else 0

    w = atom_weights(su, mode)
    low = min(w)
    a = [w.get(e, 0) for e in range(low, max(w) + 1)]
    c = pow_coeffs(a, kn)
    base = low * kn
    step = U if cond else 1
    idx = range((-base) % step, len(c), step)
    nres = V // U

    mass = 0
    for k in idx:
        mass += c[k]
    tot = mass * nres

    failed = msum = msq = 0
    for k in idx:
        ck = c[k]
        if not ck:
            continue
        y = base + k - off
        nf = sx = sx2 = 0
        for j in range(nres):
            x = (y + U * j + Q // 2) % Q - Q // 2
            sx += x
            sx2 += x * x
            if x > fhi or x < flo:
                nf += 1
        msum += ck * sx
        msq += ck * sx2
        if nf:
            failed += ck * nf

    mean = msum / tot
    sd = (msq / tot - mean * mean) ** 0.5
    print(f"MODEL {mode} cond={int(cond)} vnearest={int(vnear)} "
          f"mean {mean:.4f} sd {sd:.4f} log2p {log2(failed / tot):.4f} "
          f"(exact {failed.bit_length()}/{tot.bit_length()} bits)")


if __name__ == "__main__":
    main()
