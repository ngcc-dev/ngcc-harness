#!/usr/bin/env python3
"""kem-17 (draft): Propositions 6.2.4-6.2.5 do not certify the Table 4.1 failure rates.

Section 6.2 (physical pp. 20-22) gives the per-coordinate error probability p* (Props
6.2.1-6.2.2, Eq. 6.1), the weight law after padding to n' and permuting (Prop 6.2.3), the
per-block bound p_i = 255 * sum_{j >= d_i/2} C(d_i, j) p^j (1-p)^(d_i-j) (Prop 6.2.4, ties
counted as failures) and the Reed-Solomon tail (Prop 6.2.5). Table 4.1 (p. 18) claims
DFR < 2^-lambda, and Eqs. (6.4)-(6.6) (p. 27) take this probability as the delta of
Theorem 6.3.4. The script

  1. checks the parameter files and, with pdftotext, the cited specification text;
  2. evaluates Props 6.2.1-6.2.5 at the submitted parameters in directed-rounding decimal
     arithmetic (certified intervals), for p = p* and for p = p* n/n' (the mean density of
     Prop 6.2.3), and requires the value to exceed 2^-lambda for HEP-QC-1, -3 and -5, with
     HEP-QC-7 as the control below 2^-512;
  3. builds the submitted reed_muller.c (HEP-QC-1 parameters) in a temporary directory and
     shows that one error pattern producing an exact two-way tie is decoded wrongly when the
     block carries byte 0x7f and correctly when it carries 0x00 (the lowest-index rule of p. 13,
     reed_muller.c:147-162), and that the decoder agrees with nearest-codeword decoding with
     that tie rule on random noisy blocks;
  4. runs a light Monte Carlo of one HEP-QC-1 block in the same model (2 jobs).

NGCC_LONG=1 runs the Monte Carlo for all four sets with 4e7 blocks each (a few minutes).
Optional argument: the kem-17 directory (default: this file's directory).
"""
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from decimal import Decimal, Context, ROUND_CEILING, ROUND_FLOOR
from fractions import Fraction
from math import comb, log2
from pathlib import Path

HERE = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent
SRC = HERE / "Implementations/Implementations"
LONG = os.environ.get("NGCC_LONG") == "1"
# name: n, n1, n2, omega, omega_r = omega_e, delta, lambda (Table 4.1 and parameters.h)
SETS = {"HEP-QC-1": (17669, 46, 384, 66, 75, 15, 128),
        "HEP-QC-3": (35851, 56, 640, 100, 114, 16, 192),
        "HEP-QC-5": (57637, 90, 640, 131, 149, 29, 256),
        "HEP-QC-7": (197123, 220, 896, 261, 297, 78, 512)}
UP = Context(prec=160, rounding=ROUND_CEILING, Emin=-10**8, Emax=10**8)
DN = Context(prec=160, rounding=ROUND_FLOOR, Emin=-10**8, Emax=10**8)


def fail(msg):
    print(f"NOT CONFIRMED: {msg}")
    sys.exit(1)


def check_parameters():
    keys = ("PARAM_N", "PARAM_N1", "PARAM_N2", "PARAM_OMEGA", "PARAM_OMEGA_R", "PARAM_OMEGA_E",
            "PARAM_DELTA", "PARAM_DFR_EXP")
    for name, (n, n1, n2, w, wr, delta, lam) in SETS.items():
        for tree in ("ref", "x86_64"):
            defs = dict(re.findall(r"^#define\s+(\w+)\s+(\d+)", (SRC / tree / name.lower() / "parameters.h")
                                   .read_text(), re.M))
            want = (n, n1, n2, w, wr, wr, delta, lam)
            if any(int(defs.get(k, -1)) != v for k, v in zip(keys, want)):
                fail(f"{tree}/{name.lower()}/parameters.h differs from the expected parameters")
    print("source: parameters.h (ref and x86_64) match Table 4.1 for all four sets")


def check_spec_and_source():
    rm = (SRC / "common/reed_muller.c").read_text().splitlines()
    need = {147: "int32_t find_peaks", 156: "absolute > peak_abs_value ? t : peak_value",
            157: "absolute > peak_abs_value ? i : peak_pos", 161: "peak_pos |= 128 * (peak_value > 0)",
            132: "(*dest)[part * 32 + bit] += src[copy].u32[part] >> bit & 1"}
    for line, text in need.items():
        if text not in rm[line - 1]:
            fail(f"reed_muller.c:{line} differs")
    print("source: reed_muller.c:132 sums the copies; :156-157 keep the first maximal |transform| (strict >); "
          ":161 sets bit 7 from the sign")
    tool = shutil.which("pdftotext")
    if not tool:
        print("spec: pdftotext not found, text check skipped")
        return
    def page(p):
        out = subprocess.run([tool, "-f", str(p), "-l", str(p), "-layout", str(HERE / "kem-17-spec.pdf"), "-"],
                             capture_output=True, text=True).stdout
        return " ".join(out.split())
    checks = [(13, "if there are two identical peaks, the peak with smallest value in the lowest 7 bits it taken"),
              (13, "Since the multiplicity of the duplicated code is odd, the result of the maximum likelihood decoding is unique"),
              (18, "HEP-QC-1 128 46 384 17669 128 66 75 < 2−128"),
              (22, "Proposition 6.2.4"), (22, "pi = 255"), (22, "j=di /2"),
              (22, "Proposition 6.2.5"), (27, "Note that the aforementioned equation does not depend on the message m"),
              (28, "(qRO + qD ) · δ")]
    for p, text in checks:
        if text not in page(p):
            fail(f"specification text differs on physical page {p}: {text!r}")
    print("spec: p.13 lowest-index tie rule; p.18 Table 4.1 DFR < 2^-lambda; p.22 Prop 6.2.4 sums from j = d_i/2 "
          "(ties counted) with factor 255, Prop 6.2.5 RS tail; p.27 'does not depend on the message m'; p.28 (qRO+qD)*delta")


def pstar(n, w, wr, we):
    num = sum(comb(n, l) * comb(n - l, w - l) * comb(n - w, wr - l) for l in range(1, min(w, wr) + 1, 2))
    pt = Fraction(num, comb(n, w) * comb(n, wr))
    return 2 * pt * (1 - pt) * (1 - Fraction(we, n)) + ((1 - pt) ** 2 + pt ** 2) * Fraction(we, n)


def dpow(ctx, x, e):
    r, b = Decimal(1), x
    while e:
        if e & 1:
            r = ctx.multiply(r, b)
        b = ctx.multiply(b, b)
        e >>= 1
    return r


def binom_tail(ctx, p, q, N, lo, tie_weight=1):
    """sum_{j >= lo} C(N, j) p^j q^(N-j), the j = lo term weighted by tie_weight (1 or 1/2)."""
    s = Decimal(0)
    for j in range(lo, N + 1):
        t = ctx.multiply(ctx.multiply(Decimal(comb(N, j)), dpow(ctx, p, j)), dpow(ctx, q, N - j))
        if j == lo and tie_weight != 1:
            t = ctx.divide(t, Decimal(2))
        s = ctx.add(s, t)
    return s


def certificate(p, n1, mult, delta, tie_weight=1):
    """Props 6.2.4-6.2.5 for a rational BSC probability p; returns (lo, hi, pi_lo, pi_hi)."""
    di = 64 * mult
    out = []
    for ctx, other in ((DN, UP), (UP, DN)):
        pp = ctx.divide(Decimal(p.numerator), Decimal(p.denominator))
        po = other.divide(Decimal(p.numerator), Decimal(p.denominator))
        qq = ctx.subtract(Decimal(1), po)
        pi = ctx.multiply(Decimal(255), binom_tail(ctx, pp, qq, di, di // 2, tie_weight))
        out.append(pi)
    pi_lo, pi_hi = out
    lo = binom_tail(DN, pi_lo, DN.subtract(Decimal(1), pi_hi), n1, delta + 1)
    hi = binom_tail(UP, pi_hi, UP.subtract(Decimal(1), pi_lo), n1, delta + 1)
    return lo, hi, pi_lo, pi_hi


def lg(d):
    return float(d.ln(Context(prec=40)) / Decimal(2).ln(Context(prec=40)))


def run_certificate():
    bad = 0
    for name, (n, n1, n2, w, wr, delta, lam) in SETS.items():
        npr = 64 * -(-n // 64)
        ps = pstar(n, w, wr, wr)
        claim_up = dpow(UP, UP.divide(Decimal(1), Decimal(2)), lam)
        claim_dn = dpow(DN, DN.divide(Decimal(1), Decimal(2)), lam)
        for label, p in (("p*", ps), ("p*n/n'", ps * Fraction(n, npr))):
            lo, hi, pil, pih = certificate(p, n1, n2 // 128, delta)
            hlo, hhi, _, _ = certificate(p, n1, n2 // 128, delta, tie_weight=Fraction(1, 2))
            line = (f"{name} {label:7s} p={float(p):.6f} p_i=2^{lg(pih):.3f} Prop 6.2.5 = [2^{lg(lo):.3f}, 2^{lg(hi):.3f}]"
                    f" (tie term halved: 2^{lg(hhi):.3f}); Table 4.1 claims < 2^-{lam}")
            if name == "HEP-QC-7":
                if not hi < claim_dn:
                    fail(f"control {name} not below its claim")
                print("CONTROL   " + line)
            else:
                if not lo > claim_up:
                    fail(f"{name} {label}: certificate does not exceed 2^-{lam}")
                print(f"CONFIRMED {line}  -> {lg(lo) + lam:.2f} bits above")
                bad += 1
    return bad


DRIVER = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "parameters.h"
#include "reed_muller.h"
int main(int argc, char **argv) {
    static uint64_t cdw[VEC_N1N2_SIZE_64], msg[VEC_N1_SIZE_64 + 1];
    unsigned char *c = (unsigned char *)cdw, *m = (unsigned char *)msg;
    const int B = PARAM_N2 / 8;
    if (argc > 1) {                      /* print the block-0 codeword of every byte */
        for (int a = 0; a < 256; a++) {
            memset(msg, 0, sizeof msg); m[0] = (unsigned char)a;
            reed_muller_encode(cdw, msg);
            for (int i = 0; i < B; i++) printf("%02x", c[i]);
            printf("\n");
        }
        return 0;
    }
    char line[4096];
    while (fgets(line, sizeof line, stdin)) {   /* decode received block 0 given as hex */
        memset(cdw, 0, sizeof cdw);
        for (int i = 0; i < B; i++) { unsigned v; sscanf(line + 2 * i, "%2x", &v); c[i] = (unsigned char)v; }
        reed_muller_decode(msg, cdw);
        printf("%d\n", m[0]);
    }
    return 0;
}
"""


def build(tmp):
    for f in ("common/reed_muller.c", "common/reed_muller.h", "common/data_structures.h",
              "ref/hep-qc-1/parameters.h", "common/hep-qc-1/api.h"):
        shutil.copy(SRC / f, tmp)
    (tmp / "driver.c").write_text(DRIVER)
    subprocess.run(["gcc", "-O2", "-I", str(tmp), "-o", str(tmp / "rm"), str(tmp / "driver.c"),
                    str(tmp / "reed_muller.c")], check=True)
    return tmp / "rm"


def tie_demo(rm):
    mult, nb = 3, 384
    cws = [int.from_bytes(bytes.fromhex(h), "little") for h in
           subprocess.run([str(rm), "enc"], capture_output=True, text=True, check=True).stdout.split()]
    def decode(words):
        inp = "".join(w.to_bytes(nb // 8, "little").hex() + "\n" for w in words)
        return [int(x) for x in subprocess.run([str(rm)], input=inp, capture_output=True, text=True,
                                               check=True).stdout.split()]
    def nearest(y):                                     # nearest codeword, ties to lowest low-7-bit index
        d = [(y ^ c).bit_count() for c in cws]
        best = min(d)
        return min((a for a in range(256) if d[a] == best), key=lambda a: (a & 127, a)), sorted(
            a for a in range(256) if d[a] == best)
    # exact two-way tie: flip all 64 positions of u = c_00 ^ c_7f in copy 0 and 32 of them in copy 1
    u = cws[0x00] ^ cws[0x7f]
    supp = [j for j in range(128) if u >> j & 1]
    e = sum(1 << j for j in supp) | sum(1 << (128 + j) for j in supp[:32])
    out = decode([cws[0x7f] ^ e, cws[0x00] ^ e])
    for a, y, o in ((0x7f, cws[0x7f] ^ e, out[0]), (0x00, cws[0x00] ^ e, out[1])):
        _, ties = nearest(y)
        if ties != sorted({0x00, 0x7f}):
            fail(f"constructed word is not an exact two-way tie: {ties}")
    if out != [0x00, 0x00]:
        fail(f"tie decoding {out}, expected [0, 0]")
    print("CONFIRMED same error pattern (weight %d, exact tie between 0x00 and 0x7f): byte 0x7f decodes to 0x00 "
          "(block failure), byte 0x00 decodes to 0x00 (success)" % e.bit_count())
    # agreement with nearest-codeword decoding on random noisy blocks at p = 0.34, plus random exact ties
    rng = random.Random(20261216)
    words, want = [], []
    for _ in range(1500):
        a = rng.randrange(256)
        e = sum(1 << j for j in range(nb) if rng.random() < 0.34)
        words.append(cws[a] ^ e); want.append(a)
    for _ in range(300):
        a = rng.randrange(256); b = rng.randrange(256)
        if (a ^ b) & 127 == 0:
            continue
        uu = cws[a] ^ cws[b]
        sp = [j for j in range(nb) if uu >> j & 1]
        e = sum(1 << j for j in rng.sample(sp, len(sp) // 2))
        words.append(cws[a] ^ e); want.append(a)
    got = decode(words)
    nties = fails_on_ties = 0
    for y, a, g in zip(words, want, got):
        pred, ties = nearest(y)
        if g != pred:
            fail("submitted decoder differs from nearest-codeword decoding with the lowest-index tie rule")
        if len(ties) > 1 and a in ties:
            nties += 1
            fails_on_ties += g != a
    print(f"CONFIRMED submitted decoder = nearest codeword, ties to lowest low-7-bit index, on {len(words)} blocks "
          f"({nties} tied with the transmitted byte, {fails_on_ties} of them decoded wrongly)")


MC = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
static uint64_t s[4];
static inline uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }
static inline uint64_t nx(void) { uint64_t r = rotl(s[1] * 5, 7) * 9, t = s[1] << 17;
  s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = rotl(s[3], 45); return r; }
int main(int argc, char **argv) {
  int mult = atoi(argv[1]); double p = atof(argv[2]); long long N = atoll(argv[3]);
  uint64_t z = strtoull(argv[4], 0, 0);
  for (int i = 0; i < 4; i++) { z += 0x9e3779b97f4a7c15ULL; uint64_t w = z;
    w = (w ^ (w >> 30)) * 0xbf58476d1ce4e5b9ULL; w = (w ^ (w >> 27)) * 0x94d049bb133111ebULL; s[i] = w ^ (w >> 31); }
  uint32_t thr = (uint32_t)(p * 4294967296.0); long long strict = 0, hist[128] = {0}; int a[128];
  for (long long it = 0; it < N; it++) {
    for (int j = 0; j < 128; j++) { int sum = 0;
      for (int c = 0; c < mult; c += 2) { uint64_t r = nx(); sum += ((uint32_t)r < thr);
        if (c + 1 < mult) sum += ((uint32_t)(r >> 32) < thr); }
      a[j] = mult - 2 * sum; }
    for (int h = 1; h < 128; h <<= 1) for (int i = 0; i < 128; i += 2 * h) for (int j = i; j < i + h; j++) {
      int x = a[j], y = a[j + h]; a[j] = x + y; a[j + h] = x - y; }
    int M0 = a[0], f = 0, H = 0;
    if (M0 <= 0) { strict++; continue; }
    for (int i = 1; i < 128; i++) { int v = a[i] < 0 ? -a[i] : a[i];
      if (v > M0) { f = 1; break; }
      if (v == M0) { int m = 6; while (!(i >> m & 1)) m--; H |= 1 << m; } }
    if (f) strict++; else if (H) hist[H]++;
  }
  printf("N %lld strict %lld\n", N, strict);
  for (int h = 1; h < 128; h++) if (hist[h]) printf("H %d %lld\n", h, hist[h]);
  return 0;
}
"""


def monte_carlo(tmp):
    (tmp / "mc.c").write_text(MC)
    subprocess.run(["gcc", "-O2", "-o", str(tmp / "mc"), str(tmp / "mc.c")], check=True)
    names = list(SETS) if LONG else ["HEP-QC-1"]
    per_job = 20_000_000 if LONG else 2_000_000
    for name in names:
        n, n1, n2, w, wr, delta, lam = SETS[name]
        npr = 64 * -(-n // 64)
        p = float(pstar(n, w, wr, wr) * Fraction(n, npr))
        procs = [subprocess.Popen([str(tmp / "mc"), str(n2 // 128), repr(p), str(per_job), str(0x5eed + k)],
                                  stdout=subprocess.PIPE, text=True) for k in range(2)]
        N = strict = 0
        hist = {}
        for pr in procs:
            for ln in pr.communicate()[0].split("\n"):
                t = ln.split()
                if t and t[0] == "N":
                    N += int(t[1]); strict += int(t[3])
                elif t and t[0] == "H":
                    hist[int(t[1])] = hist.get(int(t[1]), 0) + int(t[2])
        f = [(strict + sum(c for h, c in hist.items() if a & h)) / N for a in range(128)]
        print(f"MEASURED  {name} p={p:.6f} {N:.1e} blocks (Monte Carlo, not certified): per-block failure "
              f"2^{log2(f[127]):.2f} for a byte with low bits 0x7f, 2^{log2(f[0]):.2f} for 0x00 "
              f"(Prop 6.2.4 bound 2^{lg(certificate(Fraction(p), n1, n2 // 128, delta)[3]):.2f})")


def main():
    check_parameters()
    check_spec_and_source()
    n = run_certificate()
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        tie_demo(build(tmp))
        monte_carlo(tmp)
    print(f"CONFIRMED: Props 6.2.4-6.2.5 exceed the Table 4.1 DFR in {n} of 6 evaluations (HEP-QC-1, -3, -5 under "
          f"both readings of p); the bound counts ties as failures, and the decoder's tie outcome depends on the byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
