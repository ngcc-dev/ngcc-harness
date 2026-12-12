#!/usr/bin/env python3
"""sign-27-8: Theorem 4's commitment-replacement term makes the EUF-CMA bound vacuous within
the 2^80 query budget at Levels 1 and 2.

Theorem 4 (physical p. 54) bounds the forgery advantage by
    (q + 1) * ( Adv^{s-hint-OneEnd} + Adv^{s-hint-dist} + s/sqrt(p) + 2^-lambda ) + (q+s+1) s 15/p,
where q and s count random-oracle and signing queries.  The s/sqrt(p) term is Theorem 2's
commitment-replacement loss (physical p. 53), obtained from the mixing bound (1/2) sqrt(p/Dmix)
per commitment with Dmix > p^2; the Remark on signing limits (physical p. 55) names the product
(q+1) s / sqrt(p).  The commitment degree Dmix is COM_DEGREE in each level's torsion_constants.c,
the next prime after 2^(4 lambda), and p is the field prime of the level's fp_*_64.c.

The script checks the cited specification text and source constants, then evaluates the printed
term and the sharper (q+1) s (1/2) sqrt(p/Dmix) at q, s <= 2^80.  Levels 1 and 2 are expected to
reach 1 (vacuous bound); Levels 5 and 6 are controls whose term stays negligible.
"""
import math
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ID = "sign-27-8"
HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("NGCC_ROOT") or HERE.parent)
CAND = ROOT / "sign-27"
REF = CAND / "Implementations/Reference_Implementation"
SPEC = CAND / "sign-27-spec.pdf"
LEVELS = (1, 2, 5, 6)


def page(n):
    return subprocess.run(["pdftotext", "-f", str(n), "-l", str(n), str(SPEC), "-"],
                          capture_output=True, text=True, check=True).stdout


def miller_rabin(n, rounds=24):
    if n < 4:
        return n in (2, 3)
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89)[:rounds]:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def level_constants(level):
    src = REF / f"SQIsignTriangle_lvl{level}/sqisigntriangle/src"
    fp = next((src / f"gf/ref/lvl{level}").glob("fp_*_64.c"))
    head = "".join(fp.read_text().splitlines(True)[:12])
    p = int(re.search(r"0x([0-9a-f]+)", head).group(1), 16)
    tc = (src / f"precomp/ref/lvl{level}/torsion_constants.c").read_text()
    blk = re.search(r"const ibz_t COM_DEGREE =.*?GMP_LIMB_BITS == 64\s*\{\{[^}]*_mp_d = \(mp_limb_t\[\]\) \{([^}]*)\}",
                    tc, re.S).group(1)
    dmix = sum(int(x, 16) << (64 * i) for i, x in enumerate(blk.split(",")))
    lam = int(re.search(r"#define SECURITY_BITS (\d+)",
                        (src / f"precomp/ref/lvl{level}/include/encoded_sizes.h").read_text()).group(1))
    return fp.name, p, dmix, lam


def log2_term(q_bits, s_bits, per_commitment_log2):
    # log2((2^q_bits + 1) * 2^s_bits * eps), with eps = 2^per_commitment_log2
    return math.log2(2 ** q_bits + 1) + s_bits + per_commitment_log2


def main():
    if not shutil.which("pdftotext"):
        print(f"SKIP {ID}: pdftotext not found")
        return 77
    if not SPEC.is_file() or not REF.is_dir():
        print(f"SKIP {ID}: sign-27 specification or reference tree not found under {ROOT}")
        return 77
    need = {
        51: ["smallest prime greater than", "Dmix > p2"],
        53: ["Dmix is the smallest prime greater than", "replacing s honest"],
        54: ["Theorem 4 (EUF-CMA security)", "(q + 1)", "Combining the commitment-replacement loss"],
        55: ["Remark on signing limits", "replacement term (q +1)s/", "80-bit concrete security margin",
             "This loss can be reduced by increasing Dmix"],
    }
    for n, pats in need.items():
        txt = page(n)
        for s in pats:
            if s not in txt:
                print(f"NOT CONFIRMED {ID}: '{s}' not found on physical p. {n}")
                return 1
    print("spec: Theorem 4 (physical p. 54) carries (q+1)(... + s/sqrt(p) + 2^-lambda); Theorem 2 (p. 53) and "
          "Lemma 1 (p. 51) take Dmix = next prime after 2^(4 lambda) > p^2; the Remark (p. 55) names (q+1)s/sqrt(p)")
    ok = True
    for level in LEVELS:
        fpname, p, dmix, lam = level_constants(level)
        lp, ld = math.log2(p), math.log2(dmix)
        good = (dmix > 2 ** (4 * lam) and dmix - 2 ** (4 * lam) < 2 ** 12 and miller_rabin(dmix)
                and dmix > p * p and miller_rabin(p))
        if not good:
            print(f"NOT CONFIRMED {ID}: lvl{level} constants unexpected (log2 p={lp:.2f}, log2 Dmix={ld:.2f})")
            return 1
        printed = -lp / 2                    # s/sqrt(p) per signing query
        sharp = -1 + (lp - ld) / 2           # (1/2) sqrt(p/Dmix) per signing query
        t_8064 = log2_term(80, 64, printed)
        t_8080 = log2_term(80, 80, printed)
        s_8080 = log2_term(80, 80, sharp)
        q_star = lp / 2 - 64                 # (q+1) 2^64 / sqrt(p) = 1
        print(f"lvl{level}: lambda={lam}, {fpname}: log2 p={lp:.2f}; COM_DEGREE = 2^{4 * lam}+{dmix - 2 ** (4 * lam)} "
              f"(prime, > p^2); log2 of (q+1)s/sqrt(p): {t_8064:+.1f} at q=2^80,s=2^64, {t_8080:+.1f} at q=s=2^80; "
              f"with (1/2)sqrt(p/Dmix): {s_8080:+.1f} at q=s=2^80; reaches 1 at q=2^{q_star:.1f} for s=2^64")
        vacuous = t_8080 >= 0
        if level in (1, 2):
            if vacuous:
                print(f"PROOF GAP {ID} lvl{level} CONFIRMED: Theorem 4's commitment-replacement term (q+1)s/sqrt(p) "
                      f"is 2^{t_8080:.1f} at q=s=2^80 (2^{t_8064:.1f} at s=2^64), so the EUF-CMA bound is vacuous "
                      f"within the 2^80 query budget")
            else:
                print(f"NOT CONFIRMED {ID} lvl{level}: term 2^{t_8080:.1f} at q=s=2^80")
                ok = False
        else:
            if t_8080 < -80:
                print(f"  control lvl{level}: term stays at 2^{t_8080:.1f} at q=s=2^80 (not affected)")
            else:
                print(f"NOT CONFIRMED {ID}: control lvl{level} term 2^{t_8080:.1f}")
                ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
