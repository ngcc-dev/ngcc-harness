#!/usr/bin/env python3
"""sign-13 (GreatWall): Definition 2(2) and Definition 3(2) state the HVZK
simulation error as eps_sim <= q_S*q_H / 2^lambda + q_S^2 / 2^lambda, which
enters Theorems 2 and 3 additively and underpins Remarks 2 and 3.

At lambda = 128 (GreatWall-128s/f, listed at NGCC Level 1 / 128 classical bits
in Table 3, physical p. 31), the signing-only term q_S^2 / 2^lambda equals 1 at
q_S = 2^64 (per-key message lifetime, Submission Requirements s. 2(2)) and 2^32
at q_S = 2^80 (Evaluation Criteria s. 1(2)), even with q_H = 0. GreatWall-192,
-256, and -512 are negative controls whose term stays at 2^-32, 2^-96, and
2^-352 at q_S = 2^80.

The witness verifies the cited specification text (physical PDF pages 15, 27,
30, 31, 54, 56, 57, 58, 59), checks SECURITY_PARAM, random_seed width, and
(seed, iv) width in all 16 submitted source trees, and evaluates the exact
integer exponents and birthday repetition probability.
"""
import math
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ID = "sign-13-10"
HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("NGCC_ROOT") or HERE.parent)
CAND = ROOT / "sign-13"
SPEC = CAND / "sign-13-spec.pdf"
IMPL = CAND / "Implementations"

# variant -> (lambda, n, Table 3 level, classical bits, quantum bits)
VARIANTS = (
    ("GreatWall-128", 128, 137, 1, 128, 68),
    ("GreatWall-192", 192, 197, 1, 192, 80),
    ("GreatWall-256", 256, 263, 3, 256, 128),
    ("GreatWall-512", 512, 521, 5, 512, 256),
)

QS_PER_KEY = 64
QS_EVAL = 80


def page_text(page_num: int) -> str:
    return subprocess.run(
        ["pdftotext", "-layout", "-f", str(page_num), "-l", str(page_num), str(SPEC), "-"],
        capture_output=True, text=True, check=True,
    ).stdout


def check_sources() -> None:
    if not IMPL.is_dir():
        print(f"SKIP {ID}: Implementations directory not found under {CAND}")
        sys.exit(77)
    checked = 0
    for tree_kind in ("Reference_Implementation", "Optimized_Implementation"):
        for variant, lam, *_ in VARIANTS:
            base = variant.replace("-", "")
            for profile in ("s", "f"):
                d = IMPL / tree_kind / f"{base}{profile}"
                cfg = (d / "config.h").read_text()
                m = re.search(r"#define\s+SECURITY_PARAM\s+(\d+)", cfg)
                if not m or int(m.group(1)) != lam:
                    print(f"NOT CONFIRMED {ID}: unexpected SECURITY_PARAM in {d}/config.h")
                    sys.exit(1)
                api = (d / "api.c").read_text()
                if "uint8_t random_seed[SECURITY_PARAM / 8];" not in api:
                    print(f"NOT CONFIRMED {ID}: random_seed width changed in {d}/api.c")
                    sys.exit(1)
                faest = (d / "faest.c").read_text()
                for needle in (
                    "block_secpar seed;",
                    "block128 iv;",
                    "uint8_t seed_iv[sizeof(seed) + sizeof(iv)];",
                ):
                    if needle not in faest:
                        print(f"NOT CONFIRMED {ID}: '{needle}' missing in {d}/faest.c")
                        sys.exit(1)
                checked += 1
    if checked != 16:
        print(f"NOT CONFIRMED {ID}: expected 16 trees, checked {checked}")
        sys.exit(1)
    print("source: 16/16 trees confirm SECURITY_PARAM == Table 3 lambda, "
          "random_seed[SECURITY_PARAM / 8] (lambda bits), and H3 output seed||iv (lambda + 128 bits)")


def check_spec() -> None:
    if not SPEC.is_file():
        print(f"SKIP {ID}: {SPEC} not found")
        sys.exit(77)
    if not shutil.which("pdftotext"):
        print("spec: pdftotext unavailable, PDF text check skipped")
        return
    required = {
        15: ["Algorithm 2: GreatWall.Sign", "// Signature randomness", "H3 (pt"],
        27: ["2.3.4 Additional Functions", "H3 : {0, 1}"],
        30: ["GreatWall-128 is provided as an additional variant"],
        31: ["Table 3: GreatWall variants and security levels", "GreatWall-128", "Level 1"],
        54: ["bounds collisions among programmed points across signature queries",
             "Theorem 2 (Reduction of EUF-CMA security"],
        56: ["Algorithm 20: Preimage-finding adversary", "if programming would overwrite an existing distinct entry"],
        57: ["Remark 2 (Concrete parameters)", "The concrete security claim therefore follows from this explicit bound"],
        58: ["additive compressed-oracle term of order", "Theorem 3 (EUF-CMA security of GreatWall in the QROM)"],
        59: ["Remark 3 (Concrete parameters)", "The concrete security claim therefore follows from this explicit bound"],
    }
    for pno, needles in required.items():
        txt = re.sub(r"\s+", " ", page_text(pno))
        for needle in needles:
            if needle not in txt:
                print(f"NOT CONFIRMED {ID}: '{needle}' not found on physical p. {pno}")
                sys.exit(1)
    print("spec: verified physical pp. 15, 27, 30, 31, 54, 56, 57, 58, 59 "
          "(Alg. 2, H3, s.3.4 scope, Table 3, Def. 2(2), Thm. 2/Alg. 20, Rem. 2, Def. 3, Thm. 3, Rem. 3)")


def check_arithmetic() -> int:
    ok = True
    print()
    print("q_S^2 / 2^lambda (signing-only summand of eps_sim in Def. 2(2) and Def. 3(2), q_H = 0):")
    for variant, lam, n, lvl, cl, qu in VARIANTS:
        e64 = 2 * QS_PER_KEY - lam
        e80 = 2 * QS_EVAL - lam
        harmful80 = 2 * QS_EVAL - (lam + 129)
        qh_limit = lam - QS_EVAL
        qrom_comp = 2 * qu - lam
        vac64 = e64 >= 0
        vac80 = e80 >= 0
        print(f"  {variant:<13} lambda={lam:<3} n={n:<3} Table3=L{lvl} ({cl}c/{qu}q): "
              f"at q_S=2^64: 2^{e64:<+4d}  at q_S=2^80: 2^{e80:<+4d}  reaches 1 at q_S=2^{lam // 2} | "
              f"harmful (r,iv) collision at 2^80: 2^{harmful80:+d} | "
              f"q_S*q_H/2^lam<1 at 2^80 iff q_H<2^{qh_limit} | q_H^2/2^lam at 2^{qu}: 2^{qrom_comp:+d}")
        if lam == 128:
            if not (vac64 and vac80 and e64 == 0 and e80 == 32):
                print(f"NOT CONFIRMED {ID}: unexpected 128-bit exponents ({e64}, {e80})")
                ok = False
        else:
            if vac64 or vac80:
                print(f"NOT CONFIRMED {ID}: control {variant} unexpectedly vacuous ({e64}, {e80})")
                ok = False

    p_repeat_64 = 1.0 - math.exp(-0.5)
    print(f"\nGreatWall-128s/f stateless-simulator distinguisher (repeated message, lambda=128):")
    print(f"  q_S = 2^64: rho repeat probability = 1 - exp(-1/2) = {p_repeat_64:.6f} (identical real signature)")
    print(f"  q_S = 2^80: expected rho repeats ~ 2^31 (probability 1 - exp(-2^31))")
    print(f"  stateful simulator caching (m, rho) removes q_S^2/2^lambda; remaining (r, iv_vole) collision <= 2^-97 at q_S=2^80")
    if ok:
        print(f"PROOF GAP {ID} CONFIRMED: GreatWall-128s/f eps_sim summand q_S^2/2^lambda is 2^0=1 at q_S=2^64 "
              f"and 2^32 at q_S=2^80 (controls 192/256/512 stay at 2^-32, 2^-96, 2^-352)")
        return 0
    return 1


def main() -> int:
    check_sources()
    check_spec()
    return check_arithmetic()


if __name__ == "__main__":
    raise SystemExit(main())
