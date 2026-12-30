#!/usr/bin/env sh
# sign-34-13: source audit plus an external continuous benchmark only.
#
# Theorem 5.2 defines p_Sample,beta as the MINIMUM over trapdoor bases and
# challenges of the actual Sample norm-acceptance probability. A valid fixed
# base/challenge pair would upper-bound that minimum; this script evaluates no
# actual Sample pair and computes neither a lower nor an upper bound on it. The
# chi-square calculation is an external idealized benchmark, not a model stated
# by Table 4 or the specification. It establishes no actual theorem coverage,
# attack, repair, or final-bit-security claim.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -d "$HERE/Implementations" ]; then
    ROOT="$(cd "$HERE/.." && pwd)"
else
    ROOT="$(pwd)"
fi
ID=sign-34-13

command -v python3 >/dev/null 2>&1 || { printf 'SKIP %s: python3 unavailable\n' "$ID"; exit 77; }

python3 -B - "$ROOT" <<'PYEOF'
from decimal import Decimal, getcontext
from pathlib import Path
import re
import sys

getcontext().prec = 80
root = Path(sys.argv[1])
ref = root / "sign-34" / "Implementations" / "Reference_Implementation"
opt = root / "sign-34" / "Implementations" / "Optimized_Implementation" / "SIG-YuanYang_DSA-x86-Performance Optimization Version"
if not ref.is_dir() or not opt.is_dir():
    raise SystemExit("YuanYang.DSA implementation trees not found")

# d: (code sigma, gamma, Table-4 extra exponent, Table-3 sigma, tau, ProfileLoss bound)
expected = {
    512:  (69.76,  2337, 77, 69.768,   1.047, 3.8),
    1024: (92.37,  4317, 73, 92.40825, 1.033, 22.0),
    2048: (118.22, 7641, 66, 128.262,  1.010, 128.0),
}

for d, (sig_code, gamma, t4_exp, sig_tab3, tau, loss_bound) in expected.items():
    for file_rel in ("keygen/security_loss.c", "keygen/constants.h", "yuanyang_params.h"):
        rf = ref / f"yuanyang-{d}" / file_rel
        of = opt / f"yuanyang-{d}" / file_rel
        if rf.read_bytes() != of.read_bytes():
            raise SystemExit(f"Ref vs Opt mismatch in yuanyang-{d}/{file_rel}")
    sl = (ref / f"yuanyang-{d}" / "keygen" / "security_loss.c").read_text(encoding="utf-8")
    ch = (ref / f"yuanyang-{d}" / "keygen" / "constants.h").read_text(encoding="utf-8")
    yp = (ref / f"yuanyang-{d}" / "yuanyang_params.h").read_text(encoding="utf-8")
    assert "c_s = ldexp(1.0, 80) + ldexp(1.0, 77);" in sl
    assert re.search(rf"#define\s+YUANYANG_SL_LOSS_BOUND\s+{re.escape(str(loss_bound))}", sl)
    assert "return loss <= YUANYANG_SL_LOSS_BOUND;" in sl
    assert "YYKG_SIGMA_SIG" in ch and str(sig_code) in ch
    assert "YUANYANG_REJECTION_BOUND" in yp and f"{gamma}u" in yp

print("[1] Source audit: Ref/Opt files match within each parameter set; c_s=2^80+2^77 is common")
print("    security_loss.c uses c_s for the parameter-specific ProfileLoss key filter, not as a signing-attempt cap")

spec_md = root / "sign-34" / "sign-34-spec.md"
if spec_md.is_file():
    md = spec_md.read_text(encoding="utf-8")
    for tok in ("**Algorithm 8**", "minimum, over", "morally Gaussian",
                "we do *not* use the reduction itself to drive the choice "
                "of parameters", "2^{80} + 2^{77}", "2^{80} + 2^{73}",
                "2^{80} + 2^{66}", "128.262", "Final bit security", "515"):
        assert tok in md, f"missing {tok} in sign-34-spec.md"
    print("[2] Specification audit: retries, actual-Sample minimum, qualitative Gaussian wording, non-reduction parameter methodology, and Tables 3-4 located")
else:
    print(f"[2] Specification Markdown not found at {spec_md}; source/benchmark checks only")


def chi2_cdf_even(two_d: int, x_val: float) -> Decimal:
    """Continuous Pr[chi^2_{2d} <= x], evaluated with 80-digit Decimal."""
    d_half = two_d // 2
    half_x = Decimal(str(x_val)) / Decimal(2)
    term = (-half_x).exp()
    upper = term
    for j in range(1, d_half):
        term = term * half_x / Decimal(j)
        upper += term
    return Decimal(1) - upper


print("[3] EXTERNAL continuous iid-Gaussian benchmark only (not specified and not actual Sample):")
qs = Decimal(2) ** 80
for d, (sig_code, gamma, t4_exp, sig_tab3, tau, loss_bound) in expected.items():
    two_d = 2 * d
    p_code = chi2_cdf_even(two_d, (gamma / sig_code) ** 2)
    p_tau = chi2_cdf_even(two_d, two_d * (tau ** 2))
    # A continuity-corrected continuous approximation, NOT a discrete convolution.
    p_corrected = chi2_cdf_even(two_d, (gamma * gamma + 0.5) / (sig_code * sig_code))
    cs_t4 = Decimal(2) ** 80 + Decimal(2) ** t4_exp
    cs_code = Decimal(2) ** 80 + Decimal(2) ** 77
    ratio_t4 = (cs_t4 * p_code) / qs
    ratio_code = (cs_code * p_code) / qs
    print(
        f"    d={d:4d}: p_code={float(p_code):.8f} p_corrected_continuous={float(p_corrected):.8f} "
        f"p_tau={float(p_tau):.8f} | external benchmark with Table4 C_s: "
        f"C_s*p/Q_s={float(ratio_t4):.8f} code c_s*p/Q_s={float(ratio_code):.8f}"
    )
    if d == 512:
        assert ratio_t4 > Decimal("1.10") and ratio_code > Decimal("1.10")
    elif d == 1024:
        assert ratio_t4 < Decimal("0.991") and ratio_code > Decimal("1.10")
    else:
        assert ratio_t4 < Decimal("0.82") and ratio_code < Decimal("0.922")

print(
    "BENCHMARK-ONLY sign-34-13: external continuous-Gaussian C_s*p/Q_s ratios are below 1 "
    "for Table 4 at 1024 and 2048; this is not a specification-stated model and establishes "
    "no actual-Sample pair, p_Sample minimum bound, theorem coverage, attack, repair, "
    "or final-bit-security conclusion"
)
PYEOF
