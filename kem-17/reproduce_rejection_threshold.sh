#!/bin/sh
# HEP-QC (kem-17): HEP-QC-7 sets UTILS_REJECTION_THRESHOLD = 16952578 = ceil(2^24/PARAM_N)*PARAM_N
# (> 2^24 = 16777216), disabling rejection sampling in vect_generate_random_support1 for keygen.
#  1. Source: verifies all 8 parameters.h (ref & x86_64 x hep-qc-1/3/5/7), identical ref/x86_64
#     PKE_HEP_QC.c, and common/vector.c + common/parsing.c call sites.
#  2. Direct runtime + exhaustive 24-bit audit on unmodified common/vector.c for all four sets
#     (HEP-QC-1, -3, -5 as clean controls; HEP-QC-7 as biased), plus 40,000 weight-261 vectors
#     (10.44M sampled coordinates) through unmodified vect_generate_random_support1.
#  3. Real-XOF keygen divergence check (200 seeds): compares unmodified HEP-QC-7 (x, y) against
#     floor-threshold control (16755455), verifying ~49.2% of key generations diverge.
#  4. Exact statistical divergence (TVD, Shannon entropy, Renyi R_2/R_256/R_inf, §6.3.3 bound).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-17-11
CC=${CC:-gcc}
MC_VECS=${NGCC_MC_VECS:-40000}
REAL_SEEDS=${NGCC_REAL_SEEDS:-200}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 not found"; exit 77; }

IMPL=kem-17/Implementations/Implementations
# 1. Source audit across all 8 trees
cmp -s "$IMPL/ref/PKE_HEP_QC.c" "$IMPL/x86_64/PKE_HEP_QC.c" || {
  echo "NOT CONFIRMED $ID: ref and x86_64 PKE_HEP_QC.c differ"; exit 1;
}
for lvl in 1 3 5 7; do
  cmp -s "$IMPL/ref/hep-qc-$lvl/parameters.h" "$IMPL/x86_64/hep-qc-$lvl/parameters.h" || {
    echo "NOT CONFIRMED $ID: ref and x86_64 hep-qc-$lvl parameters.h differ"; exit 1;
  }
done
grep -qF '#define UTILS_REJECTION_THRESHOLD             16952578' "$IMPL/ref/hep-qc-7/parameters.h" || {
  echo "NOT CONFIRMED $ID: expected 16952578 in hep-qc-7/parameters.h"; exit 1;
}
grep -qF 'if (candidate >= UTILS_REJECTION_THRESHOLD)' "$IMPL/common/vector.c" || {
  echo "NOT CONFIRMED $ID: rejection branch missing in common/vector.c"; exit 1;
}
echo "CONFIRMED $ID source: ref and x86_64 parameters.h are identical; HEP-QC-7 sets UTILS_REJECTION_THRESHOLD=16952578 > 2^24"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# 2. Direct runtime & exhaustive 24-bit audit on unmodified common/vector.c across all 4 sets
: > "$tmp/sets.out"
for lvl in 1 3 5 7; do
  mc=0
  [ "$lvl" -eq 7 ] && mc="$MC_VECS"
  bin="$tmp/audit_$lvl"
  $CC -O2 -std=c99 -DHEP_QC_ARCH_REF=1 \
      -I"$IMPL/common" -I"$IMPL/common/hep-qc-$lvl" -I"$IMPL/ref/hep-qc-$lvl" -I"$IMPL/ref" -Iapi \
      "$here/reproduce_rejection_threshold.c" "$IMPL/common/vector.c" -o "$bin" >"$tmp/log" 2>&1 || {
    echo "NOT CONFIRMED $ID: build failed for hep-qc-$lvl"; cat "$tmp/log"; exit 1;
  }
  "$bin" "HEP-QC-$lvl" "$mc" >> "$tmp/sets.out" || { echo "NOT CONFIRMED $ID: audit failed for hep-qc-$lvl"; exit 1; }
done
cat "$tmp/sets.out"

# 3. Real-XOF keygen divergence test on HEP-QC-7: unmodified vs floor threshold (16755455)
mkdir -p "$tmp/fixed_hdr"
sed 's/16952578/16755455/' "$IMPL/ref/hep-qc-7/parameters.h" > "$tmp/fixed_hdr/parameters.h"
$CC -O2 -std=c99 -DHEP_QC_ARCH_REF=1 -DREAL_XOF_MODE \
    -I"$IMPL/common" -I"$IMPL/common/hep-qc-7" -I"$IMPL/ref/hep-qc-7" -I"$IMPL/ref" -Iapi \
    "$here/reproduce_rejection_threshold.c" "$IMPL/common/vector.c" "$IMPL/common/symmetric.c" api/auxfunc.c \
    -o "$tmp/real_bug" >"$tmp/log" 2>&1 || { echo "NOT CONFIRMED $ID: real-XOF bug build failed"; cat "$tmp/log"; exit 1; }
$CC -O2 -std=c99 -DHEP_QC_ARCH_REF=1 -DREAL_XOF_MODE \
    -I"$tmp/fixed_hdr" -I"$IMPL/common" -I"$IMPL/common/hep-qc-7" -I"$IMPL/ref/hep-qc-7" -I"$IMPL/ref" -Iapi \
    "$here/reproduce_rejection_threshold.c" "$IMPL/common/vector.c" "$IMPL/common/symmetric.c" api/auxfunc.c \
    -o "$tmp/real_fix" >"$tmp/log" 2>&1 || { echo "NOT CONFIRMED $ID: real-XOF fix build failed"; cat "$tmp/log"; exit 1; }

"$tmp/real_bug" "$REAL_SEEDS" > "$tmp/real_bug.out" || exit 1
"$tmp/real_fix" "$REAL_SEEDS" > "$tmp/real_fix.out" || exit 1

# 4. Verify runtime results + exact statistical divergence
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp/sets.out" "$tmp/real_bug.out" "$tmp/real_fix.out" <<'PY' || exit 1
import math, sys
from decimal import Decimal, getcontext
getcontext().prec = 60

rows = {}
for line in open(sys.argv[1]):
    parts = line.split()
    name = parts[1]
    d = dict(kv.split("=") for kv in parts[2:])
    rows[name] = {k: int(v) for k, v in d.items()}

for ctrl in ("HEP-QC-1", "HEP-QC-3", "HEP-QC-5"):
    r = rows[ctrl]
    assert r["THRESH"] == r["FLOOR"] and r["THRESH"] < (1 << 24), f"{ctrl} threshold wrong"
    assert r["DRAWS"] == 4 and r["SUP0"] == 42 and r["SUP1"] == 43, f"{ctrl} did not reject"
    assert r["REJ"] == r["REM"] and r["MIN"] == r["MAX"] and r["HI_COORDS"] == 0, f"{ctrl} biased"
    print(f"CONFIRMED kem-17-11 control {ctrl}: threshold={r['THRESH']} rejects {r['REJ']} values, exact uniform ({r['MIN']} preimages/coord)")

r7 = rows["HEP-QC-7"]
assert r7["N"] == 197123 and r7["OMEGA"] == 261
assert r7["THRESH"] == 16952578 and r7["FLOOR"] == 16755455 and r7["REM"] == 21761
assert r7["DRAWS"] == 2 and r7["SUP0"] == 0 and r7["SUP1"] == 21760
assert r7["REJ"] == 0 and r7["MIN"] == 85 and r7["MAX"] == 86 and r7["HI_COORDS"] == 21761

# Empirical check on MC_VECS weight-261 vectors
n, w, rem, M = 197123, 261, 21761, 1 << 24
tot = r7["MC_TOTAL"]
hits = r7["MC_PREFIX"]
frac = hits / tot
p_unif = rem / n
# Exact expected prefix fraction for without-replacement Wallenius law
dp = [Decimal(0)] * (w + 1)
dp[0] = Decimal(1)
for t in range(w):
    ndp = [Decimal(0)] * (w + 1)
    for k in range(t + 1):
        if dp[k] == 0:
            continue
        wA = Decimal((rem - k) * 86)
        wB = Decimal(((n - rem) - (t - k)) * 85)
        wt = wA + wB
        ndp[k + 1] += dp[k] * wA / wt
        ndp[k] += dp[k] * wB / wt
    dp = ndp

denom = math.comb(n, w)
u = [Decimal(math.comb(rem, k) * math.comb(n - rem, w - k)) / Decimal(denom) for k in range(w + 1)]
p_pred = float(sum(k * dp[k] for k in range(w + 1))) / w
sd = math.sqrt(p_unif * (1 - p_unif) / tot)
z_unif = (frac - p_unif) / sd
z_pred = (frac - p_pred) / sd
assert z_unif > 6.0 and abs(z_pred) < 4.5, f"MC mismatch: z_unif={z_unif:.2f} z_pred={z_pred:.2f}"

# Real-XOF keygen divergence check
bug_lines = open(sys.argv[2]).read().splitlines()
fix_lines = open(sys.argv[3]).read().splitlines()
assert len(bug_lines) == len(fix_lines) and len(bug_lines) > 0
diffs = sum(1 for a, b in zip(bug_lines, fix_lines) if a != b)
exp_div = 1.0 - (1.0 - rem / M) ** (2 * w)
assert diffs > 0.3 * len(bug_lines) and diffs < 0.7 * len(bug_lines), f"unexpected real-XOF diff rate {diffs}/{len(bug_lines)}"

# Exact statistical measures
tv1 = 0.5 * sum(abs(float(dp[k] - u[k])) for k in range(w + 1))
tv2 = 0.5 * sum(abs(float(dp[a] * dp[b] - u[a] * u[b])) for a in range(w + 1) for b in range(w + 1))
kl1 = sum(float(dp[k]) * math.log2(float(dp[k] / u[k])) for k in range(w + 1) if dp[k] > 0)
r2_1 = float(sum(dp[k] ** 2 / u[k] for k in range(w + 1)))
s256 = sum((dp[k] ** 256) / (u[k] ** 255) for k in range(w + 1))
log2_r256_pair = 2.0 * float(s256.ln() / Decimal(2).ln()) / 255.0
log2_rinf_1 = sum(math.log2(86 * (n - t) / (M - 86 * t)) for t in range(w))

print(f"CONFIRMED kem-17-11 HEP-QC-7 empirical ({tot} coords): prefix [0..21760] share {100*frac:.4f}% "
      f"(predicted {100*p_pred:.4f}%, uniform {100*p_unif:.4f}%, z_vs_unif={z_unif:+.2f}, z_vs_pred={z_pred:+.2f})")
print(f"CONFIRMED kem-17 HEP-QC-7 real-XOF keygen divergence: {diffs}/{len(bug_lines)} ({100*diffs/len(bug_lines):.1f}%) "
      f"seeds differ from floor threshold (analytic {100*exp_div:.2f}%)")
print(f"  exact single-vector (w=261): TVD={tv1:.5f}, H_loss={kl1:.6f} bits, R_2={r2_1:.6f}, log2(R_inf)={log2_rinf_1:.4f} bits")
print(f"  exact key pair (x, y):       TVD={tv2:.5f}, H_loss={2*kl1:.6f} bits, R_2={r2_1**2:.6f}, "
      f"log2(R_256)={log2_r256_pair:.4f} bits, R_inf={2**(2*log2_rinf_1):.2f} ({2*log2_rinf_1:.4f} bits)")
PY
echo "CONFIRMED $ID: HEP-QC-7 disables key-generation rejection sampling (UTILS_REJECTION_THRESHOLD=16952578 > 2^24)"
