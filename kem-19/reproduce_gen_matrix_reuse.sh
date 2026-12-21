#!/bin/sh
# Lore (kem-19): gen_matrix_ntt exhausts NBLOCKS=5 (840 B < 2*LORE_N) in 100% of matrix
# entries, overwrites only buf[0..167], and passes buf[0..839] to rej_uniform_t, reusing
# 360/512 bytes (L1-L3) or 624/768 bytes (L4) that already generated q_poly.
#  1. Source audit across all 24 submitted trees (Reference, AVX, NEON x SM3/SHAKE x L1..L4).
#  2. Runtime verification across all 16 x86-runnable trees (Reference SM3/SHAKE L1..L4,
#     AVX SM3 L1..L4 with AVX2 SM3, AVX SHAKE L1..L4 with 4-way AVX2 SHAKE), verifying:
#     - 100% match with stale-buffer reuse, 0% match with independent fresh-XOF t_poly,
#     - bit-exact agreement between Reference and AVX builds of each backend,
#     - measured (q_poly, t_poly) correlation matching exact analytical law (~75.2% delta==0,
#       0 occurrences of delta==2 at T=4, 100% deterministic delta==0 for q in {127,128,129}),
#     - single-matrix distinguisher B1 breaking Theorem 4.3's Game G1->G2 PRG step.
#  3. Exact information-theoretic mutual information & entropy loss computation (Python).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-19-11
CC=${CC:-gcc}
TRIALS=${NGCC_TRIALS:-100}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 not found"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2"; exit 77; }

BASE="kem-19/Implementations and Test_Vectors/Implementations"

# 1. Source audit across all 24 trees
count24=0
for tree in \
  "Reference_Implementation/Lore-SM3" \
  "Reference_Implementation/Lore-SHAKE" \
  "Optimized_Implementation/AVX/Lore-SM3-AVX" \
  "Optimized_Implementation/AVX/Lore-SHAKE-AVX" \
  "Optimized_Implementation/NEON/Lore-SM3-NEON" \
  "Optimized_Implementation/NEON/Lore-SHAKE-NEON"; do
  for lvl in 1 2 3 4; do
    f="$BASE/$tree/Lore-L$lvl/polyvec.c"
    [ -f "$f" ] || { echo "NOT CONFIRMED $ID: missing $f"; exit 1; }
    grep -qF 'const unsigned int NBLOCKS = 5;' "$f" || {
      echo "NOT CONFIRMED $ID: NBLOCKS=5 missing in $f"; exit 1;
    }
    grep -qF 'rej_uniform_t(' "$f" || {
      echo "NOT CONFIRMED $ID: rej_uniform_t missing in $f"; exit 1;
    }
    if [ "$tree" = "Optimized_Implementation/AVX/Lore-SHAKE-AVX" ]; then
      grep -qF 'const unsigned int INITIAL_BLOCKS = 5;' "$f" || {
        echo "NOT CONFIRMED $ID: INITIAL_BLOCKS=5 missing in $f"; exit 1;
      }
      grep -qF 'buf4[lane] + SHAKE128_RATE,' "$f" || {
        echo "NOT CONFIRMED $ID: AVX2 wrap-around reuse missing in $f"; exit 1;
      }
    fi
    count24=$((count24 + 1))
  done
done
echo "CONFIRMED $ID source: all $count24/24 trees (Reference, AVX, NEON x SM3/SHAKE x L1..L4) contain the NBLOCKS=5 stale-buffer reuse"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
: > "$tmp/results.out"

build_and_run() {
  label="$1"
  dir="$2"
  lvl="$3"
  backend="$4"
  extra="$5"

  set -- \
    "$dir/polyvec.c" "$dir/poly.c" "$dir/ntt.c" "$dir/reduce.c" "$dir/toomcook.c" \
    "$dir/sampler.c" "$dir/bch_codec.c" "$dir/drng.c"
  if [ "$backend" = "SM3" ]; then
    set -- "$@" "$dir/symmetric-sm3.c" "$dir/sm3_xof.c" "$dir/sm3.c" "$dir/auxfunc.c"
    [ -f "$dir/simd/sm3_avx2.c" ] && set -- "$@" "$dir/simd/sm3_avx2.c"
  else
    set -- "$@" "$dir/symmetric-shake.c" "$dir/fips202.c"
    [ -f "$dir/simd/shake_avx2.c" ] && set -- "$@" "$dir/simd/shake_avx2.c"
  fi
  [ -f "$dir/simd/poly_mul_ntt_avx2.c" ] && set -- "$@" "$dir/simd/poly_mul_ntt_avx2.c"

  out="$tmp/bin_$label"
  # shellcheck disable=SC2086
  $CC -O2 $extra -w -DLORE_LEVEL="$lvl" -DLORE_USE_API_PKC_DRNG -DIMPL_LABEL="\"$label\"" \
      -I"$dir" -I"$dir/simd" -Iapi \
      "$here/reproduce_gen_matrix_reuse.c" "$@" -o "$out" >"$tmp/b_$label.log" 2>&1 || {
    echo "NOT CONFIRMED $ID: build failed for $label"; cat "$tmp/b_$label.log"; exit 1;
  }
  "$out" "$TRIALS" > "$tmp/o_$label" || {
    echo "NOT CONFIRMED $ID: run failed for $label"; cat "$tmp/o_$label"; exit 1;
  }
}

# Build and run all 16 x86 trees (parallelize per level group for speed)
for lvl in 1 2 3 4; do
  build_and_run "REF-SM3-L$lvl"   "$BASE/Reference_Implementation/Lore-SM3/Lore-L$lvl"              "$lvl" SM3   "" &
  build_and_run "REF-SHAKE-L$lvl" "$BASE/Reference_Implementation/Lore-SHAKE/Lore-L$lvl"            "$lvl" SHAKE "" &
  build_and_run "AVX-SM3-L$lvl"   "$BASE/Optimized_Implementation/AVX/Lore-SM3-AVX/Lore-L$lvl"      "$lvl" SM3   "-DLORE_USE_AVX2 -DLORE_USE_AVX2_SM3 -mavx2" &
  build_and_run "AVX-SHAKE-L$lvl" "$BASE/Optimized_Implementation/AVX/Lore-SHAKE-AVX/Lore-L$lvl"    "$lvl" SHAKE "-DLORE_USE_AVX2_SHAKE -mavx2" &
  wait || exit 1
done

for family in REF-SM3 AVX-SM3 REF-SHAKE AVX-SHAKE; do
  for lvl in 1 2 3 4; do
    [ -f "$tmp/o_${family}-L${lvl}" ] || { echo "NOT CONFIRMED $ID: missing output for ${family}-L${lvl}"; exit 1; }
    cat "$tmp/o_${family}-L${lvl}" >> "$tmp/results.out"
  done
done
cat "$tmp/results.out"

# 3. Verify all runtime assertions + exact information-theoretic analysis
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp/results.out" <<'PY' || exit 1
import math, sys
from collections import Counter, defaultdict

rows = {}
for line in open(sys.argv[1]):
    parts = line.split()
    if not parts or parts[0] != "TREE":
        continue
    name = parts[1]
    d = dict(kv.split("=") for kv in parts[2:])
    rows[name] = d

assert len(rows) == 16, f"expected 16 trees, got {len(rows)}"

# Verify Ref vs AVX byte-exact agreement per backend & level
for backend in ("SM3", "SHAKE"):
    for lvl in (1, 2, 3, 4):
        r = rows[f"REF-{backend}-L{lvl}"]
        a = rows[f"AVX-{backend}-L{lvl}"]
        assert r["DIGEST20"] == a["DIGEST20"], f"REF vs AVX mismatch on {backend}-L{lvl}"

# Verify every tree's measurements
for name, d in rows.items():
    trials = int(d["TRIALS"])
    T = int(d["T"])
    N = int(d["N"])
    pairs = int(d["PAIRS"])
    d0, d1, d2, d3 = int(d["CAND_D0"]), int(d["CAND_D1"]), int(d["CAND_D2"]), int(d["CAND_D3"])
    fd0, fd2 = int(d["FRESH_D0"]), int(d["FRESH_D2"])
    dhit, dtot = int(d["DET_HIT"]), int(d["DET_TOT"])
    dc, df = int(d["DIST_CAND"]), int(d["DIST_FRESH"])

    assert int(d["Q_EQ"]) == trials
    assert int(d["T_FRESH"]) == 0
    assert int(d["T_STALE"]) == trials
    assert int(d["Q_BLKS_MIN"]) == (7 if N == 512 else 10)
    assert dhit == dtot and dtot > 0, f"{name}: deterministic q in {{127..129}} failed ({dhit}/{dtot})"
    assert dc == trials and df == 0, f"{name}: distinguisher B1 failed ({dc}/{trials}, fp={df}/{trials})"
    frac0 = d0 / pairs
    assert abs(frac0 - 49279 / 65535) < 0.015, f"{name}: delta0={frac0:.4f}"
    if T == 4:
        assert d2 == 0, f"{name}: expected 0 delta==2 at T=4, got {d2}"
        assert abs(fd2 / pairs - 0.25) < 0.015, f"{name}: fresh delta2={fd2/pairs:.4f}"
    else:
        assert abs(fd0 / pairs - 0.50) < 0.015, f"{name}: fresh delta0={fd0/pairs:.4f}"

print("CONFIRMED kem-19-11 runtime: all 16 x86 trees (Ref+AVX x SM3/SHAKE x L1..L4) match stale reuse 100%, "
      "fresh-XOF 0%, Ref==AVX bit-for-bit, distinguisher B1 advantage=1.000 (0 false positives), "
      "0 occurrences of delta==2 at all T=4 trees, and 100% deterministic delta==0 for q in {127,128,129}")

# Exact exhaustive analysis of barrett_reduce((int16_t)val) paired with rej_uniform_t
def to_i16(x):
    return x - 65536 if x >= 32768 else x

def barrett(a):
    t = to_i16(a)
    t = to_i16((t & 0xFF) - (t >> 8))
    t = to_i16((t & 0xFF) - (t >> 8))
    return t % 257

for T in (2, 4):
    joint = defaultdict(Counter)
    qc = Counter()
    tc = Counter()
    for val in range(65535):
        lo, hi = val & 0xFF, val >> 8
        q = barrett(val)
        pair = (lo & (T - 1), hi & (T - 1))
        joint[q][pair] += 1
        qc[q] += 1
        tc[pair] += 1
    Ntot = 65535
    mi = sum((c / Ntot) * math.log2((c * Ntot) / (qc[q] * tc[p]))
             for q in range(257) for p, c in joint[q].items() if c > 0)
    tv = 0.5 * sum(abs(joint[q][(a, b)] / Ntot - 1.0 / (257 * T * T))
                   for q in range(257) for a in range(T) for b in range(T))
    zeros = sum(1 for q in range(257) for a in range(T) for b in range(T) if joint[q][(a, b)] == 0)
    print(f"EXACT T={T}: zero_cells={zeros}/{257*T*T}, TVD/word={tv:.6f}, MI/word={mi:.6f} bits")
    for lvl, k, w_per_poly in ((1, 1, 180), (2, 2, 180)) if T == 2 else ((3, 3, 180), (4, 3, 312)):
        tot_w = k * k * w_per_poly
        print(f"  Lore-L{lvl}: {w_per_poly} coupled words/poly ({tot_w}/matrix), matrix entropy loss = {tot_w * mi:.2f} bits")
PY
echo "CONFIRMED $ID: gen_matrix_ntt couples q_poly and t_poly across all 24 trees, breaking uniform-A / Theorem 4.3 Game G1->G2"
