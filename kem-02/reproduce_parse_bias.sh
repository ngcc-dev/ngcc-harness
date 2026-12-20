#!/bin/sh
# Amoeba: Parse (backend/cpapke.c:114) shifts the third XOF byte of each triple left by 8 instead of 4,
# so the second 12-bit candidate x2 has bits 4-7 clear. Only 224 residues pass x2 < q = 3457, and
# a-hat = Parse(XOF(rho)) gives each of them probability 2/3681 and every other residue 1/3681,
# instead of the uniform a <- R_q of Definition 2.1 and Theorem 3.1 (spec physical pp. 10, 19).
#  1. Source: the line is in all ten Reference/Optimized cpapke.c files, which are byte-identical.
#  2. Runtime: expands public seeds with the unmodified Parse at all five sets and compares the
#     coefficient histogram with the predicted law and with the uniform law.
#  3. Exact per-coefficient and per-matrix divergence from uniform (python3, standard library).
# Builds in a temporary directory; about 10 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-02
CC=${CC:-gcc}
SEEDS=${NGCC_SEEDS:-2000}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 not found"; exit 77; }
I=kem-02/Implementations
line='x2 = (arr[j + 1] >> 4) + ((uint16_t)arr[j + 2] << 8);'
ref=$I/Reference_Implementation/Amoeba-576/src/backend/cpapke.c
grep -qF "$line" "$ref" || { echo "NOT CONFIRMED $ID: x2 line not found in $ref"; exit 1; }
for t in Reference_Implementation Optimized_Implementation; do
  for s in 576 864 1152 1728 2304; do
    cmp -s "$ref" "$I/$t/Amoeba-$s/src/backend/cpapke.c" || { echo "NOT CONFIRMED $ID: $t/Amoeba-$s cpapke.c differs"; exit 1; }
  done
done
echo "CONFIRMED $ID source: Parse sets x2 = (arr[j+1] >> 4) + (arr[j+2] << 8) in all ten byte-identical cpapke.c files"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
CFLAGS="-O2 -std=gnu11 -fno-strict-aliasing -fwrapv -D_GNU_SOURCE -w"
fail=0
for p in 576:128 864:192 1152:256 1728:384 2304:512; do
  s=${p%%:*}; L=${p##*:}; S=$I/Reference_Implementation/Amoeba-$s/src
  # shellcheck disable=SC2086
  $CC $CFLAGS -DSECURITY_LEVEL=$L -I"$S" -I"$S/symmetric" -I"$S/backend" -I"$S/api" -Wl,--wrap=pseudoXOF \
      -o "$tmp/p$s" "$here/reproduce_parse_bias.c" "$S/backend/hamming.c" kem-02/patches/common/ntt_2s3t.c \
      "$S/backend/poly.c" "$S/backend/zetas.c" "$S/backend/randombytes.c" "$S/symmetric/auxfunc.c" \
      "$S/symmetric/drng.c" -lm > "$tmp/b$s.log" 2>&1 || { echo "NOT CONFIRMED $ID: build of Amoeba-$s failed"; sed -n 1,10p "$tmp/b$s.log"; exit 1; }
done
for s in 576 864 1152 1728 2304; do "$tmp/p$s" "$SEEDS" "Amoeba-$s" > "$tmp/o$s" & done
wait
cat "$tmp"/o576 "$tmp"/o864 "$tmp"/o1152 "$tmp"/o1728 "$tmp"/o2304 > "$tmp/all"
python3 -B - "$tmp/all" <<'PY' || fail=1
import math, sys
q, sS = 3457, 224
pS, pN = 2 / 3681, 1 / 3681
ok = True
for line in open(sys.argv[1]):
    f = line.split()
    if f[0] != "R" or "=" not in f[2]:
        print("NOT CONFIRMED kem-02:", line.strip()); ok = False; continue
    d = dict(x.split("=") for x in f[2:])
    n, S, xof = int(d["n"]), int(d["S"]), int(d["xof"])
    frac, want, unif = S / n, sS * pS, sS / q
    sd = math.sqrt(want * (1 - want) / n)
    # 3456 degrees of freedom: chi2 near 3456 fits the predicted law
    fits = abs(frac - want) < 5 * sd and int(d["sizeS"]) == sS and float(d["chi2"]) < 3456 + 6 * math.sqrt(2 * 3456)
    print(f"  {f[1]}: {n} coefficients from {d['seeds']} seeds, {xof} XOF calls; share of the 224 residues "
          f"{100 * frac:.3f}% (predicted {100 * want:.3f}%, uniform {100 * unif:.3f}%); per-residue counts "
          f"{d['minS']}-{d['maxS']} inside, {d['minN']}-{d['maxN']} outside; chi2 {float(d['chi2']):.0f} vs the "
          f"predicted law, {float(d['chi2u']):.0f} vs uniform (3456 d.o.f.)")
    if fits and float(d["chi2u"]) > 10 * 3456:
        print(f"CONFIRMED kem-02 {f[1]}: a-hat coefficients follow the biased law, not the uniform one")
    else:
        print(f"NOT CONFIRMED kem-02 {f[1]}: histogram does not match the predicted bias"); ok = False
# exact divergence of one coefficient from uniform
tv = 0.5 * (sS * abs(pS - 1 / q) + (q - sS) * abs(pN - 1 / q))
H = -(sS * pS * math.log2(pS) + (q - sS) * pN * math.log2(pN))
R2 = q * (sS * pS ** 2 + (q - sS) * pN ** 2)
print(f"  per coefficient: statistical distance {tv:.4f}; Shannon entropy {H:.4f} of {math.log2(q):.4f} bits; "
      f"min-entropy {-math.log2(pS):.4f} bits; Renyi divergence R2 {R2:.5f}")
print(f"  accepted candidates per three XOF bytes: {(q + sS) / 4096:.4f} (with a 4-bit shift: {2 * q / 4096:.4f})")
for s, k in ((576, 2), (864, 3), (1152, 4), (1728, 6), (2304, 8)):
    N = 288 * k
    print(f"  Amoeba-{s}: {N} coefficients; Shannon entropy {N * (math.log2(q) - H):.1f} bits below uniform; "
          f"log2 R2 of the whole a-hat {N * math.log2(R2):.1f}")
sys.exit(0 if ok else 1)
PY
[ $fail = 0 ] && echo "CONFIRMED $ID: Parse output is not uniform over Z_q at all five sets; the bias is independent of the XOF"
exit $fail
