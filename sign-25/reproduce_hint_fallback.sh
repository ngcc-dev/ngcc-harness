#!/bin/sh
# sign-25-9: the 2^a torsion-basis hint has no working fallback.
#   Source (all 16 trees): the hint search returns index 0 when no index below 128 works
#   (find_nA_x_coord, find_nqr_factor); signing and key generation store it unchecked; the
#   decoder returns 0 for index 0 without writing the basis, and the verifiers ignore the status.
#   Specification: Algorithm 2.1 sets h <- 0 for h >= 128 and Algorithm 2.2 decodes h = 0 with its
#   direct formula, which yields the 2-torsion point (0,0) (physical p. 17).
#   Rates: for each of the eight primes, the number of usable indices below 128 and the fallback
#   probability per basis; the hint indices of honest Level1-eff signatures are tabulated against
#   the one-half-per-index model.
#   Runtime: Level1-eff, uncompressed and compressed, built with the submitted -O2 -DNDEBUG and
#   reproduce_hint_fallback.c.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-25-9
for t in gcc python3; do command -v $t >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }; done
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
impl=sign-25/Implementations
n=0
for d in "$impl"/Reference_Implementation/SQISign2Dsquare-* "$impl"/Optimized_Implementation/SQISign2Dsquare-*; do
    for pat in 'uint8_t hint = n < 128 ? n : 0;' 'hint = n <= 128 ? n - 1 : 0;' 'return (hint << 1) | hint_A;' \
               'if (!hint_P) {'; do
        grep -qF "$pat" "$d/basis.c" || bad "$d/basis.c lacks: $pat"
    done
    tr -d '\r' <"$d/basis.c" | sed -n '/^ec_curve_to_basis_2f_from_hint(/,/^}/p' | grep -A1 -F 'if (!hint_P) {' |
        grep -qF 'return 0;' || bad "$d: from_hint does not return 0 at index 0"
    for pat in '	ec_curve_to_basis_2f_from_hint(&B_diag_can, &sig->E_diag, TORSION_PLUS_EVEN_POWER, sig->hint_diag);' \
               '	ec_curve_to_basis_2f_from_hint(&B_pk_can, &E_pk_hint, TORSION_PLUS_EVEN_POWER, pk->hint_pk);' \
               'ec_curve_to_basis_2f_from_hint(&Bchall_can, &E_chall, TORSION_PLUS_EVEN_POWER, sig->hint_chall);' \
               '	ec_curve_to_basis_2f_from_hint(&Baux_can, &E_aux, TORSION_PLUS_EVEN_POWER, sig->hint_aux);' \
               'sig->hint_aux = ec_curve_to_basis_2f_to_hint(&Baux_can, &E_aux, TORSION_PLUS_EVEN_POWER);' \
               'sig->hint_chall = ec_curve_to_basis_2f_to_hint(&Bchall_can, &E_chall, TORSION_PLUS_EVEN_POWER);' \
               'sig->hint_diag = ec_curve_to_basis_2f_to_hint(&B_diag_can, &sig->E_diag, TORSION_PLUS_EVEN_POWER);'; do
        grep -qF -- "$pat" "$d/sqisign/sign.c" || bad "$d/sqisign/sign.c lacks: $pat"
    done
    grep -qF 'pk->hint_pk = ec_curve_to_basis_2f_to_hint(&B_can_two, &(pk->curve), TORSION_PLUS_EVEN_POWER);' \
        "$d/sqisign/keygen.c" || bad "$d/sqisign/keygen.c changed"
    n=$((n + 1))
done
[ "$n" -eq 16 ] || bad "expected 16 instance directories, found $n"
echo "source: 16/16 trees encode a failed search as index 0, store it unchecked, and decode index 0 as 'return 0' with the basis unwritten; the four verifier calls ignore the status"

if command -v pdftotext >/dev/null 2>&1 && [ -f sign-25/sign-25-spec.pdf ]; then
    t=$(pdftotext -f 17 -l 17 sign-25/sign-25-spec.pdf -) || bad "pdftotext failed"
    for pat in 'Algorithm 2.1 TorsionBasisToHint2' 'Algorithm 2.2 TorsionBasisFromHint2' 'if h ≥ 128 then'; do
        echo "$t" | grep -qF "$pat" || bad "spec p. 17 lacks: $pat"
    done
    echo "spec: physical p. 17, Algorithm 2.1 lines 18-19 set h <- 0 when h >= 128; Algorithm 2.2 has no fallback and decodes every h with x_P <- -A/(1 + i*h) or h*A"
else
    echo "spec: pdftotext or sign-25-spec.pdf not available, specification check skipped"
fi

python3 -I -B -c '
import math, re, sys
from pathlib import Path
rows = []
for d in sorted(Path("sign-25/Implementations/Reference_Implementation").glob("SQISign2Dsquare-*")):
    fp = next((d / "ec_arithmetic").glob("fp_p*.c"))
    p = int(re.search(r"m = 0x([0-9a-f]+)", fp.read_text()).group(1), 16)
    u = sum(pow(1 + b * b, (p - 1) // 2, p) == p - 1 for b in range(1, 128))
    print(f"  {d.name[16:]:11s} log2 p = {math.log2(p):7.2f}: "
          f"{u:3d} usable indices below 128; fallback per square-A basis about 2^-{u}; "
          f"expected per key at 2^64 signatures: {2 ** (64 - 1 - u) * 2:.3g} (uncompressed, two hints), "
          f"{2 ** (64 - 1 - u):.3g} (compressed, one hint)")
' || bad "rate computation failed"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
printf '#include <gmp.h>\nint main(void){mpz_t x; mpz_init(x); mpz_clear(x); return 0;}\n' >"$tmp/g.c"
gcc -o "$tmp/g" "$tmp/g.c" -lgmp 2>/dev/null || { echo "SKIP $ID: GMP unavailable"; exit 77; }
d=$impl/Reference_Implementation/SQISign2Dsquare-Level1-eff
src='algebra.c auxfunc.c basis.c biextension.c dim2.c dim2id2iso.c dim4.c drng.c ec.c finit.c fp.c fp2.c hd.c id2iso.c ideal.c intbig.c integers.c isog_chains.c klptx.c lattice.c lll.c matkermod.c mp.c pack.c printer.c theta_isogenies.c theta_structure.c tools.c xeval.c xisog.c ec_arithmetic/endomorphism_action.c ec_arithmetic/gf_constants.c ec_arithmetic/quaternion_data.c ec_arithmetic/torsion_constants.c sqisign/keygen.c sqisign/sign.c sqisign/SIG_AlgorithmInstance.c ec_arithmetic/fp_p255.c'
nsig=${NGCC_HINT_SIGS:-24}; [ "${NGCC_LONG:-0}" = 1 ] && nsig=200
for c in 0 1; do
    (cd "$d" && gcc -std=gnu99 -O2 -DNDEBUG -DCOMPRESSED=$c -w -Isqisign -I. -Iec_arithmetic/include \
        -o "$tmp/h$c" "$here/reproduce_hint_fallback.c" $src -lgmp) >"$tmp/cc$c" 2>&1 ||
        { tail -20 "$tmp/cc$c"; bad "Level1-eff COMPRESSED=$c build failed"; }
    "$tmp/h$c" "$nsig" >"$tmp/out$c" 2>&1; rc=$?
    grep -v '^HINT ' "$tmp/out$c" | sed 's/^/  Level1-eff /'
    [ $rc -eq 0 ] || bad "Level1-eff COMPRESSED=$c: unexpected driver result (rc=$rc)"
done
cat "$tmp/out0" "$tmp/out1" | sed -n 's/^HINT //p' | python3 -I -B -c '
import re, sys
from pathlib import Path
fp = Path("sign-25/Implementations/Reference_Implementation/SQISign2Dsquare-Level1-eff/ec_arithmetic/fp_p255.c")
p = int(re.search(r"m = 0x([0-9a-f]+)", fp.read_text()).group(1), 16)
usable = [b for b in range(1, 128) if pow(1 + b * b, (p - 1) // 2, p) == p - 1]
hs = [int(x) for x in sys.stdin.read().split()]
sq = [h >> 1 for h in hs if h & 1]; ns = [h >> 1 for h in hs if not h & 1]
ranks = [usable.index(b) + 1 for b in sq if b in usable]
cnt = {r: ranks.count(r) for r in sorted(set(ranks))}
print(f"  Level1-eff hints of {len(hs)} honest 2^a bases: {len(sq)} with A a square, all {len(ranks)} at usable indices "
      f"(rank among usable indices: {cnt}); {len(ns)} with A a non-square, multipliers {sorted(set(ns))}")
sys.exit(0 if len(ranks) == len(sq) and 0 not in sq + ns else 1)
' || bad "hint statistics inconsistent with the source"
echo "ATTACK $ID Level1-eff CONFIRMED: a basis whose search needs an index of 128 or more is encoded as index 0, which the decoder does not decode (it returns 0, leaving the basis unwritten, and verification rejects); the specification decodes it as the 2-torsion point (0,0)"
