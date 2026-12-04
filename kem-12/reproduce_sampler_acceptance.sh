#!/bin/sh
# kem-12-4: the CTL code compiles out the embedding test of Algorithm 7
# (step 6), which rejects the keys its sampler draws, and fixes alpha at
# values other than Table 1's.
#
# 1. Source: in all six trees, poly_small_mkantrag_fg draws the joint squared
#    magnitude |phi_i(f)|^2 + |phi_i(g)|^2 uniformly in [r^2, R^2] and splits
#    it by an angle, CTL_ENFORCE_EMBED_CHECK is 0, and keygen_solve_alpha
#    returns 1.18 for n = 512 and 1.23 otherwise (Table 1: 1.17, 1.23, 1.40).
# 2. Each reference set is built as shipped, and key generation must succeed
#    (control). It is then built with -DCTL_ENFORCE_EMBED_CHECK=1 from a copy
#    of keygen.c that counts the sampled pairs reaching the test and stops
#    after 2000; none may pass. The test is the code's own, with its n/6
#    rounding slack.
# Needs gcc, GMP and libquadmath. Takes about 10 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-12-4
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $id: python3 unavailable"; exit 77; }
base='kem-12/Implementations and Test_Vectors'
sets='CTL-257-512:257_512 CTL-769-1024:769_1024 CTL-3329-2048:3329_2048'

for tree in Reference Optimized; do
    for sp in $sets; do
        s=${sp%:*}
        k="$base/KEM-CTL-x86-${tree}_Implementation/crypto_kem/Implementations/$s/keygen.c"
        [ -f "$k" ] || bad "$k not found"
        grep -q '^#define CTL_ENFORCE_EMBED_CHECK   0$' "$k" || bad "$tree $s: CTL_ENFORCE_EMBED_CHECK is not 0"
        grep -Fq 'z = sqrt(qlow + (qhigh - qlow) * r[u]);' "$k" || bad "$tree $s: joint magnitude draw changed"
        grep -Fq 'af = z * cos((pi * 0.5) * r[u + hn]);' "$k" || bad "$tree $s: angle split changed"
        grep -Fq 'alpha_out = (logn <= 9) ? 1.18 : 1.23;' "$k" || bad "$tree $s: alpha selection changed"
    done
done
echo 'source: all six trees draw the joint squared magnitude in [r^2, R^2], compile out the step 6 test (CTL_ENFORCE_EMBED_CHECK 0) and fix alpha at 1.18 (n = 512) or 1.23'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
driver="$here/reproduce_sampler_acceptance.c"
srcs='codec.c fft.c fnr.c kem257.c kem769.c kem3329.c ntru_utils.c ng_fxp.c ng_mp31.c ng_ntru.c ng_poly.c ng_zint31.c sha3.c modqp.c prng.c auxfunc.c drng.c ntru_solver.c KEM_AlgorithmInstance.c'
for sp in $sets; do
    s=${sp%:*}; api=${sp#*:}
    d="$base/KEM-CTL-x86-Reference_Implementation/crypto_kem/Implementations/$s"
    python3 -I - "$d/keygen.c" "$scratch/keygen-$s.c" <<'EOF' || bad "$s: could not instrument keygen.c"
import sys
from pathlib import Path
t = Path(sys.argv[1]).read_text()
old = ("#if CTL_ENFORCE_EMBED_CHECK\n\t\tif (!check_embed_norm_range_i8(f, g, q, logn, alpha)) {\n"
       "\t\t\tcontinue;\n\t\t}\n#endif\n")
new = ("#if CTL_ENFORCE_EMBED_CHECK\n\t\tngcc_tried ++;\n\t\tif (!check_embed_norm_range_i8(f, g, q, logn, alpha)) {\n"
       "\t\t\tif (ngcc_tried >= 2000) {\n\t\t\t\tprintf(\"step6 tried=%lu passed=0\\n\", ngcc_tried);\n\t\t\t\texit(0);\n\t\t\t}\n"
       "\t\t\tcontinue;\n\t\t}\n\t\tprintf(\"step6 tried=%lu passed=1\\n\", ngcc_tried);\n\t\texit(0);\n#endif\n")
head = "static int\npoly_small_mkantrag_fg("
if t.count(old) != 1 or t.count(head) != 1:
    sys.exit(1)
t = t.replace(old, new).replace(head, "#include <stdlib.h>\nstatic unsigned long ngcc_tried;\n" + head)
Path(sys.argv[2]).write_text(t)
EOF
    (cd "$d" && gcc -O2 -std=c99 -w -DNTRUGEN_PREFIX=ctlng -I. -o "$scratch/plain-$s" \
            "$driver" keygen.c "api_$api.c" $srcs -lgmp -lquadmath -lm &&
        gcc -O2 -std=c99 -w -DNTRUGEN_PREFIX=ctlng -DCTL_ENFORCE_EMBED_CHECK=1 -I. -o "$scratch/step6-$s" \
            "$driver" "$scratch/keygen-$s.c" "api_$api.c" $srcs -lgmp -lquadmath -lm) >"$scratch/cc-$s" 2>&1 &
done
wait
for sp in $sets; do
    s=${sp%:*}
    [ -x "$scratch/plain-$s" ] && [ -x "$scratch/step6-$s" ] || { cat "$scratch/cc-$s"; bad "$s: build failed (GMP and libquadmath are needed)"; }
    out=$(timeout 60 "$scratch/plain-$s") || bad "$s: shipped key generation did not complete"
    case $out in keygen=0\ *) ;; *) bad "$s: shipped key generation failed: $out" ;; esac
    out=$(timeout 300 "$scratch/step6-$s") || bad "$s: instrumented build did not finish"
    [ "$out" = 'step6 tried=2000 passed=0' ] || bad "$s: step 6 result '$out'"
    echo "ATTACK $id $s CONFIRMED: shipped key generation succeeds; with the step 6 test compiled in, 0 of 2000 sampled pairs pass"
done
exit 0
