#!/bin/sh
# kem-08-4: BW-KEM-c128 draws the encryption error e1 from B_6 (eta1) where Fig. 2 draws it from
# B_eta2 = B_5, and the published c128 failure rate assumes B_5.
# 1. checks the cited sampler calls in all six C128 trees and the eta2 calls of the C256/C512 controls;
# 2. builds the unmodified C128 reference with reproduce_e1_distribution.c, which rebuilds each
#    ciphertext's u from the library's own primitives with e1 from poly_getnoise_eta1 (code) and from
#    poly_getnoise_eta2 (Fig. 2); the code choice must match every u byte, Fig. 2 none, v must match both;
# 3. runs reproduce_e1_distribution.py (the specification's failure model, Table 2 controls).
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-08-4
I=kem-08/Implementations
R=$I/Reference_Implementation/BW_KEM_C128
CC=${CC:-cc}

need() { # file, fixed string
  grep -qF -- "$2" "$1" 2>/dev/null || { echo "NOT CONFIRMED $ID: '$2' not found in $1"; exit 1; }
}
E1='    poly_getnoise_eta1(ep.vec+i, coins, nonce++);'
need "$R/indcpa.c" "$E1"
need "$R/params.h" '#define BWKEM128_ETA_S 6'
need "$R/params.h" '#define BWKEM128_ETA_CT 5'
need "$R/params.h" '#define KYBER_ETA1 BWKEM128_ETA_S'
need "$R/params.h" '#define KYBER_ETA2 BWKEM128_ETA_CT'
need "$I/Optimized_Implementation/resource-optimized/BW_KEM_C128_AVX2/indcpa.c" "$E1"
need "$I/Optimized_Implementation/performance-optimized/BW_KEM_C128_AVX2/indcpa.c" \
  'poly_getnoise_eta1_4x(&sp.vec[0], &sp.vec[1], &ep.vec[0], &ep.vec[1], coins, nonce);'
need "$I/Additional_Implementation/ARM-reference/crypto_kem/bw-kem-128/ref/indcpa.c" "$E1"
need "$I/Additional_Implementation/ARM-performance-optimized/crypto_kem/bw-kem-128/m4fspeed/indcpa.c" "$E1"
need "$I/Additional_Implementation/ARM-resource-optimized/crypto_kem/bw-kem-128/m4fstack/indcpa.c" \
  '      poly_getnoise_eta1(&ei, coins, nonce++);'
need "$I/Reference_Implementation/BW_KEM_C256/indcpa.c" '    poly_getnoise_eta2(ep.vec+i, coins, nonce++);'
need "$I/Reference_Implementation/BW_KEM_C512/indcpa.c" '    poly_getnoise_eta2(ep.vec+i, coins, nonce++);'
echo "source: all six C128 trees draw e1 with eta1 (B_6); C256 and C512 reference draw e1 with eta2"

command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler ($CC)"; exit 77; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
src=""
for f in BWcoding cbd indcpa kem ntt poly polyvec randombytes_api reduce symmetric-iccs verify auxfunc; do
  src="$src $R/$f.c"
done
# shellcheck disable=SC2086
"$CC" -O2 -std=c99 -I"$R" -DBWKEM128_INTERNAL_COMPAT -DBWKEM128_USE_ICCS_AUXFUNC \
  -o "$tmp/e1" "$here/reproduce_e1_distribution.c" $src 2>"$tmp/cc.log" \
  || { cat "$tmp/cc.log"; echo "NOT CONFIRMED $ID: build failed"; exit 1; }
"$tmp/e1" "${NGCC_E1_TRIALS:-2000}" >"$tmp/out" || { echo "NOT CONFIRMED $ID: driver failed"; exit 1; }
grep -v '^RESULT' "$tmp/out"
set -- $(sed -n 's/^RESULT //p' "$tmp/out")
[ $# -eq 10 ] || { echo "NOT CONFIRMED $ID: no RESULT line"; exit 1; }
eta1=$1 eta2=$2 total=$3 ucode=$4 vcode=$5 ufig=$6 vfig=$7 dec=$8 mx1=$9 mx2=${10}
if [ "$eta1" -ne 6 ] || [ "$eta2" -ne 5 ] || [ "$mx1" -ne 6 ] || [ "$mx2" -ne 5 ] ||
   [ "$ucode" -ne "$total" ] || [ "$vcode" -ne "$total" ] || [ "$vfig" -ne "$total" ] ||
   [ "$ufig" -ne 0 ] || [ "$dec" -ne "$total" ]; then
  echo "NOT CONFIRMED $ID: ciphertexts do not separate the two e1 hypotheses as expected"; exit 1
fi

py=
for c in "${NGCC_ESTIMATOR_PYTHON:-}" "${NGCC_SAGE_PYTHON:-}" python3; do
    [ -n "$c" ] && "$c" -c "import numpy" >/dev/null 2>&1 && { py=$c; break; }
done
[ -n "$py" ] || { echo "SKIP kem-08-4: no Python with NumPy (set NGCC_ESTIMATOR_PYTHON)"; exit 77; }
PYTHONDONTWRITEBYTECODE=1 "$py" -B "$here/reproduce_e1_distribution.py" >"$tmp/dfr" 2>&1
rc=$?
cat "$tmp/dfr"
[ $rc -eq 77 ] && { echo "SKIP $ID: failure-rate part needs numpy (sampler part confirmed above)"; exit 77; }
[ $rc -eq 0 ] || { echo "NOT CONFIRMED $ID: failure-rate part"; exit 1; }
dfr=$(sed -n 's/^DFR c128: Table 2 method (Chernoff) \([^ ]*\) with e1 ~ B5, \([^ ]*\) with e1 ~ B6.*/\1 -> \2/p' "$tmp/dfr")
echo "ATTACK $ID BW-KEM-c128 CONFIRMED: e1 ~ B_6 in all $total ciphertexts (Fig. 2: B_5 matches 0); Table 2 failure method $dfr"
exit 0
