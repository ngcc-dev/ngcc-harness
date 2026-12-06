#!/bin/sh
# AFS-KEX C128 draws the encryption error e1 from B_6 (eta1) where Fig. 1 draws (e1, e2) from
# B_eta2, and Table 1 gives eta_ct = 5 for C128.
# 1. checks the e1 sampler call in the five C128 trees and the eta2 calls of the C256/C512 controls;
# 2. builds the unmodified C128 reference with reproduce_e1_distribution.c, which observes every
#    BW-PKE encryption made by the KEX passes and rebuilds it with e1 from poly_getnoise_eta1
#    (code) and poly_getnoise_eta2 (Fig. 1): the code's choice must match every u, Fig. 1's none,
#    and v must match both;
# 3. replaces the pass-1 ciphertext by the one a Fig. 1 encapsulator sends for the same m and
#    coins: the unmodified parties must complete no such session, and every control session.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kex-02-9
I="kex-02/Implementations and Test_Vectors/Implementations"
R="$I/Reference_Implementation/AFS_KEX_C128"
O="$I/Optimized_Implementation/AVX2/Implementations"
M=$(ls -d "$I"/Additional_Implementation/ARM_Cortex_M4/*/crypto_kex/afs-kex-128/ref 2>/dev/null | head -n 1)
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
need() { grep -qF -- "$2" "$1" 2>/dev/null || bad "'$2' not found in $1"; }
E1='    poly_getnoise_eta1(ep.vec+i, coins, nonce++);'
need "$R/indcpa.c" "$E1"
need "$R/params.h" '#define BWKEM128_ETA_S 6'
need "$R/params.h" '#define BWKEM128_ETA_CT 5'
need "$R/params.h" '#define KYBER_ETA1 BWKEM128_ETA_S'
need "$R/params.h" '#define KYBER_ETA2 BWKEM128_ETA_CT'
need "$O/Reference_Implementation/AFS_KEX_C128/indcpa.c" "$E1"
need "$O/Optimized_Implementation/resource-optimized/AFS_KEX_C128_AVX2/indcpa.c" '    poly_getnoise_eta1(&ep.vec[i], coins, nonce++);'
need "$O/Optimized_Implementation/performance-optimized/AFS_KEX_C128_AVX2/indcpa.c" \
  'poly_getnoise_eta1_4x(&sp.vec[0], &sp.vec[1], &ep.vec[0], &ep.vec[1], coins, nonce);'
[ -n "$M" ] || bad "ARM C128 tree not found"
need "$M/indcpa.c" "$E1"
need "$I/Reference_Implementation/AFS_KEX_C256/indcpa.c" '    poly_getnoise_eta2(ep.vec+i, coins, nonce++);'
need "$I/Reference_Implementation/AFS_KEX_C512/indcpa.c" '    poly_getnoise_eta2(ep.vec+i, coins, nonce++);'
echo "source: all five C128 trees draw e1 with eta1 (B_6); C256 and C512 reference draw e1 with eta2"

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
(cd "$R" && gcc -std=c99 -O2 -w -I. -DBWKEM128_INTERNAL_COMPAT -DBWKEM_C128_USE_ICCS_AUXFUNC \
    -Wl,--wrap=bwkem128_indcpa_enc -o "$tmp/e1" "$here/reproduce_e1_distribution.c" \
    BWcoding.c cbd.c indcpa.c kem.c ntt.c poly.c polyvec.c randombytes_api.c reduce.c \
    symmetric-iccs.c verify.c auxfunc.c drng.c KEX_AlgorithmInstance.c) >"$tmp/cc.log" 2>&1 \
    || { cat "$tmp/cc.log"; bad "build failed"; }
"$tmp/e1" "${NGCC_E1_SESSIONS:-100}" >"$tmp/out" 2>&1 || bad "driver failed"
grep -v '^RESULT' "$tmp/out"
set -- $(sed -n 's/^RESULT //p' "$tmp/out")
[ $# -eq 12 ] || bad "no RESULT line"
eta1=$1 eta2=$2 mx1=$3 mx2=$4 calls=$5 ucode=$6 vcode=$7 ufig=$8 vfig=$9 sess=${10} okc=${11} okf=${12}
if [ "$eta1" -ne 6 ] || [ "$eta2" -ne 5 ] || [ "$mx1" -ne 6 ] || [ "$mx2" -ne 5 ] || [ "$calls" -eq 0 ] ||
   [ "$ucode" -ne "$calls" ] || [ "$vcode" -ne "$calls" ] || [ "$vfig" -ne "$calls" ] || [ "$ufig" -ne 0 ] ||
   [ "$okc" -ne "$sess" ] || [ "$okf" -ne 0 ]; then
    bad "ciphertexts or sessions do not separate the two e1 hypotheses as expected"
fi
echo "ATTACK $ID AFS_KEX_C128 CONFIRMED: e1 ~ B_6 in all $calls KEX encryptions (Fig. 1's B_5 matches 0); a Fig. 1 pass-1 ciphertext completes 0 of $sess sessions with the submitted code (controls $okc of $sess)"
exit 0
