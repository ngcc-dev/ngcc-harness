#!/bin/sh
# kem-32-6: the optimized QCTM decoder accepts syndromes of weight w-1 and
# returns the publicly computable key SHAKE256(0x01 || {0..w-1} || C); with
# decapsulation queries on C* + H_j this recovers any challenge session key.
#
# Checks the cited source lines, then builds kem-32/reproduce_opt_decode_fallback.c
# against the unmodified Optimized QCTM128 tree and, as control, the Reference
# QCTM128 tree (gcc -O3 -fcommon as in the reference Makefile; the optimized
# tree ships no Makefile). All KEM calls go through KEM_AlgorithmInstance.c with
# the official api/drng.c. Default (about 1-2 minutes):
#   - optimized QCTM128: fixed low-weight queries, the candidate's own
#     QCTM_LOCATE_BERL=1 fail-closed switch as control, and the attack on
#     one encapsulation: query C*+H_j for all n columns j; if that misses
#     support positions, query C*+H_a+H_j (a already found) for the rest;
#   - reference QCTM128: the same fixed queries (decapsulation takes ~2 s).
# NGCC_LONG=1 adds the attack on optimized QCTM256 and QCTM512 (first pass
# stops after w hits): about 15-25 minutes, mostly QCTM512 key generation
# (4-10 minutes) and its 38,000 queries (about 15 ms each).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-32-6
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
drv=$here/reproduce_opt_decode_fallback.c
[ -f "$drv" ] || bad "driver $drv missing"
[ -f api/drng.c ] && [ -f api/drng.h ] || bad 'api/drng.c missing'

opt=kem-32/Implementations/Optimized_Implementation
ref=kem-32/Implementations/Reference_Implementation
for s in 128 256 512; do
    d=$opt/QCTM$s
    grep -Fq 'd = roots_berl(sigma, roots);' "$d/decode.c" &&
    grep -Fq 'if (weight < 0 && getenv("QCTM_LOCATE_BERL") != NULL) {' "$d/decode.c" &&
    grep -Fq 'poly_eval_safe(eval_sigma, w_cur, gamma->L + j);' "$d/decode.c" &&
    grep -Fq 'if (weight >= target) {' "$d/decode.c" &&
    grep -Fq 'if (weight == target) {' "$d/decode.c" &&
    grep -Fq 'i = poly_ee_aux(aux1[e], aux2[e], sigma, aux3[e], 0);' "$d/roots.c" &&
    grep -Fq 'gcd2 = sigma;' "$d/roots.c" &&
    grep -Fq 'if (i != ERROR_WEIGHT) {' "$d/kem.c" &&
    grep -Fq 'status = hash_session_key(ss, b, e, ct);' "$d/kem.c" || bad "QCTM$s optimized source differs from the archive"
done
echo 'source: optimized goppa_decode runs roots_berl on w_cur in place, falls back to a Chien scan of the same w_cur, and accepts the "too many roots" exit when weight == w; decrypt_nied checks only the weight'

scratch=$(mktemp -d) || exit 2
case "$scratch" in /tmp/*) ;; *) echo 'unexpected temporary path' >&2; exit 2 ;; esac
trap 'rm -rf "$scratch"' EXIT HUP INT TERM

printf '#include <openssl/evp.h>\nint main(void){return EVP_shake256()==0;}\n' > "$scratch/t.c"
gcc "$scratch/t.c" -lcrypto -o "$scratch/t" 2>/dev/null || { echo "SKIP $id: OpenSSL 3 libcrypto headers unavailable"; exit 77; }

FLAGS='-O3 -fcommon -w -DAPI_PKC_KAT_DRNG_BRIDGE'
build() {  # tree set out
    T=$1/QCTM$2
    if [ "$1" = "$opt" ]; then
        src="$T/kem.c $T/m2e.c $T/seeded_keygen.c $T/goppa.c $T/poly.c $T/gf.c $T/keccak.c $T/decode.c $T/roots.c $T/permutation.c $T/rng.c $T/CryptHash_AlgorithmInstance.c $T/KEM_AlgorithmInstance.c"
        [ "$2" = 128 ] && src="$src $T/libkeccak.a.headers/SimpleFIPS202.c"
    else
        src="$T/keccak.c $T/kem.c $T/m2e.c $T/permutation.c $T/gf.c $T/poly.c $T/goppa.c $T/seeded_keygen.c $T/qctm$2_kem_api.c $T/decode.c $T/roots.c $T/rng.c $T/KEM_AlgorithmInstance.c"
    fi
    gcc $FLAGS -I"$T" -Iapi "$drv" $src api/drng.c -lcrypto -o "$3"
}
build "$opt" 128 "$scratch/opt128" & p1=$!
build "$ref" 128 "$scratch/ref128" & p2=$!
wait $p1 || bad 'optimized QCTM128 failed to build'
wait $p2 || bad 'reference QCTM128 failed to build'

"$scratch/opt128" attack 6 1 1 1 > "$scratch/opt128.out" 2>&1 & p1=$!
"$scratch/ref128" oracle 2 0 0 0 > "$scratch/ref128.out" 2>&1 & p2=$!
wait $p1; wait $p2
echo '== optimized QCTM128'; cat "$scratch/opt128.out"
echo '== reference QCTM128 (control)'; cat "$scratch/ref128.out"

o=$scratch/opt128.out; r=$scratch/ref128.out
grep -q 'round trip: ok' "$o" && grep -q 'CONTROL honest syndrome of a known weight-w e: H' "$o" || bad 'optimized honest controls failed'
grep -q 'round trip: ok' "$r" && grep -q 'CONTROL honest syndrome of a known weight-w e: H' "$r" || bad 'reference honest controls failed'
grep -q 'j not in supp (6 columns): RRRRRR' "$o" || bad 'optimized out-of-support queries not rejected'
grep -q 'CONTROL QCTM_LOCATE_BERL=1: weight-(w-1) syndrome: R; C+H_j, j in supp(e): RRRRRR' "$o" || bad 'QCTM_LOCATE_BERL=1 control did not fail closed'
grep -q 'QUERY weight-(w-1) syndrome H_0+...+H_{w-2}: R' "$r" &&
grep -q 'j in supp(e)  (2 columns): RR' "$r" && grep -q 'j not in supp (2 columns): RR' "$r" || bad 'reference control did not reject'
check_target() {  # file set w
    line=$(grep '^TARGET 0:' "$1") || bad "QCTM$2 attack did not run"
    case "$line" in
        *'(beyond w: 0)'*'other=0;'*'(equal to C*: 0) H*e_rec==C*: 1 recovered K == encapsulated K*: 1'*) ;;
        *) bad "optimized QCTM$2 attack: $line" ;;
    esac
    q=$(echo "$line" | sed -n 's/.*total queries=\([0-9]*\) .*/\1/p')
    h=$(echo "$line" | sed -n 's/.*public-value answers=\([0-9]*\) .*/\1/p')
    echo "ATTACK $id QCTM$2 CONFIRMED: $q decapsulation queries on C*+H_j (none equal to C*; $h of w=$3 support positions found in the first pass) recover e*, which re-encodes to C*, and H(1,e*,C*) equals the encapsulated key"
}
check_target "$o" 128 142
echo "CONTROL $id: reference QCTM128 and the optimized decoder with QCTM_LOCATE_BERL=1 return the implicit-rejection key for the same low-weight queries"

[ "${NGCC_LONG:-0}" = 1 ] || exit 0
build "$opt" 256 "$scratch/opt256" & p1=$!
build "$opt" 512 "$scratch/opt512" & p2=$!
wait $p1 || bad 'optimized QCTM256 failed to build'
wait $p2 || bad 'optimized QCTM512 failed to build'
"$scratch/opt256" attack 6 0 1 0 > "$scratch/opt256.out" 2>&1 & p1=$!
"$scratch/opt512" attack 6 0 1 0 > "$scratch/opt512.out" 2>&1 & p2=$!
wait $p1; wait $p2
echo '== optimized QCTM256'; cat "$scratch/opt256.out"
echo '== optimized QCTM512'; cat "$scratch/opt512.out"
check_target "$scratch/opt256.out" 256 256
check_target "$scratch/opt512.out" 512 503
