#!/bin/sh
# kem-41 (ZEN-256, Cortex-M4 package): kem_enc and kem_dec derive (K, rho)
# with a 1024-bit pseudohash (2 * ZEN_SYM_LEN_BYTES + SEED_LEN_BYTES bytes),
# where the reference and the other ZEN-256 trees request 768 bits.
#
# 1. Source: the package's m4/ and ref/ KEM_AlgorithmInstance.c are identical
#    and use the 128-byte length at :101/:112 (Encaps) and :127/:138 (Decaps);
#    the reference uses 96 bytes at :108/:125 and :139/:155.
# 2. Builds outside the tree: reference ZEN_128/256/512 with the Makefile flags
#    and the package's portable ref/ copies (the m4/ code needs Arm assembly)
#    with its speed flags minus the Arm options; a copy of the ZEN-256 package
#    code with the 96-byte length is the control.
# 3. One key from a shared DRNG seed and 50 encapsulations from shared seeds:
#    ZEN-256 keys must be identical and every cross-tree decapsulation must
#    give a different key in both directions, while both self-test; the
#    corrected copy and the package's ZEN-128 and ZEN-512 must agree 50/50.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-41-10
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
I='kem-41/Implementations'
M="$I/Optimized_Implementation/ARM CortexM-4"
m4="$M/ZEN_256/crypto_kem/ZEN-256/m4/KEM_AlgorithmInstance.c"
p4="$M/ZEN_256/crypto_kem/ZEN-256/ref/KEM_AlgorithmInstance.c"
rk="$I/Reference_Implementation/ZEN_256/KEM_AlgorithmInstance.c"
[ -f "$m4" ] && [ -f "$p4" ] && [ -f "$rk" ] || bad 'ZEN-256 sources not found'
driver="$here/reproduce_m4_hm_length.c"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

line() { sed -n "$2p" "$1" | tr -d '\r' | sed 's/^[[:space:]]*//'; }
long='pseudohash((2 * ZEN_SYM_LEN_BYTES + SEED_LEN_BYTES) * 8, buf, (ZEN_INDCPA_MSG_LEN_BYTES + ZEN_SYM_LEN_BYTES) * 8, kr);'
short='pseudohash((ZEN_SYM_LEN_BYTES+SEED_LEN_BYTES)*8, buf, (ZEN_INDCPA_MSG_LEN_BYTES+ZEN_SYM_LEN_BYTES)*8, kr);'
for f in "$m4" "$p4"; do
    for n in 101 127; do [ "$(line "$f" $n)" = 'uint8_t kr[2 * ZEN_SYM_LEN_BYTES + SEED_LEN_BYTES];' ] || bad "$f:$n changed"; done
    for n in 112 138; do [ "$(line "$f" $n)" = "$long" ] || bad "$f:$n changed"; done
done
cmp -s "$m4" "$p4" || bad 'package m4/ and ref/ KEM_AlgorithmInstance.c differ'
for n in 108 139; do [ "$(line "$rk" $n)" = 'uint8_t kr[ZEN_SYM_LEN_BYTES+SEED_LEN_BYTES];' ] || bad "$rk:$n changed"; done
for n in 125 155; do [ "$(line "$rk" $n)" = "$short" ] || bad "$rk:$n changed"; done
grep -q '^#define ZEN_SYM_LEN_BYTES 32' "$M/ZEN_256/crypto_kem/ZEN-256/m4/params.h" &&
    grep -q '^#define SEED_LEN_BYTES 64' "$M/ZEN_256/crypto_kem/ZEN-256/m4/params.h" || bad 'package params changed'
echo 'source: package ZEN-256 m4/ and ref/ request a 1024-bit H_m output (KEM_AlgorithmInstance.c:112,138); the reference requests 768 bits (:125,155)'

# control: the package's ZEN-256 code with the reference length
mkdir -p "$scratch/fix"
tr -d '\r' <"$p4" | sed 's/2 \* ZEN_SYM_LEN_BYTES + SEED_LEN_BYTES/ZEN_SYM_LEN_BYTES + SEED_LEN_BYTES/g' >"$scratch/fix/KEM_AlgorithmInstance.c"
[ "$(grep -c '2 \* ZEN_SYM_LEN_BYTES + SEED_LEN_BYTES' "$scratch/fix/KEM_AlgorithmInstance.c")" = 0 ] &&
    [ "$(grep -c 'pseudohash((ZEN_SYM_LEN_BYTES + SEED_LEN_BYTES) \* 8' "$scratch/fix/KEM_AlgorithmInstance.c")" = 2 ] || bad 'could not build the corrected copy'

rf='-std=c99 -O2 -w -fPIC -shared'
pf='-std=c99 -O3 -w -fPIC -shared'
for p in 128 256 512; do
    r="$I/Reference_Implementation/ZEN_$p"
    k="$M/ZEN_$p/crypto_kem/ZEN-$p/ref"
    (cd "$r" && gcc $rf -I. -DZEN_SHIM -o "$scratch/ref$p.so" auxfunc.c drng.c sample.c ntt.c poly.c symmetric.c pke.c KEM_AlgorithmInstance.c "$driver") \
        >"$scratch/b.log" 2>&1 || { cat "$scratch/b.log"; bad "reference ZEN_$p build failed"; }
    (cd "$k" && gcc $pf -I. -I"../../../common" -DZEN_SHIM -o "$scratch/m4pkg$p.so" sample.c ntt.c poly.c symmetric.c pke.c KEM_AlgorithmInstance.c \
        ../../../common/auxfunc.c ../../../common/drng.c "$driver") >"$scratch/b.log" 2>&1 || { cat "$scratch/b.log"; bad "package ZEN-$p build failed"; }
done
k="$M/ZEN_256/crypto_kem/ZEN-256/ref"
(cd "$k" && gcc $pf -I. -I"../../../common" -DZEN_SHIM -o "$scratch/m4fix256.so" sample.c ntt.c poly.c symmetric.c pke.c "$scratch/fix/KEM_AlgorithmInstance.c" \
    ../../../common/auxfunc.c ../../../common/drng.c "$driver") >"$scratch/b.log" 2>&1 || { cat "$scratch/b.log"; bad 'corrected copy build failed'; }
gcc -O2 -w -o "$scratch/drv" "$driver" -ldl || bad 'driver build failed'

N=50
run() {
    "$scratch/drv" "$scratch/$1.so" "$scratch/$2.so" $N >"$scratch/o" 2>&1 || { cat "$scratch/o"; bad "run $1 $2 failed"; }
    echo "$1 (A) vs $2 (B):"; cat "$scratch/o"
}
run ref256 m4pkg256
grep -q "^RESULT n=$N keys_equal=1 ct_equal=0 ss_equal=0 A_enc_B_dec=0 B_enc_A_dec=0 self_A=$N self_B=$N bad_rc=0\$" "$scratch/o" ||
    bad 'expected identical keys, no cross-tree agreement and full self round trips for ZEN-256'
run ref256 m4fix256
grep -q "^RESULT n=$N keys_equal=1 ct_equal=$N ss_equal=$N A_enc_B_dec=$N B_enc_A_dec=$N self_A=$N self_B=$N bad_rc=0\$" "$scratch/o" ||
    bad 'control: the corrected package copy does not agree with the reference'
for p in 128 512; do
    run ref$p m4pkg$p
    grep -q "^RESULT n=$N keys_equal=1 ct_equal=$N ss_equal=$N A_enc_B_dec=$N B_enc_A_dec=$N self_A=$N self_B=$N bad_rc=0\$" "$scratch/o" ||
        bad "control: package ZEN-$p does not agree with the reference"
done
echo "ATTACK $id ZEN-256 CONFIRMED: Cortex-M4 package and reference generate identical keys, but 0 of $N honest encapsulations decapsulate to the same key in either direction (kem_dec returns 0); the 768-bit copy, ZEN-128 and ZEN-512 agree $N/$N"
exit 0
