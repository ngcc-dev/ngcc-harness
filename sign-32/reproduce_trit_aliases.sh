#!/bin/sh
# sign-32 UVW: F3 vectors are stored as two bit planes (r0, r1) with 0 = (0,0), 1 = (1,0), 2 = (1,1).
# deserialize_sn and deserialize_pk copy the words unchecked (SIG_AlgorithmInstance.c:68-79, 94-106);
# vf3_get_element returns r0 + r1 (fq_arithmetic/vf3.c:110-115) and vf3_hamming_weight counts r0 | r1 masked
# to the length (vf3.h). The unused code (0,1) therefore reads as 1 and padding bits are ignored, so swapping
# the two planes of e, setting its padding bits, or doing the same to every row of R leaves the verdict of
# uvw_verify unchanged. sig_verify discards that verdict and returns 0 (sign-32-1), so uvw_verify is
# wrapped at link time only to record it.
# Default (about 40 s): UVW-128 and UVW-256, reference (-O2) and optimized (-O3 -march=native) trees, each
# with a public key and signature constructed to satisfy the verification equation (R has no trapdoor, so
# each row is random except one coordinate solved for the target syndrome). NGCC_LONG=1 adds UVW-512 in
# both trees (about 2 minutes, 400 MB each) and an honest UVW-128 key and signature from sig_keygen and
# sig_sign in both trees (about 3 minutes). Controls: changed message, one trit of e changed, R negated.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-32-5
I=sign-32/Implementations
CC=${CC:-gcc}
LONG=${NGCC_LONG:-0}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }

for fam in Reference Optimized; do
  for s in 128 256 512; do
    d=$I/${fam}_Implementation/UVW-$s
    grep -qF 'memcpy(sn->e->r0, buf + pos, e_bytes);' "$d/SIG_AlgorithmInstance.c" &&
    grep -qF 'memcpy(sn->e->r1, buf + pos, e_bytes);' "$d/SIG_AlgorithmInstance.c" &&
    grep -qF 'memcpy(pk->r->rows[i].r1, buf + pos, row_bytes);' "$d/SIG_AlgorithmInstance.c" &&
    grep -qF 'return ((x->r0[i] >> t) & 1) + ((x->r1[i] >> t) & 1);' "$d/fq_arithmetic/vf3.c" &&
    grep -qF 'weight += popcount((e->r0[i] | e->r1[i]) & mask);' "$d/fq_arithmetic/vf3.h" ||
      fail "$d differs from the archive"
  done
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
drv=$here/reproduce_trit_aliases.c
build() {  # $1 = family, $2 = set
  d=$I/${1}_Implementation/UVW-$2
  if [ "$1" = Reference ]; then F="-DUSE_API_PKC -O2"; else F="-DUSE_API_PKC -O3 -march=native -mtune=native"; fi
  # shellcheck disable=SC2086
  "$CC" $F -w -I"$d" -I"$d/fq_arithmetic" -o "$tmp/$1-$2" "$drv" "$d/SIG_AlgorithmInstance.c" "$d/uvw.c" "$d/gauss.c" \
      "$d/auxfunc.c" "$d/drng.c" "$d/fq_arithmetic/vf3.c" "$d/fq_arithmetic/mf3.c" "$d/fq_arithmetic/dp.c" -lm -Wl,--wrap=uvw_verify
}
SETS="128 256"; [ "$LONG" = 1 ] && SETS="128 256 512"
for s in $SETS; do build Reference "$s" & build Optimized "$s" & wait; done
for s in $SETS; do for f in Reference Optimized; do [ -x "$tmp/$f-$s" ] || fail "build of $f UVW-$s failed"; done; done

level() { case $1 in 128) echo 1;; 256) echo 2;; 512) echo 3;; esac; }
for s in $SETS; do
  for f in Reference Optimized; do ( "$tmp/$f-$s" built "$(level "$s")" 2>/dev/null > "$tmp/out-$f-$s" ) & done
  wait
done
if [ "$LONG" = 1 ]; then
  for f in Reference Optimized; do ( "$tmp/$f-128" keygen 2>/dev/null > "$tmp/out-$f-128-keygen" ) & done
  wait
fi

# expected uvw_verify decisions, in the driver's order
want='1 0 1 0 1 0 1 0 0'
rc=0
for o in "$tmp"/out-*; do
  name=$(basename "$o" | sed 's/^out-//')
  sed "s/^R /  $name: /" "$o"
  got=$(grep '^R ' "$o" | grep -v '^R params' | sed -n 's/.*uvw_verify=\([0-9-]*\).*/\1/p' | tr '\n' ' ' | sed 's/ $//')
  pad=$(sed -n 's/.*padding_bits_per_plane=\([0-9]*\).*/\1/p' "$o")
  distinct=1
  grep -q 'e planes swapped (every 1 coded (0,1)) *bytes-differ=1' "$o" || distinct=0
  grep -q 'pk: R rows planes swapped, padding set *bytes-differ=1' "$o" || distinct=0
  [ "${pad:-0}" = 0 ] || grep -q 'e padding bits set *bytes-differ=1' "$o" || distinct=0
  if [ "${pad:-0}" = 0 ]; then padtxt="no padding bits at this set"; else padtxt="the signature with its $pad padding bits per plane set"; fi
  if [ "$got" = "$want" ] && [ "$distinct" = 1 ]; then
    echo "ATTACK $ID $name CONFIRMED: uvw_verify accepts the byte-distinct signature with its planes swapped, $padtxt, and the public key with every row's planes swapped and padding set; changed-message, changed-trit and negated-key controls are rejected"
  else
    echo "NOT CONFIRMED $ID: $name decisions '$got', expected '$want'"; rc=1
  fi
done
exit $rc
