#!/bin/sh
# kex-08-7: NIIKE keeps the square-root Velu kernel-point workspace in
# file-scope globals (ec/bundle_kps.c), so two concurrent shared-secret
# derivations overwrite each other's sizes and trees and free the same heap
# polynomials.
#
# Checks the cited lines in the reference and optimized trees, then builds
# NIIKE-lv128 (reference) with the CMake flags (no optimisation level, C99,
# -DRADIX_64; hard-coded, as the harness has no CMake files). Two key pairs are
# generated in separate processes; derivations draw no randomness. Control: each
# derivation runs alone, single-threaded, in its own process, and the two must
# give one shared secret. Meanwhile race processes make both derivations at
# once in two 8 MiB threads of one process and must die or disagree. Each NIIKE
# operation takes about 30 s at this optimisation level, so the default run
# (2 race processes) takes 1-2 minutes. NGCC_LONG=1: 6 race processes.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kex-08-7
CC=${CC:-gcc}
RACES=2
[ "${NGCC_LONG:-0}" = 1 ] && RACES=6
T="kex-08/Implementations and Test_Vectors/Implementations"
R="$T/Reference_Implementation"
L=NIIKE-lv128
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

for d in "$R" "$T/Optimized_Implementation"; do
  f="$d/ec/bundle_kps.c"
  grep -Fq 'int bundlesI, bundlesJ, bundlesK;' "$f" &&
  grep -Fq 'bundlepoly bundleptree_hI[(1 << (ceil_log_sI_max+2)) - 1],' "$f" &&
  grep -Fq 'bundlesI = sizeI[i];' "$f" &&
  grep -Fq 'bundleclear_tree(bundleptree_hI, 0, sizeI[i]);' "$f" ||
    bad "source changed in $f"
done
[ ! -f "$R/CMakeLists.txt" ] || grep -Fq 'add_definitions(-DRADIX_64)' "$R/CMakeLists.txt" ||
  bad "CMakeLists.txt differs from the hard-coded flags"
echo "source: reference and optimized trees keep the KPS sizes and trees in file-scope globals (ec/bundle_kps.c)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
# CMake flags: CMAKE_C_STANDARD 99, no build type, -DRADIX_64, -Wno-error=...
cc1() { # <output> <source> [extra]
  o=$1; s=$2; shift 2
  "$CC" -std=gnu99 -DRADIX_64 -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types \
    -I"$R/$L/ngccapi/include" -I"$R/common/include" -I"$R/gf/include" -I"$R/$L/precomp/include" \
    -I"$R/$L/ec/include" -I"$R/ec/include" -I"$R/$L/protocols/include" -I"$R/protocols/include" \
    "$@" -c "$s" -o "$o"
}
n=0
for f in common/drng.c gf/bundle_fp2.c ec/bundle_ec.c ec/bundle_kps.c ec/bundle_xisog.c ec/bundle_xeval.c \
         ec/bundle_poly-mul.c ec/bundle_poly-redc.c ec/ec.c protocols/bundleprotocols.c \
         ngccapi/KEX_AlgorithmInstance.c $L/precomp/torsion_constants.c $L/precomp/protocol_constants.c \
         $L/precomp/bundleprotocol_constants.c $L/gf/fp.c $L/gf/fp2.c $L/ec/bundle_dac.c \
         $L/protocols/bundleprotocols_internal.c; do
  cc1 "$tmp/o$n.o" "$R/$f" || bad "build failed ($f)"
  n=$((n + 1))
done
cc1 "$tmp/w.o" "$here/reproduce_concurrent_kps.c" -pthread || bad "witness build failed"
"$CC" -pthread -o "$tmp/w" "$tmp"/*.o || bad "link failed"

"$tmp/w" keygen 0 "$tmp/k0" & "$tmp/w" keygen 1 "$tmp/k1" & wait
[ -s "$tmp/k0" ] && [ -s "$tmp/k1" ] || bad "key generation failed"
"$tmp/w" derive "$tmp/k0" "$tmp/k1" "$tmp/ss01" > /dev/null 2>&1 &
"$tmp/w" derive "$tmp/k1" "$tmp/k0" "$tmp/ss10" > /dev/null 2>&1 &
i=0
while [ $i -lt $RACES ]; do
  ( "$tmp/w" race "$tmp/k0" "$tmp/k1" > "$tmp/race.$i.out" 2>&1; echo $? > "$tmp/race.$i.rc" ) &
  i=$((i + 1))
done
wait
[ -s "$tmp/ss01" ] && cmp -s "$tmp/ss01" "$tmp/ss10" || bad "the single-thread control derivations did not agree"
echo "control (each derivation alone in its own process): the two shared secrets agree"
died=0 differ=0 msgs=""
i=0
while [ $i -lt $RACES ]; do
  rc=$(cat "$tmp/race.$i.rc")
  if [ "$rc" -ge 128 ]; then died=$((died + 1)); msgs="$msgs; $(grep -v '^agree$\|^differ$' "$tmp/race.$i.out" | head -1) (signal $((rc - 128)))"
  elif [ "$rc" = 10 ]; then differ=$((differ + 1)); fi
  i=$((i + 1))
done
echo "two threads at once: $died of $RACES processes died, $differ returned different shared secrets${msgs}"
[ $((died + differ)) -gt 0 ] ||
  bad "no concurrent derivation failed in $RACES processes; rerun or set NGCC_LONG=1"
echo "ATTACK $ID $L CONFIRMED: $died of $RACES processes making two concurrent kex_derive_ss_a calls died and $differ disagreed; the single-thread controls agreed"
exit 0
