#!/bin/sh
# kem-20-7: the reference MAMBA-Frost trees expand the public matrix A with
# tiny-AES (common/aes/aes_c.c), which keeps the block being encrypted in the
# file-scope pointer `static state_t* state;`. Two threads expanding A at once
# run their rounds on each other's blocks, so both use a wrong A.
#
# Checks the cited lines in all ten reference trees, then builds MAMBA-Frost-128
# and MAMBA-Frost-512 (reference) with their Makefile flags (hard-coded; the
# harness has no Makefiles) and the ICCS DRBG serialised. Each set: one process
# whose single thread decapsulates two honest ciphertexts one after another
# (control, must be all correct), then two processes in which two threads
# decapsulate their own honest ciphertexts at once (must give wrong keys).
# Default: two sets, 10 rounds, about 50 s. NGCC_LONG=1: all ten sets, and
# concurrent kem_enc and kem_keygen as well (about 14 minutes).
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-20-7
CC=${CC:-gcc}
R=kem-20/Implementations/Reference_Implementation
sets="128 512"; modes=dec; n=10
if [ "${NGCC_LONG:-0}" = 1 ]; then sets='128 192 256 384 512 CC-128 CC-192 CC-256 CC-384 CC-512'; modes='dec enc keygen'; fi
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

CF='-std=c99 -Wpedantic -Wall -Wextra -O2'
for s in 128 192 256 384 512 CC-128 CC-192 CC-256 CC-384 CC-512; do
  d=$R/MAMBA-Frost-$s
  grep -Fqx 'static state_t* state;' "$d/common/aes/aes_c.c" &&
  [ "$(grep -Fxc '  state = (state_t*)output;' "$d/common/aes/aes_c.c")" = 2 ] &&
  grep -Fq '(*state)[i][j] ^= RoundKey[round * Nb * 4 + i * Nb + j];' "$d/common/aes/aes_c.c" ||
    bad "aes_c.c differs in MAMBA-Frost-$s"
  [ ! -f "$d/Makefile" ] || { grep -Fqx "CFLAGS ?= $CF" "$d/Makefile" &&
    grep -q '^CPPFLAGS := .*-D_REFERENCE_ -D_AES128_FOR_A_' "$d/Makefile" &&
    grep -Fq '$(ROOT)/common/aes/aes_c.c' "$d/Makefile"; } ||
    bad "MAMBA-Frost-$s Makefile differs from the hard-coded flags"
done
echo "source: all ten reference trees keep the AES state pointer in a file-scope variable (common/aes/aes_c.c:23)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
build() { # <set> <outdir>
  s=$1; o=$2; d=$R/MAMBA-Frost-$s; l=${s#CC-}
  case $s in CC-*) core=$d/Frost-CC/src/frostcc$l.c; util=$d/Frost-CC/src/util.c;;
             *) core=$d/Frost/src/frost$l.c; util=$d/Frost/src/util.c;; esac
  mkdir -p "$o"; k=0
  for f in "$core" "$util" "$d/common/sha3/fips202.c" "$d/common/aes/aes_c.c" "$d/KEM_AlgorithmInstance.c" \
           "$d/randombytes_adapter.c" "$d/auxfunc.c"; do
    $CC -I"$d" -DNIX -D_AMD64_ -D_REFERENCE_ -D_AES128_FOR_A_ -DFROST_USE_E8_CODE $(
      [ "$l" = 512 ] && echo -DFROST_U16_STREAMING_MATMUL) $CF -w -c "$f" -o "$o/o$k.o" || return 1
    k=$((k + 1))
  done
  $CC -I"$d" $CF -w -Dget_random_number=iccs_get_random_number -c "$d/drng.c" -o "$o/drng.o" &&
  $CC -O2 -std=gnu99 -w -I"$d" -DHDR='"KEM_AlgorithmInstance.h"' -pthread -c "$here/reproduce_concurrent_aes.c" -o "$o/w.o" &&
  $CC -pthread -o "$o/w" "$o"/*.o -lm
}
fail=0 summary=""
for s in $sets; do
  d=$R/MAMBA-Frost-$s
  if [ "${s#CC-}" = 512 ]; then
    grep -q '^CPPFLAGS := .*-DFROST_U16_STREAMING_MATMUL' "$d/Makefile" 2>/dev/null || [ ! -f "$d/Makefile" ] ||
      bad "MAMBA-Frost-$s Makefile no longer selects the streaming product"
  fi
  build "$s" "$tmp/$s" || bad "MAMBA-Frost-$s build failed"
  for m in $modes; do
    set -- $("$tmp/$s/w" $m $n 1 serial)
    echo "MAMBA-Frost-$s $m, one thread (control): $7 wrong of $8 results, killed processes: $5, nonzero exits: $6"
    [ "$1" = R ] && [ "$3" = 1 ] && [ "$7" = 0 ] && [ "$8" -gt 0 ] || bad "MAMBA-Frost-$s $m control failed"
    set -- $("$tmp/$s/w" $m $n 2 threads)
    echo "MAMBA-Frost-$s $m, two threads at once: $7 wrong of $8 results, killed processes: $5${9:+ ($9)}, nonzero exits: $6"
    [ "$1" = R ] && { [ "$7" -gt 0 ] || [ "$5" -gt 0 ]; } || { fail=1; continue; }
    summary="$summary; $s $m $7/$8 wrong"
  done
done
[ $fail = 0 ] || bad "some concurrent run gave no wrong result; rerun"
echo "ATTACK $ID CONFIRMED: concurrent honest calls returned wrong results${summary}; one-thread controls were all correct"
exit 0
