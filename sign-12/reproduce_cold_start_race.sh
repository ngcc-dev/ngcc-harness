#!/bin/sh
# sign-12-7: the Galas reference builds its QuickSilver constant tables on
# first use without a lock; overlapping first calls corrupt them for the life
# of the process, and a raced signer can return a second opening of its
# deterministic VOLE commitment, which gives the secret key.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-12-7
CC=${CC:-cc}
PAR=${PAR:-3}
BUDGET=${BUDGET:-120}            # seconds of signing races before giving up
[ "${NGCC_LONG:-0}" = 1 ] && BUDGET=1800
T="sign-12/Implementations/Reference_Implementation"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

# The cited source lines must still match in all eight reference trees.
n=0
for d in "$T"/Galas-*; do
  grep -Fq 'static qs_const_cache g_caches[5];' "$d/galas/qs_proof_ref.c" &&
  grep -Fq '    if (c->ready) {' "$d/galas/qs_proof_ref.c" &&
  grep -Fq '    c->epow2 = calloc((size_t)n * n * L, sizeof(gf_limb_t));' "$d/galas/qs_proof_ref.c" &&
  grep -Fq '    c->ready = 1;' "$d/galas/qs_proof_ref.c" &&
  grep -Fq 'if (!ready##N) { gf_init(&ctx##N, N); ready##N = 1; }' "$d/galas/bf.c" ||
    { echo "NOT CONFIRMED $ID: source changed in $d"; exit 1; }
  n=$((n + 1))
done
[ "$n" = 8 ] || { echo "NOT CONFIRMED $ID: expected 8 trees, found $n"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
D="$T/Galas-160F"
# Makefile CFLAGS, instance selected as in its per-instance rules
FL="-std=c99 -Wall -Wextra -Wpedantic -O2 -D_POSIX_C_SOURCE=200809L -DGALAS_INSTANCE=GALAS_160F -I$D/galas -I$D/ngcc"
i=0
for f in gf2n owf bf xof bavc vole instances universal_hashing vole_check_ref qs_proof_ref quicksilver qs_gadgets \
         random_oracle sign_helpers challenge qs_constraint qs_full_constraints; do
  $CC $FL -w -Wno-psabi -c "$D/galas/$f.c" -o "$tmp/$f.o" & i=$((i + 1)); [ $((i % 3)) = 0 ] && wait
done
$CC $FL -w -c "$D/ngcc/auxfunc.c" -o "$tmp/auxfunc.o" &
$CC $FL -w -c "$D/ngcc/drng.c" -o "$tmp/drng.o" &
wait
$CC $FL -w -pthread -c "$here/reproduce_cold_start_race.c" -o "$tmp/w.o" &&
$CC -pthread -Wl,--wrap=get_random_number -o "$tmp/w" "$tmp"/*.o -lm || { echo "NOT CONFIRMED $ID: build failed"; exit 1; }

# V <trials> <both accepted> <some rejected> <still rejected afterwards> <wrong message accepted> <crashed>
set -- $("$tmp/w" verify 20 "$PAR" serial)
echo "Galas-160F verification, first calls one after the other: $4/$2 processes rejected an honest signature, $6 accepted a wrong message"
c=$(( $4 + $6 + $7 ))
set -- $("$tmp/w" verify 60 "$PAR")
echo "Galas-160F verification, first calls concurrent:          $4/$2 processes rejected an honest signature, $5 of them still rejected afterwards; $6 accepted a wrong message"
vrej=$4 vper=$5
# S <trials> <both as expected> <some rc != 0> <still failing afterwards> <rc = 0 but different> <crashed>
#   <differing signatures> <keys recovered> <keys equal to sk> <forgeries accepted>
set -- $("$tmp/w" sign 20 "$PAR" serial)
echo "Galas-160F signing, first calls one after the other: $3/$2 processes returned the deterministic signatures"
[ "$3" = "$2" ] || c=$((c + 1))
[ "$c" = 0 ] || { echo "NOT CONFIRMED $ID: a single-thread control failed"; exit 1; }
start=$(date +%s) tot=0 err=0 per=0 dev=0 key=0
while [ $(( $(date +%s) - start )) -lt "$BUDGET" ] && [ "$key" = 0 ]; do
  set -- $("$tmp/w" sign 60 "$PAR")
  tot=$((tot + $2)) err=$((err + $4)) per=$((per + $5)) dev=$((dev + $6))
  [ "$9" -gt 0 ] && [ "${10}" -gt 0 ] && [ "${11}" -gt 0 ] && key=1
done
echo "Galas-160F signing, first calls concurrent: $tot processes, $err with a failed sign call ($per still failing afterwards), $dev returned rc = 0 with a different signature; key recovered from such a signature and the deterministic one: $key"
if [ "$key" = 1 ]; then
  echo "ATTACK $ID Galas-160F CONFIRMED: concurrent first signing calls returned a second opening of the deterministic VOLE commitment; with the deterministic signature it gave the secret key, which signed a new message under pk ($vrej/60 raced verifier processes rejected honest signatures, $vper permanently)"
  exit 0
fi
if [ "$vper" -gt 0 ] && [ "${NGCC_LONG:-0}" != 1 ]; then
  echo "ATTACK $ID Galas-160F CONFIRMED: concurrent first calls corrupted the shared tables for the life of the process ($vper/60 raced verifier processes rejected honest signatures permanently, $per signing processes kept failing)"
  echo "NOTE $ID: no rc = 0 differing signature appeared within ${BUDGET}s; NGCC_LONG=1 searches up to 30 minutes and requires the key recovery"
  exit 0
elif [ "$vper" -gt 0 ]; then
  echo "NOT CONFIRMED $ID: no rc = 0 differing signature within ${BUDGET}s (raced verifiers failed permanently in $vper/60 processes)"
else
  echo "NOT CONFIRMED $ID: no concurrent failure observed"
fi
exit 1
