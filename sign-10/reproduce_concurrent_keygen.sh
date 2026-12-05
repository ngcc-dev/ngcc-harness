#!/bin/sh
# sign-10-6: concurrent Facto-DSA key generations share the static randomness
# pool and can return one key pair to two callers.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-10-6
CC=${CC:-gcc}
TRIALS=${TRIALS:-300}
[ "${NGCC_LONG:-0}" = 1 ] && TRIALS=1500
T="sign-10/Implementations and Test_Vectors/Implementations"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

# The cited source lines must still match (all nine trees declare the pool).
for d in "$T"/*/Facto-DSA-*; do
  f="$d/SIG_AlgorithmInstance.c"
  grep -Eq '^static unsigned char rnd_pool\[(4096|512)\];$' "$f" &&
  grep -Fxq 'static size_t rnd_pool_pos = sizeof(rnd_pool);' "$f" &&
  [ "$(grep -Fxc '    rnd_pool_pos = sizeof(rnd_pool);' "$f")" = 2 ] ||
    { echo "NOT CONFIRMED $ID: source changed in $f"; exit 1; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
build() { # <level> <outdir> <SIG_AlgorithmInstance.c>
  D="$T/Reference_Implementation/Facto-DSA-$1"; mkdir -p "$2"
  # Makefile flags: -std=c99 -O2 -Wall -Wextra -Wpedantic
  $CC -std=c99 -O2 -I"$D" -c "$3" -o "$2/sig.o" &&
  $CC -std=c99 -O2 -I"$D" -c "$D/auxfunc.c" -o "$2/aux.o" &&
  $CC -std=c99 -O2 -I"$D" -Dget_random_number=iccs_get_random_number -c "$D/drng.c" -o "$2/drng.o" &&
  $CC -std=c99 -O2 -I"$D" -pthread -c "$here/reproduce_concurrent_keygen.c" -o "$2/w.o" &&
  $CC -pthread -o "$2/w" "$2/sig.o" "$2/aux.o" "$2/drng.o" "$2/w.o"
}
lvl=128
D="$T/Reference_Implementation/Facto-DSA-$lvl"
build $lvl "$tmp/orig" "$D/SIG_AlgorithmInstance.c" || { echo "NOT CONFIRMED $ID: build failed"; exit 1; }
# Control copy: the same source with a per-thread pool.
sed -e 's/^static unsigned char rnd_pool\[4096\];$/static __thread unsigned char rnd_pool[4096];/' \
    -e 's/^static size_t rnd_pool_pos = sizeof(rnd_pool);$/static __thread size_t rnd_pool_pos = sizeof(rnd_pool);/' \
    "$D/SIG_AlgorithmInstance.c" > "$tmp/sig_tls.c"
[ "$(grep -c '__thread' "$tmp/sig_tls.c")" = 2 ] || { echo "NOT CONFIRMED $ID: control patch failed"; exit 1; }
build $lvl "$tmp/tls" "$tmp/sig_tls.c" || { echo "NOT CONFIRMED $ID: control build failed"; exit 1; }

# Run K copies at once so that the 4-thread trials oversubscribe the CPUs, as in a
# busy multi-threaded server; sum the result fields of the copies.
ncpu=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)
K=$(( ncpu / 2 + 1 ))
par() { # <binary> <mode> <trials per copy>
  i=0; while [ $i -lt $K ]; do "$1" "$2" "$3" > "$tmp/out.$i" & i=$((i + 1)); done; wait
  awk '{for (k = 2; k <= 9; k++) if (k == 6 || k == 7) { if ($k > s[k]) s[k] = $k } else s[k] += $k}
       END {printf "R"; for (k = 2; k <= 9; k++) printf " %d", s[k]; print ""}' "$tmp"/out.*
}
per=$(( (TRIALS + K - 1) / K ))
set -- $(par "$tmp/orig/w" seq $(( per / 3 + 1 ))); echo "sequential control:  $2 pairs, $3 identical, $4 sharing over half the sk words, $5 cross-key acceptances, at most $6/$7 equal sk words"
si=$3 sh=$4 sc=$5 sbad=$(( $8 + $9 ))
set -- $(par "$tmp/tls/w" race "$per"); echo "per-thread pool:     $2 pairs, $3 identical, $4 sharing over half the sk words, $5 cross-key acceptances, at most $6/$7 equal sk words"
ti=$3 th=$4 tc=$5 tbad=$(( $8 + $9 ))
set -- $(par "$tmp/orig/w" race "$per"); echo "submitted code:      $2 pairs, $3 identical, $4 sharing over half the sk words, $5 cross-key acceptances, at most $6/$7 equal sk words, $8 own-key failures, $9 crashes"
op=$2 oi=$3 oh=$4 oc=$5
if [ $(( si + sh + sc + sbad + ti + th + tc + tbad )) -ne 0 ]; then echo "NOT CONFIRMED $ID: a control shared key material"; exit 1; fi
if [ "$oi" -gt 0 ] && [ "$oc" -gt 0 ]; then
  echo "ATTACK $ID Facto-DSA-$lvl CONFIRMED: $oi of $op concurrent key-generation pairs returned one key pair to both callers ($oc cross-key signatures verified); $oh pairs shared over half their secret-key words"
  exit 0
fi
echo "NOT CONFIRMED $ID: no shared key pair in $op concurrent pairs ($oh shared over half the sk words); rerun or set NGCC_LONG=1"
exit 1
