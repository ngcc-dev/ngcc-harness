#!/bin/sh
# sign-21-6: ReSolveD-alpha enc() caches the last AES key schedule in static
# storage, so concurrent key generation, signing and verification compute
# with another call's key schedule.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-21-6
NAME=ReSolveD-alpha
CC=${CC:-cc}
N=${N:-6}
T="sign-21/Implementations/Reference_Implementation"
SRCS="bavc.c drng.c enc.c prg.c fields.c instances.c quicksilver.c rsd.c random_oracle.c tccr.c
      universal_hashing.c utils.c voleith_impl.c vole.c auxfunc.c SIG_AlgorithmInstance.c"
KEYGEN=1
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

# The cited source lines must still match in all eight reference trees.
n=0
for f in "$T"/$NAME-*/enc.c; do
  for l in '  static aes_round_keys_t rk_cache;' '  static uint8_t key_cache[64];' \
           '  static unsigned int csp_cache;' '  static int cache_valid;' \
           '  if (!cache_valid || csp_cache != csp || memcmp(key_cache, key, keylen) != 0) {' \
           '  if (csp == 512) {'; do
    grep -Fq "$l" "$f" || { echo "NOT CONFIRMED $ID: source changed in $f"; exit 1; }
  done
  n=$((n + 1))
done
[ "$n" = 8 ] || { echo "NOT CONFIRMED $ID: expected 8 enc.c files, found $n"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
build() { # <set> <outdir> <enc.c>; Makefile flags (XOF=PSEUDO default)
  D="$T/$NAME-$1"; mkdir -p "$2"; i=0
  for f in $SRCS; do
    s="$D/$f"; [ "$f" = enc.c ] && s=$3
    $CC -O3 -march=native -std=c99 -Wall -Wextra -Wpedantic -DXOF_PSEUDO -I"$D" -w -Wno-psabi -c "$s" -o "$2/${f%.c}.o" &
    i=$((i + 1)); [ $((i % 3)) = 0 ] && wait
  done
  wait
  $CC -O2 -std=gnu11 -pthread -I"$D" -c "$here/reproduce_thread_race.c" -o "$2/race.o" &&
  $CC -pthread -Wl,--wrap=get_random_number -o "$2/race" "$2"/*.o -lm
}
set=160f
D="$T/$NAME-$set"
build $set "$tmp/o" "$D/enc.c" || { echo "NOT CONFIRMED $ID: build failed"; exit 1; }
# Control copy: the same enc.c with the four cache variables thread-local.
sed -e 's/^  static \(aes_round_keys_t rk_cache;\)/  static __thread \1/' -e 's/^  static \(uint8_t key_cache\[64\];\)/  static __thread \1/' \
    -e 's/^  static \(unsigned int csp_cache;\)/  static __thread \1/' -e 's/^  static \(int cache_valid;\)/  static __thread \1/' \
    "$D/enc.c" > "$tmp/enc_tls.c"
[ "$(grep -c '^  static __thread ' "$tmp/enc_tls.c")" = 4 ] || { echo "NOT CONFIRMED $ID: control patch failed"; exit 1; }
build $set "$tmp/p" "$tmp/enc_tls.c" || { echo "NOT CONFIRMED $ID: control build failed"; exit 1; }

# Fields: <failing signatures> <signatures> <rejected verifications> <verifications>
set -- $("$tmp/o/race" sv1 "$N"); echo "$NAME-$set one thread:         $1/$2 signatures fail, $3/$4 honest verifications rejected"
c=$(( $1 + $3 ))
set -- $("$tmp/p/race" sv "$N"); echo "$NAME-$set thread-local cache: $1/$2 signatures fail, $3/$4 honest verifications rejected"
c=$(( c + $1 + $3 ))
set -- $("$tmp/o/race" sv "$N"); echo "$NAME-$set submitted code:     $1/$2 signatures fail, $3/$4 honest verifications rejected (signing next to verification)"
rs=$1 rv=$3 ns=$2 nv=$4
if [ "$KEYGEN" = 1 ]; then
  set -- $("$tmp/o/race" kg1 "$N"); echo "$NAME-$set one thread:         $1/$2 new key pairs cannot sign"
  c=$(( c + $1 ))
  set -- $("$tmp/p/race" kg "$N"); echo "$NAME-$set thread-local cache: $1/$2 new key pairs cannot sign"
  c=$(( c + $1 ))
  set -- $("$tmp/o/race" kg "$N"); echo "$NAME-$set submitted code:     $1/$2 new key pairs cannot sign (key generation next to verification)"
  rk=$1 nk=$2
fi
# Forged inputs under pk_A while three threads verify honest signatures: altered message, altered signature,
# another key's signature.  Fields: <accepted> <tried> <rejected background> <background>
set -- $("$tmp/o/race" acc $(( N * 5 ))); echo "$NAME-$set submitted code:     $1/$2 forged inputs accepted while $3/$4 concurrent honest verifications were rejected"
acc=$1
[ "$c" = 0 ] || { echo "NOT CONFIRMED $ID: a control failed"; exit 1; }
[ "$acc" = 0 ] || { echo "NOT CONFIRMED $ID: $acc forged inputs were accepted during concurrent verification"; exit 1; }
if [ "$rs" -gt 0 ] && [ "$rv" -gt 0 ] && { [ "$KEYGEN" != 1 ] || [ "${rk:-0}" -gt 0 ]; }; then
  echo "ATTACK $ID $NAME-$set CONFIRMED: concurrent calls gave $rs/$ns invalid signatures and rejected $rv/$nv honest signatures${rk:+; $rk/$nk concurrently generated key pairs cannot sign}; forged inputs accepted: $acc"
  exit 0
fi
echo "NOT CONFIRMED $ID: no concurrent failure ($rs/$ns, $rv/$nv); rerun"
exit 1
