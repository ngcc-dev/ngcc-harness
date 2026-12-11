#!/bin/sh
# sign-21-8: the ReSolveD-alpha reference AES-192, AES-256 and Rijndael-256
# index the 256-byte S-box with secret key and state bytes, and compare each key
# with the cached one using memcmp. Valgrind Memcheck taint check of the PRG with
# its key marked undefined; unmarked runs and the SHACAL-2 (512-bit) PRG are the controls.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-21-8
NAME=ReSolveD-alpha
CC=${CC:-gcc}
R=sign-21/Implementations/Reference_Implementation
for t in "$CC" valgrind; do
  command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done

# The cited source lines must still match in all eight reference trees.
n=0
for d in "$R"/$NAME-*; do
  for l in '      state[c][r] = aes_sbox[state[c][r]];' '  words[0] = aes_sbox[words[0]];' \
           '  if (!cache_valid || csp_cache != csp || memcmp(key_cache, key, keylen) != 0) {' \
           '    case 384: rijndael256_init_round_keys(&rk_cache, key); break;' \
           '    shacal2_encrypt(key, plaintext, ciphertext);'; do
    grep -Fq "$l" "$d/enc.c" || { echo "NOT CONFIRMED $ID: source changed in $d/enc.c"; exit 1; }
  done
  grep -Fq '    prg(seed_sk, iv, 0, r, csp, csp_bytes);' "$d/rsd.c" ||
    { echo "NOT CONFIRMED $ID: source changed in $d/rsd.c"; exit 1; }
  n=$((n + 1))
done
[ "$n" = 8 ] || { echo "NOT CONFIRMED $ID: expected 8 trees, found $n"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
# run <binary> <mode>: prints "<errors> <contexts> <top frames>"
run() {
  valgrind --error-limit=no --num-callers=3 "$1" "$2" > "$tmp/out" 2> "$tmp/vg"
  vs=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors from \([0-9]*\) contexts.*/\1 \2/p' "$tmp/vg")
  vf=$(sed -n 's/.*   at 0x[0-9A-F]*: .*(\([^()]*:[0-9]*\))$/\1/p' "$tmp/vg" | sort -u | tr '\n' ',')
  echo "$vs ${vf:-none}"
}
bad=0 ok=""
for b in 160 256 384 512; do
  d="$R/$NAME-${b}f"; i=0
  for f in enc.c prg.c tccr.c fields.c utils.c; do   # Makefile flags: -O3 -march=native
    $CC -O3 -march=native -std=c99 -DXOF_PSEUDO -g -I"$d" -w -Wno-psabi -c "$d/$f" -o "$tmp/${b}_${f%.c}.o" &
    i=$((i + 1)); [ $((i % 3)) = 0 ] && wait
  done
  wait
  $CC -O2 -g -I"$d" -DCSP=$b -c "$here/reproduce_reference_aes_sbox.c" -o "$tmp/${b}_t.o" &&
  $CC -o "$tmp/t$b" "$tmp"/${b}_*.o -lm || { echo "NOT CONFIRMED $ID: build failed for ${b}f"; exit 1; }
  set -- $(run "$tmp/t$b" control)
  echo "$NAME-${b}f reference PRG, key not marked: $1 errors"
  [ "$1" = 0 ] || bad=1
  set -- $(run "$tmp/t$b" taint)
  echo "$NAME-${b}f reference PRG, secret key marked: $1 errors from $2 contexts at $3"
  if [ "$b" = 512 ]; then
    [ "$1" = 0 ] || bad=1                        # SHACAL-2: no table, no key cache
  else
    case "$3" in *enc.c:77,*) ;; *) bad=1 ;; esac  # sub_bytes
    case "$3" in *enc.c:12[3-6],*) ;; *) bad=1 ;; esac  # sub_words (key expansion)
    case "$3" in *enc.c:566,*) ;; *) bad=1 ;; esac  # memcmp with the cached key
    [ -z "$(echo "$3" | tr ',' '\n' | grep -v '^enc\.c:' | grep -v '^$')" ] || bad=1
    ok="$ok ${b}f:$1"
  fi
done
[ "$bad" = 0 ] || { echo "NOT CONFIRMED $ID: unexpected Valgrind result above"; exit 1; }
for x in $ok; do
  echo "ATTACK $ID $NAME-${x%%:*} CONFIRMED: ${x#*:} secret-dependent S-box addresses and branches in enc.c for two PRG calls (sub_bytes, key expansion, cached-key memcmp)"
done
exit 0
