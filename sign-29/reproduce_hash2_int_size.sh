#!/bin/sh
# sign-29 Tins: sig_sign and sig_verify size the Hash2 buffer in an int,
#   int NBytes = 1 + PK_SEEDLEN + SALT_SIZE + m_len_bytes + sizeof(hash_t) + (K*2*TAU+K+7)/8;
# (SIG_TINS128.c:273,416 and the same in all nine trees), and then copy all m_len_bytes message bytes into
# calloc(NBytes, 1). A message of 2^32 + 64 - base bytes makes NBytes 64; 2^31 bytes make it negative, so
# calloc fails and nonce[0] = 2 writes to address 0. The long message is a read-only MAP_NORESERVE mapping,
# which needs 4 GiB of address space but no memory.
#  1. Tins128 reference with AddressSanitizer: verification of a valid signature (made on "abc") with the
#     long message, and signing of the long message, each give a heap-buffer-overflow WRITE of the whole
#     message just past a 64-byte block; 2^31 bytes give a write to address 0. Controls: "abc" signs and
#     verifies to completion, and a 64 MiB message is verified to completion.
#  2. Tins128 reference with the Makefile flags (-O2): the same verification dies (SIGSEGV, or SIGABRT where
#     _FORTIFY_SOURCE is on by default); the 64 MiB control completes.
#  3. sign-29-12: a public key or secret key of 16 bytes, declared at 16 bytes, is read past its end by
#     sig_verify (fe_decompress from SIG_TINS128.c:389) and sig_sign (init_random_number from :170) (ASan).
# About 40 seconds. NGCC_LONG=1 adds Tins256 and Tins512 (-O2 and AddressSanitizer), about 3 minutes.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-29-11
CC=${CC:-gcc}
LONG=${NGCC_LONG:-0}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }
I=sign-29/Implementations
# the harness keeps only the reference trees under sign-29/Implementations; the others are in sign-29/tins
tree() { for r in sign-29/Implementations sign-29/tins/Implementations; do [ -d "$r/$1" ] && { echo "$r/$1"; return 0; }; done; return 1; }
n=0
for t in Reference_Implementation/Tins128 Reference_Implementation/Tins256 Reference_Implementation/Tins512 \
         Optimized_Implementation/Tins128_opt Optimized_Implementation/Tins256_opt Optimized_Implementation/Tins512_opt \
         Additional_Implementation/Tins128_add Additional_Implementation/Tins256_add Additional_Implementation/Tins512_add; do
  d=$(tree "$t") || fail "$t not found"
  f=$(ls "$d"/SIG_TINS*.c)
  [ "$(grep -cF 'int NBytes = 1 + PK_SEEDLEN + SALT_SIZE + m_len_bytes + sizeof(hash_t) + (K*2*TAU+K+7)/8;' "$f")" = 2 ] || fail "$f: NBytes computation changed"
  grep -qF 'unsigned char *nonce = (unsigned char *)calloc(NBytes, sizeof(unsigned char));' "$f" || fail "$f: allocation changed"
  n=$((n + 1))
done
[ $n = 9 ] || fail "expected nine SIG_TINS*.c files, found $n"
echo "  source: all nine SIG_TINS*.c compute NBytes as an int in sig_sign and sig_verify and copy m_len_bytes into calloc(NBytes, 1)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
drv=$here/reproduce_hash2_int_size.c
asan=1
echo 'int main(void){return 0;}' > "$tmp/t.c"
"$CC" -fsanitize=address -o "$tmp/t" "$tmp/t.c" >/dev/null 2>&1 && "$tmp/t" || asan=0
build() {  # $1 = name, $2 = level, $3 = flags
  d=$(tree Reference_Implementation/Tins$2) || return 1
  # shellcheck disable=SC2086
  "$CC" $3 -w -I"$d" "-DSIGHDR=\"SIG_TINS$2.h\"" -o "$tmp/$1" "$drv" "$d/SIG_TINS$2.c" "$d/bavc_commit.c" \
      "$d/ff_arith.c" "$d/auxfunc.c" "$d/drng.c" -lm
}
ASANF="-O1 -g -fsanitize=address -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"
LEVELS=128; [ "$LONG" = 1 ] && LEVELS="128 256 512"
for s in $LEVELS; do
  build o2-$s "$s" "-O2" &
  [ "$asan" = 1 ] && build as-$s "$s" "$ASANF" &
  wait
  [ -x "$tmp/o2-$s" ] || fail "build of Tins$s failed"
done
[ "$asan" = 1 ] && [ ! -x "$tmp/as-128" ] && asan=0

export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1
rc=0
for s in $LEVELS; do
  ( "$tmp/o2-$s" ctl > "$tmp/o2-$s.ctl" 2>&1 ) &
  ( "$tmp/o2-$s" v64 > "$tmp/o2-$s.v64" 2>&1; echo "status=$?" >> "$tmp/o2-$s.v64" ) &
  if [ "$asan" = 1 ]; then
    AM="ctl v64 s64 vneg"; [ "$s" = 512 ] && AM=s64   # Tins512: honest signing stops at the sign-29-6 stack write under ASan
    for m in $AM; do ( "$tmp/as-$s" $m > "$tmp/as-$s.$m" 2>&1; echo "status=$?" >> "$tmp/as-$s.$m" ) & done
  fi
  wait
  c=$tmp/o2-$s.ctl; v=$tmp/o2-$s.v64
  st=$(sed -n 's/^status=//p' "$v")
  echo "  Tins$s -O2: $(grep '^R mode' "$v" | sed 's/^R //'); exit status $st$(grep -q 'buffer overflow detected' "$v" && echo ' (*** buffer overflow detected ***)')"
  echo "  Tins$s -O2 control: $(grep '^R mode' "$c" | sed 's/^R //'), $(grep 'verify returned' "$c" | sed 's/^R //')"
  if grep -q '(int)NBytes=64' "$v" && { [ "$st" = 139 ] || [ "$st" = 134 ]; } && grep -q 'R verify returned' "$c"; then
    echo "ATTACK $ID Tins$s CONFIRMED: Makefile-flag build: verifying a valid signature with a message of $(sed -n 's/.*m_len_bytes=\([0-9]*\).*/\1/p' "$v") bytes kills the verifier (status $st); the 64 MiB control completes"
  else echo "NOT CONFIRMED $ID: Tins$s -O2 results differ"; rc=1; fi
  if [ "$asan" = 1 ] && [ "$s" = 512 ]; then
    f=$tmp/as-$s.s64
    echo "  Tins$s ASan s64: $(grep -m1 -oE 'AddressSanitizer: [a-z-]+' "$f" | sed 's/.*: //') $(grep -m1 -o 'WRITE of size [0-9]*' "$f"), $(grep -m1 -oE '[0-9]+ bytes after [0-9]+-byte region' "$f") allocated at $(grep -A3 'allocated by' "$f" | grep -m1 -oE 'SIG_TINS[0-9]*\.c:[0-9]*')"
    if grep -q 'WRITE of size' "$f" && grep -q 'after 64-byte region' "$f"; then
      echo "ATTACK $ID Tins$s CONFIRMED: AddressSanitizer: signing the long message writes past a 64-byte heap block (verification under ASan is not run: honest Tins512 signing stops at a separate stack write)"
    else echo "NOT CONFIRMED $ID: Tins$s ASan s64"; rc=1; fi
  elif [ "$asan" = 1 ]; then
    for m in v64 s64; do
      f=$tmp/as-$s.$m
      w=$(grep -m1 -o 'WRITE of size [0-9]*' "$f")
      at=$(grep -m1 -oE 'in sig_(verify|sign) .*SIG_TINS[0-9]*\.c:[0-9]*' "$f" | sed -E 's/in (sig_[a-z]+) .*\/(SIG_TINS[0-9]*\.c:[0-9]*)/\1 \2/')
      al=$(grep -A3 'allocated by' "$f" | grep -m1 -oE 'SIG_TINS[0-9]*\.c:[0-9]*')
      echo "  Tins$s ASan $m: $(grep -m1 -oE 'AddressSanitizer: [a-z-]+' "$f" | sed 's/.*: //') $w in $at, $(grep -m1 -oE '[0-9]+ bytes after [0-9]+-byte region' "$f") allocated at $al"
      [ -n "$w" ] && grep -q 'after 64-byte region' "$f" || { echo "NOT CONFIRMED $ID: Tins$s ASan $m"; rc=1; }
    done
    f=$tmp/as-$s.vneg
    echo "  Tins$s ASan vneg: $(grep '^R mode' "$f" | sed 's/^R //'); $(grep -m1 -o 'SEGV on unknown address 0x000000000000' "$f"), $(grep -m1 -o 'caused by a WRITE memory access' "$f") at $(grep -m1 -oE 'SIG_TINS[0-9]*\.c:[0-9]*' "$f")"
    grep -q 'SEGV on unknown address 0x000000000000' "$f" || { echo "NOT CONFIRMED $ID: Tins$s ASan vneg"; rc=1; }
    grep -q 'R verify returned' "$tmp/as-$s.ctl" && ! grep -q 'ERROR: AddressSanitizer' "$tmp/as-$s.ctl" || { echo "NOT CONFIRMED $ID: Tins$s ASan control"; rc=1; }
    [ $rc = 0 ] && echo "ATTACK $ID Tins$s CONFIRMED: AddressSanitizer: verification and signing with the long message write past a 64-byte heap block; a 2^31-byte message writes to address 0; the 64 MiB control is clean"
  fi
done

# 3. sign-29-12: declared public- and secret-key lengths are ignored
if [ "$asan" = 1 ]; then
  for m in shortpk shortsk; do "$tmp/as-128" $m > "$tmp/as-128.$m" 2>&1; done
  p=$tmp/as-128.shortpk; k=$tmp/as-128.shortsk
  echo "  Tins128 ASan, 16-byte public key: $(grep -m1 -o 'heap-buffer-overflow' "$p") $(grep -m1 -oE 'READ of size [0-9]+' "$p") from $(grep -m1 -oE 'SIG_TINS128\.c:[0-9]+' "$p")"
  echo "  Tins128 ASan, 16-byte secret key: $(grep -m1 -o 'heap-buffer-overflow' "$k") $(grep -m1 -oE 'READ of size [0-9]+' "$k") from $(grep -m1 -oE 'SIG_TINS128\.c:[0-9]+' "$k")"
  if grep -q 'heap-buffer-overflow' "$p" && grep -q 'SIG_TINS128.c:389' "$p" && grep -q 'heap-buffer-overflow' "$k" && grep -q 'SIG_TINS128.c:170' "$k"; then
    echo "ATTACK sign-29-12 Tins128 CONFIRMED: a 16-byte public key or secret key declared at 16 bytes is read past its end by sig_verify and sig_sign"
  else echo "NOT CONFIRMED sign-29-12: short-key reads not observed"; rc=1; fi
else
  echo "SKIP $ID: AddressSanitizer unavailable; heap-write and short-key checks not run"
fi
exit $rc
