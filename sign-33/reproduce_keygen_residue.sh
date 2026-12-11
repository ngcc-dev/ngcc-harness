#!/bin/sh
# sign-33-12: key generation leaves F o T in the function-static A_prime_tri, and the compiler
# removes the S, T, S^-1 and T^-1 wipes. Reference VDOO-128 is built with the submitted CMake flags.
# Controls: a copy that clears A_prime_tri (residue zero, same public key); the wipes survive at -O0.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-33-12
ref=sign-33/Implementation/Reference_Implementation
opt=sign-33/Implementation/Optimzed_Implementation
for tool in gcc nm objcopy cmp; do
  command -v $tool >/dev/null 2>&1 || { echo "SKIP $id: $tool not found"; exit 77; }
done

for t in $ref $opt; do
  for l in 128 256 512; do
    f=$t/vdoo_$l/vdoo_keypair.c
    for pat in 'static unsigned char A_prime_tri[VDOO_M_BYTE * SUM_K(VDOO_N)];' \
               'memcpy(FT, A_prime_tri, VDOO_M_BYTE * SUM_K(VDOO_N));' \
               'memset(invS, 0, VDOO_M_BYTE * VDOO_M);' 'memset(invT, 0, VDOO_N_BYTE * VDOO_N);' \
               'memset(S, 0, VDOO_M_BYTE * VDOO_M);' 'memset(T, 0, VDOO_N_BYTE * VDOO_N);'; do
      grep -qF "$pat" "$f" || { echo "NOT CONFIRMED $id: '$pat' not found in $f"; exit 1; }
    done
    if [ "$(grep -c 'A_prime_tri' "$f")" != 4 ]; then
      echo "NOT CONFIRMED $id: A_prime_tri has other uses in $f"; exit 1
    fi
  done
done
if command -v pdftotext >/dev/null 2>&1 && [ -f sign-33/sign-33-spec.pdf ]; then
  pdftotext -f 22 -l 22 -layout sign-33/sign-33-spec.pdf - | grep -qF 'transient factors S and T are zeroized' ||
    { echo "NOT CONFIRMED $id: Section 7.3 text not found on physical p. 22"; exit 1; }
fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
SRCS="auxfunc.c blas_comm.c drng.c parallel_matrix_op.c rng.c utils.c api.c SIG_AlgorithmInstance.c vdoo_keypair.c vdoo_sign.c vdoo_verif.c"
field() { sed -n "s/.* $1=\([0-9a-f]*\).*/\1/p"; }
status=0

build() { # build <srcdir> <outdir>
  mkdir -p "$2"
  for f in $SRCS; do
    gcc -std=c99 -Wall -Wextra -O2 -w -DVDOO_128 -I"$1" -c "$1/$f" -o "$2/${f%.c}.o" || return 1
  done
  gcc -O2 -std=gnu11 -DVDOO_128 -I"$1" -o "$2/prog" "$here/reproduce_keygen_residue.c" "$2"/*.o
}
offset() {
  a=$(nm "$1" | awk '$3 ~ /^A_prime_tri/ {print $1}'); d=$(nm "$1" | awk '$3 == "drng" {print $1}')
  [ -n "$a" ] && [ -n "$d" ] && echo $((0x$a - 0x$d))
}

# 1. Residue after sig_keygen returns
src=$ref/vdoo_128
mkdir -p "$tmp/p"; cp "$src"/*.c "$src"/*.h "$tmp/p/"
sed 's/^\( *\)memcpy(FT, A_prime_tri, VDOO_M_BYTE \* SUM_K(VDOO_N));/&\n\1memset(A_prime_tri, 0, sizeof(A_prime_tri));/' \
  "$src/vdoo_keypair.c" > "$tmp/p/vdoo_keypair.c"
if build "$src" "$tmp/o" && build "$tmp/p" "$tmp/c" && o1=$(offset "$tmp/o/prog") && o2=$(offset "$tmp/c/prog"); then
  out=$("$tmp/o/prog" "$o1"); ctl=$("$tmp/c/prog" "$o2" | head -n 1)
  printf '%s\n' "$out"
  echo "control (A_prime_tri cleared): $ctl"
  n=$(echo "$out" | head -n 1 | field residue_bytes); e=$(echo "$out" | head -n 1 | field equal_to_invS_P)
  w=$(echo "$out" | head -n 1 | field equal_after_sk_wipe); nz=$(echo "$out" | head -n 1 | field nonzero_after)
  if [ "$(echo "$ctl" | field nonzero_after)" != 0 ] ||
     [ "$(echo "$ctl" | field pk_fnv)" != "$(echo "$out" | head -n 1 | field pk_fnv)" ]; then
    echo "NOT CONFIRMED $id: cleared-buffer control failed"; status=1
  elif [ -n "$n" ] && [ "$e" = "$n" ] && [ "$w" = "$n" ] && [ "$nz" -gt 0 ]; then
    echo "ATTACK $id VDOO-128 CONFIRMED: after sig_keygen returns, all $n bytes of A_prime_tri equal S^-1 o P = F o T, and stay after the caller wipes sk"
  else
    echo "NOT CONFIRMED $id: residue does not equal F o T"; status=1
  fi
else
  echo "NOT CONFIRMED $id: build or symbol lookup failed"; status=1
fi

# 2. The four wipes are dead stores: object code with and without them
sed '/memset(invS, 0, VDOO_M_BYTE \* VDOO_M);/d; /memset(invT, 0, VDOO_N_BYTE \* VDOO_N);/d;
     /memset(S, 0, VDOO_M_BYTE \* VDOO_M);/d; /memset(T, 0, VDOO_N_BYTE \* VDOO_N);/d' \
  "$src/vdoo_keypair.c" > "$tmp/nowipe.c"
cp "$src/vdoo_keypair.c" "$tmp/orig.c"
same() { # same <flags...>: .text identical with and without the wipes?
  gcc "$@" -DVDOO_128 -I"$src" -c "$tmp/orig.c" -o "$tmp/a.o" 2>/dev/null &&
  gcc "$@" -DVDOO_128 -I"$src" -c "$tmp/nowipe.c" -o "$tmp/b.o" 2>/dev/null &&
  objcopy -O binary -j .text "$tmp/a.o" "$tmp/a.bin" && objcopy -O binary -j .text "$tmp/b.o" "$tmp/b.bin" &&
  cmp -s "$tmp/a.bin" "$tmp/b.bin"
}
if same -std=c99 -O0; then
  echo "NOT CONFIRMED $id: -O0 control shows no wipes"; status=1
elif same -std=c99 -O2 && same -O2 -fPIC -std=gnu11 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE; then
  echo "ATTACK $id VDOO-128 CONFIRMED: gcc -O2 (CMake and harness flags) emits identical code with and without the S, T, S^-1 and T^-1 wipes; at -O0 they differ"
else
  echo "NOT CONFIRMED $id: the wipes are present at -O2"; status=1
fi
exit $status
