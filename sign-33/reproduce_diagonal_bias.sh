#!/bin/sh
# sign-33-11: honest VDOO signatures avoid the d secret hyperplanes A_k(T s) = 0 of the diagonal
# layer, so they are not the uniform preimages that the Section 5.7 proof simulates. Reference
# VDOO-128 is built with the submitted CMake flags; NGCC_LONG=1 adds VDOO-256.
# Controls: uniform random s, and another key's secret forms on the same signatures.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-33-11
ref=sign-33/Implementation/Reference_Implementation
opt=sign-33/Implementation/Optimzed_Implementation
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }

for t in $ref $opt; do
  for l in 128 256 512; do
    f=$t/vdoo_$l/vdoo_sign.c
    for pat in 'if (A_coeff == 0)' 'if (B_const != yi)' \
               'if (solve_diagonal_eq(y, i, t, sk) != 0)' 'int max_attemps = 100;' \
               'get_randombytes(salt, SALT_BYTES);'; do
      grep -qF "$pat" "$f" || { echo "NOT CONFIRMED $id: '$pat' not found in $f"; exit 1; }
    done
  done
done
if command -v pdftotext >/dev/null 2>&1 && [ -f sign-33/sign-33-spec.pdf ]; then
  pdftotext -f 19 -l 19 -layout sign-33/sign-33-spec.pdf - | grep -qF '(qs +qh)qs' ||
    { echo "NOT CONFIRMED $id: Section 5.7 bound not found on physical p. 19"; exit 1; }
  pdftotext -f 8 -l 8 -layout sign-33/sign-33-spec.pdf - | grep -qF 'regenerating the salt' ||
    { echo "NOT CONFIRMED $id: Section 4.5 retry rule not found on physical p. 8"; exit 1; }
fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
SRCS="auxfunc.c blas_comm.c drng.c parallel_matrix_op.c rng.c utils.c api.c SIG_AlgorithmInstance.c vdoo_keypair.c vdoo_sign.c vdoo_verif.c"
field() { sed -n "s/.* $1=\([0-9]*\).*/\1/p"; }
status=0

run_level() { # run_level <level> <signatures> <max signature zeros> <min control zeros>
  l=$1; src=$ref/vdoo_$l; o=$tmp/o$l; mkdir -p "$o"
  for f in $SRCS; do
    gcc -std=c99 -Wall -Wextra -O2 -w -DVDOO_$l -I"$src" -c "$src/$f" -o "$o/${f%.c}.o" ||
      { echo "NOT CONFIRMED $id: build failed (VDOO-$l)"; return 1; }
  done
  gcc -O2 -std=gnu11 -DVDOO_$l -I"$src" -o "$o/prog" "$here/reproduce_diagonal_bias.c" "$o"/*.o ||
    { echo "NOT CONFIRMED $id: build failed (VDOO-$l)"; return 1; }
  out=$("$o/prog" "$2")
  printf '%s\n' "$out" | grep -v SUMMARY
  s=$(printf '%s\n' "$out" | tail -n 1)
  n=$(echo "$s" | field samples); fl=$(echo "$s" | field failed); z=$(echo "$s" | field sig_zero)
  u=$(echo "$s" | field uniform_zero); c=$(echo "$s" | field other_zero)
  if [ "$fl" != 0 ]; then echo "NOT CONFIRMED $id: $fl honest signatures failed (VDOO-$l)"; return 1; fi
  if [ "$u" -lt "$4" ] || [ "$c" -lt "$4" ]; then
    echo "NOT CONFIRMED $id: controls gave $u and $c zeros, expected about uniform (VDOO-$l)"; return 1
  fi
  if [ "$z" -gt "$3" ]; then echo "NOT CONFIRMED $id: $z zeros in honest signatures (VDOO-$l)"; return 1; fi
  echo "ATTACK $id VDOO-$l CONFIRMED: A_k(T s) = 0 in $z of $n honest signature-equation pairs; uniform s $u, other key's forms $c"
}

if [ "${NGCC_LONG:-0}" = 1 ]; then n128=1000; else n128=300; fi
run_level 128 $n128 $((n128 * 16 / 50)) $((n128 * 16 / 25)) || status=1
if [ "${NGCC_LONG:-0}" = 1 ]; then
  run_level 256 300 2 3 || status=1
fi
exit $status
