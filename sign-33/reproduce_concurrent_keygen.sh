#!/bin/sh
# sign-33-10: concurrent sig_keygen calls share four function-static buffers in vdoo_keypair.c.
# Reference VDOO-128 is built with the submitted CMake flags and the ICCS DRBG serialised by a
# mutex (--wrap=get_random_number). Controls: serial key generation, a copy with thread-local
# buffers, and the forged signature under an honest key and on a changed message.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-33-10
ref=sign-33/Implementation/Reference_Implementation
opt=sign-33/Implementation/Optimzed_Implementation
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }

for t in $ref $opt; do
  for l in 128 256 512; do
    f=$t/vdoo_$l/vdoo_keypair.c
    for pat in 'static unsigned char tmp[VDOO_N * VDOO_N * VDOO_M_BYTE];' \
               'static unsigned char A_prime_tri[VDOO_M_BYTE * SUM_K(VDOO_N)];' \
               'static unsigned char FT[PK_BYTES];' \
               'apply_S_to_FT(pk->pk, FT, S);' \
               'memset(FT, 0, PK_BYTES);'; do
      grep -qF "$pat" "$f" || { echo "NOT CONFIRMED $id: '$pat' not found in $f"; exit 1; }
    done
  done
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
SRCS="auxfunc.c blas_comm.c drng.c parallel_matrix_op.c rng.c utils.c api.c SIG_AlgorithmInstance.c vdoo_keypair.c vdoo_sign.c vdoo_verif.c"

build() { # build <srcdir> <outdir> <level>
  mkdir -p "$2"
  for f in $SRCS; do
    gcc -std=c99 -Wall -Wextra -O2 -w -DVDOO_$3 -I"$1" -c "$1/$f" -o "$2/${f%.c}.o" || return 1
  done
  gcc -O2 -std=gnu11 -pthread -DVDOO_$3 -I"$1" -c "$here/reproduce_concurrent_keygen.c" -o "$2/main.o" || return 1
  gcc -pthread -Wl,--wrap=get_random_number -o "$2/prog" "$2"/*.o
}

field() { sed -n "s/.* $1=\([0-9-]*\).*/\1/p"; }
status=0

run_level() { # run_level <level> <rounds>
  l=$1; k=$2; src=$ref/vdoo_$l
  build "$src" "$tmp/o$l" $l || { echo "NOT CONFIRMED $id: build failed (VDOO-$l)"; return 1; }
  s=$("$tmp/o$l/prog" 1 2 7 | tail -n 1)
  echo "VDOO-$l serial:     $s"
  c=$("$tmp/o$l/prog" 3 "$k" 11)
  printf '%s\n' "$c" | grep 'keyless' | head -n 4
  c=$(printf '%s\n' "$c" | tail -n 1)
  echo "VDOO-$l concurrent: $c"
  if [ "$(echo "$s" | field owner_rejected)" != 0 ] || [ "$(echo "$s" | field zero_tail)" != 0 ] ||
     [ "$(echo "$s" | field all_zero)" != 0 ]; then
    echo "NOT CONFIRMED $id: serial control gave a wrong key (VDOO-$l)"; return 1
  fi
  if [ "$(echo "$c" | field control_accepts)" != 0 ] || [ "$(echo "$c" | field honest_key_bad)" != 0 ]; then
    echo "NOT CONFIRMED $id: forged-signature or honest-key control failed (VDOO-$l)"; return 1
  fi
  f=$(echo "$c" | field keyless_forged); r=$(echo "$c" | field owner_rejected); n=$(echo "$c" | field keys)
  if [ "${f:-0}" -lt 1 ]; then
    echo "NOT CONFIRMED $id: no keyless signature verified (VDOO-$l)"; return 1
  fi
  echo "ATTACK $id VDOO-$l CONFIRMED: $r/$n concurrent keys reject their owner's signatures; a keyless signature on a fresh message verified under $f/$n public keys"
}

run_level 128 10 || status=1

# Control: the same tree with the four buffers made thread-local.
mkdir -p "$tmp/p128"
for f in $SRCS; do cp "$ref/vdoo_128/$f" "$tmp/p128/"; done
cp "$ref"/vdoo_128/*.h "$tmp/p128/"
sed 's/static unsigned char \(tmp\|A_prime\|A_prime_tri\|FT\)\[/static __thread unsigned char \1[/' \
  "$ref/vdoo_128/vdoo_keypair.c" > "$tmp/p128/vdoo_keypair.c"
if [ "$(grep -c 'static __thread unsigned char' "$tmp/p128/vdoo_keypair.c")" != 4 ]; then
  echo "NOT CONFIRMED $id: thread-local control patch did not apply"; status=1
elif build "$tmp/p128" "$tmp/q128" 128; then
  p=$("$tmp/q128/prog" 3 10 11 | tail -n 1)
  echo "VDOO-128 thread-local control: $p"
  if [ "$(echo "$p" | field owner_rejected)" != 0 ] || [ "$(echo "$p" | field zero_tail)" != 0 ] ||
     [ "$(echo "$p" | field all_zero)" != 0 ]; then
    echo "NOT CONFIRMED $id: thread-local control still gave wrong keys"; status=1
  fi
else
  echo "NOT CONFIRMED $id: control build failed"; status=1
fi

if [ "${NGCC_LONG:-0}" = 1 ]; then
  run_level 256 4 || status=1
fi
exit $status
