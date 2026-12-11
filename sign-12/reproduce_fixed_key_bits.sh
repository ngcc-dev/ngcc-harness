#!/bin/sh
# sign-12-8: Galas key generation sets the first two key bits to 1 and the
# QuickSilver relation requires them, so a valid key has lambda - 2 free bits and
# exhaustive search over 2^(lambda-2) keys (one Gala evaluation each, against the
# public pair x, y) finds a signing key below the 256-, 384- and 512-bit levels.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-12-8
CC=${CC:-gcc}
R=sign-12/Implementations/Reference_Implementation
O=sign-12/Implementations/Optimized_Implementation
N=${N:-100}
B=256F   # sets that also sign and verify with modified keys (about 70 s at 512F)
[ "${NGCC_LONG:-0}" = 1 ] && N=1000 B="160F 256F 384F 512F"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

# The cited source lines must still match in all sixteen trees.
n=0
for d in "$R"/Galas-*/; do
  grep -Fq '        if ((k[0] & 0x03) != 0x03) continue;' "$d/ngcc/SIG_AlgorithmInstance.c" ||
    { echo "NOT CONFIRMED $ID: source changed in $d"; exit 1; }
  n=$((n + 1))
done
for d in "$O"/Galas-*/; do
  grep -Fq '        if ((w_ptr[0] & 0x03) != 0x03)' "$d/faest_keys.inc" ||
    { echo "NOT CONFIRMED $ID: source changed in $d"; exit 1; }
  n=$((n + 1))
done
[ "$n" = 16 ] || { echo "NOT CONFIRMED $ID: expected 16 trees, found $n"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
SRCS="galas/gf2n.c galas/owf.c galas/bf.c galas/xof.c galas/bavc.c galas/vole.c galas/instances.c
      galas/universal_hashing.c galas/vole_check_ref.c galas/qs_proof_ref.c galas/quicksilver.c
      galas/qs_gadgets.c galas/random_oracle.c galas/sign_helpers.c galas/challenge.c
      galas/qs_constraint.c galas/qs_full_constraints.c ngcc/auxfunc.c ngcc/drng.c ngcc/SIG_AlgorithmInstance.c"
bad=0 ok=""
for s in 160F 256F 384F 512F; do
  d="$R/Galas-$s"; i=0; mkdir -p "$tmp/$s"
  for f in $SRCS; do   # Makefile CFLAGS
    $CC -std=c99 -O2 -D_POSIX_C_SOURCE=200809L -DGALAS_INSTANCE=GALAS_$s -DGALAS_INSTANCE_NAME="\"Galas-$s\"" \
        -I"$d/galas" -I"$d/ngcc" -w -c "$d/$f" -o "$tmp/$s/$(basename "${f%.c}").o" &
    i=$((i + 1)); [ $((i % 3)) = 0 ] && wait
  done
  wait
  $CC -std=c99 -O2 -DGALAS_INSTANCE=GALAS_$s -I"$d/galas" -I"$d/ngcc" -w -c "$here/reproduce_fixed_key_bits.c" -o "$tmp/$s/t.o" &&
  $CC -o "$tmp/t$s" "$tmp/$s"/*.o -lm || { echo "NOT CONFIRMED $ID: build failed for Galas-$s"; exit 1; }
  # Fields: lambda N k00 k01 k10 k11 x00 x01 x10 x11 ones(bit2..bit7) verify(bit2-flipped) verify(bits0,1-cleared)
  case " $B " in *" $s "*) b=1 ;; *) b=0 ;; esac
  set -- $("$tmp/t$s" "$N" $b)
  lam=$1
  echo "Galas-$s: $2 key pairs; k[0]&3 = 0,1,2,3: $3 $4 $5 $6; x[0]&3 (control): $7 $8 $9 ${10}; key bits 2..7 set (control): ${11} ${12} ${13} ${14} ${15} ${16}"
  [ "$b" = 1 ] && echo "Galas-$s: verify with key bit 2 flipped (control): ${17}; with key bits 0 and 1 cleared: ${18}"
  [ "$6" = "$2" ] || bad=1
  for v in $7 $8 $9 ${10}; do [ "$v" -gt 0 ] || bad=1; done
  for v in ${11} ${12} ${13} ${14} ${15} ${16}; do [ "$v" -gt 0 ] && [ "$v" -lt "$2" ] || bad=1; done
  if [ "$b" = 1 ]; then [ "${17}" = 0 ] && [ "${18}" != 0 ] && [ "${18}" != 99 ] || bad=1; fi
  case $lam in 160) tgt=128 ;; *) tgt=$lam ;; esac
  free=$((lam - 2))
  if [ "$free" -lt "$tgt" ]; then
    ok="$ok Galas-$s:$free:$tgt:$b:$2"
  else
    echo "Galas-$s: 2^$free valid keys, not below its $tgt-bit target"
  fi
done
[ "$bad" = 0 ] || { echo "NOT CONFIRMED $ID: unexpected key distribution or verification result above"; exit 1; }
for x in $ok; do
  set -- $(echo "$x" | tr ':' ' ')
  v=""; [ "$4" = 1 ] && v=", and the verifier rejected a key with them cleared"
  echo "ATTACK $ID $1 CONFIRMED: all $5 generated keys have k[0] = k[1] = 1$v; exhaustive search over 2^$2 keys is below the $3-bit level"
done
exit 0
