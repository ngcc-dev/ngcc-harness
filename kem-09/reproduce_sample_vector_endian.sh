#!/bin/sh
# CheetahKEM (kem-09): sample_vector decodes 16-bit XOF words big-endian instead of
# Algorithm 8's little-endian order (kem-09-spec.pdf, Algorithm 8, line 3, physical p. 11).
#  1. Source & spec: verifies Algorithm 8 line 3 and checks all 12 submitted trees
#     (Reference, Optimized, Additional x Cheetah128/256/384/512) have byte-identical
#     sample_vector computing buf[i + 1] | buf[i] << 8.
#  2. Unit + uniformity: builds an independent driver against unmodified poly.c + mod.c
#     in all 12 trees, confirms big-endian decoding (including threshold 61448 = 0xF008),
#     symmetric-pair control, and exact 8-preimage-per-residue uniformity over Z_7681.
#  3. End-to-end interoperability & KATs: compares unmodified reference builds against
#     Algorithm 8 little-endian copies across all four levels (10 trials each) and checks
#     official KAT SHA-256 hashes from kem-09/kat.sha256.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-09-9
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 not found"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks avx2"; exit 77; }

I=kem-09/Implementations
# 1. Spec & source checks across all 12 trees
if command -v pdftotext >/dev/null 2>&1 && [ -f kem-09/kem-09-spec.pdf ]; then
  pdftotext -layout -f 11 -l 11 kem-09/kem-09-spec.pdf - | grep -q 'bytes\[i\] + 28' || {
    echo "NOT CONFIRMED $ID: Algorithm 8 little-endian line not found in kem-09-spec.pdf p. 11"; exit 1;
  }
elif [ -f kem-09/kem-09-spec.md ]; then
  grep -qF '\mathbf{bytes}[i] + 2^8 \cdot \mathbf{bytes}[i+1]' kem-09/kem-09-spec.md || {
    echo "NOT CONFIRMED $ID: Algorithm 8 little-endian line not found in kem-09-spec.md"; exit 1;
  }
fi

ref_hash=""
for t in Reference_Implementation Optimized_Implementation Additional_Implementation; do
  for s in Cheetah128 Cheetah256 Cheetah384 Cheetah512; do
    p="$I/$t/$s/poly.c"
    k="$I/$t/$s/KEM_Cheetah.c"
    grep -qF 'uint16_t x = ((uint16_t)  (buf[i + 1]|buf[i] << 8));' "$p" || {
      echo "NOT CONFIRMED $ID: big-endian line missing in $p"; exit 1;
    }
    h=$(sed -n '/^void sample_vector/,/^}/p' "$p" | tr -d '\r' | sha256sum | awk '{print $1}')
    if [ -z "$ref_hash" ]; then ref_hash="$h"; fi
    [ "$h" = "$ref_hash" ] || { echo "NOT CONFIRMED $ID: sample_vector differs in $p"; exit 1; }
    cnt=$(grep -c 'sample_vector(x, A, xlen);' "$k")
    [ "$cnt" -eq 2 ] || { echo "NOT CONFIRMED $ID: expected 2 sample_vector calls in $k, got $cnt"; exit 1; }
  done
done
echo "CONFIRMED $ID source: all 12 trees share identical big-endian sample_vector (sha256=${ref_hash%"${ref_hash#????????????}"}...)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# 2. Direct unit + exhaustive uniformity check across all 12 trees
unit_ok=0
for t in Reference_Implementation Optimized_Implementation Additional_Implementation; do
  extra=""
  [ "$t" = "Additional_Implementation" ] && extra="-mavx2"
  for s in Cheetah128 Cheetah256 Cheetah384 Cheetah512; do
    d="$I/$t/$s"
    bin="$tmp/unit_${t}_${s}"
    # shellcheck disable=SC2086
    $CC -O2 $extra -I"$d" "$here/reproduce_sample_vector_endian.c" "$d/poly.c" "$d/mod.c" "$d/ntt.c" -o "$bin" >"$tmp/log" 2>&1 || {
      echo "NOT CONFIRMED $ID: build failed for $t/$s"; cat "$tmp/log"; exit 1;
    }
    "$bin" "$t/$s" || { echo "NOT CONFIRMED $ID: unit check failed for $t/$s"; exit 1; }
    unit_ok=$((unit_ok + 1))
  done
done
echo "CONFIRMED $ID unit: $unit_ok/12 trees match big-endian decoding and preserve exact uniformity (61448 accepted, 8 preimages per residue in Z_7681)"

# 3. End-to-end KEM interoperability + KAT check across all 4 reference parameter sets
fail=0
for s in Cheetah128 Cheetah256 Cheetah384 Cheetah512; do
  d="$I/Reference_Implementation/$s"
  mkdir -p "$tmp/le_$s"
  cp "$d"/*.c "$d"/*.h "$tmp/le_$s/"
  PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp/le_$s/poly.c" <<'PY' || exit 1
import sys
p = sys.argv[1]
txt = open(p, "rb").read()
old = b"uint16_t x = ((uint16_t)  (buf[i + 1]|buf[i] << 8));"
new = b"uint16_t x = ((uint16_t)buf[i] | ((uint16_t)buf[i + 1] << 8));"
assert txt.count(old) == 1
open(p, "wb").write(txt.replace(old, new, 1))
PY

  bin_be="$tmp/kem_be_$s"
  bin_le="$tmp/kem_le_$s"
  $CC -O2 -DINTEROP_MODE -I"$d" "$here/reproduce_sample_vector_endian.c" \
      "$d/auxfunc.c" "$d/drng.c" "$d/mod.c" "$d/ntt.c" "$d/poly.c" "$d/KEM_Cheetah.c" \
      -o "$bin_be" >"$tmp/log" 2>&1 || { echo "NOT CONFIRMED $ID: KEM BE build failed for $s"; cat "$tmp/log"; exit 1; }
  $CC -O2 -DINTEROP_MODE -I"$tmp/le_$s" "$here/reproduce_sample_vector_endian.c" \
      "$tmp/le_$s/auxfunc.c" "$tmp/le_$s/drng.c" "$tmp/le_$s/mod.c" "$tmp/le_$s/ntt.c" \
      "$tmp/le_$s/poly.c" "$tmp/le_$s/KEM_Cheetah.c" \
      -o "$bin_le" >"$tmp/log" 2>&1 || { echo "NOT CONFIRMED $ID: KEM LE build failed for $s"; cat "$tmp/log"; exit 1; }

  be_be=0; le_le=0; be_le=0; le_be=0; pk_diff=0
  for i in 0 1 2 3 4 5 6 7 8 9; do
    seed_kg=$(printf '%02x' "$((i + 1))"; printf '11%.0s' $(seq 1 63))
    seed_en=$(printf '%02x' "$((i + 101))"; printf '22%.0s' $(seq 1 63))
    "$bin_be" keygen "$seed_kg" "$tmp/pk_be" "$tmp/sk_be" || exit 1
    "$bin_le" keygen "$seed_kg" "$tmp/pk_le" "$tmp/sk_le" || exit 1
    cmp -s "$tmp/pk_be" "$tmp/pk_le" || pk_diff=$((pk_diff + 1))

    # Control 1: BE -> BE
    "$bin_be" enc "$seed_en" "$tmp/pk_be" "$tmp/ct" "$tmp/ss1" || exit 1
    "$bin_be" dec "$tmp/sk_be" "$tmp/ct" "$tmp/ss2" || exit 1
    cmp -s "$tmp/ss1" "$tmp/ss2" && be_be=$((be_be + 1))

    # Control 2: LE -> LE
    "$bin_le" enc "$seed_en" "$tmp/pk_le" "$tmp/ct" "$tmp/ss1" || exit 1
    "$bin_le" dec "$tmp/sk_le" "$tmp/ct" "$tmp/ss2" || exit 1
    cmp -s "$tmp/ss1" "$tmp/ss2" && le_le=$((le_le + 1))

    # Cross 1: BE pk -> LE enc -> BE dec
    "$bin_le" enc "$seed_en" "$tmp/pk_be" "$tmp/ct" "$tmp/ss1" || exit 1
    "$bin_be" dec "$tmp/sk_be" "$tmp/ct" "$tmp/ss2" || exit 1
    cmp -s "$tmp/ss1" "$tmp/ss2" && be_le=$((be_le + 1))

    # Cross 2: LE pk -> BE enc -> LE dec
    "$bin_be" enc "$seed_en" "$tmp/pk_le" "$tmp/ct" "$tmp/ss1" || exit 1
    "$bin_le" dec "$tmp/sk_le" "$tmp/ct" "$tmp/ss2" || exit 1
    cmp -s "$tmp/ss1" "$tmp/ss2" && le_be=$((le_be + 1))
  done

  # KAT check against kem-09/kat.sha256
  want_kat=$(awk -v s="$s" '$3 ~ s {print $1}' kem-09/kat.sha256)
  mkdir -p "$tmp/kat_be_$s" "$tmp/kat_le_$s"
  $CC -O2 -I"$d" "$d/auxfunc.c" "$d/drng.c" "$d/mod.c" "$d/ntt.c" "$d/poly.c" "$d/KEM_Cheetah.c" "$d/KAT_KEM.c" \
      -o "$tmp/kat_be_$s/kat" >"$tmp/log" 2>&1 || exit 1
  $CC -O2 -I"$tmp/le_$s" "$tmp/le_$s/auxfunc.c" "$tmp/le_$s/drng.c" "$tmp/le_$s/mod.c" "$tmp/le_$s/ntt.c" "$tmp/le_$s/poly.c" "$tmp/le_$s/KEM_Cheetah.c" "$tmp/le_$s/KAT_KEM.c" \
      -o "$tmp/kat_le_$s/kat" >"$tmp/log" 2>&1 || exit 1
  (cd "$tmp/kat_be_$s" && ./kat >/dev/null) || exit 1
  (cd "$tmp/kat_le_$s" && ./kat >/dev/null) || exit 1
  got_be=$(awk '{ sub(/[\r \t]+$/, ""); if ($0 != "") print }' "$tmp/kat_be_$s/output/KAT_KEM_${s}.txt" | sha256sum | awk '{print $1}')
  got_le=$(awk '{ sub(/[\r \t]+$/, ""); if ($0 != "") print }' "$tmp/kat_le_$s/output/KAT_KEM_${s}.txt" | sha256sum | awk '{print $1}')
  kat_be_match=0; kat_le_match=0
  [ "$got_be" = "$want_kat" ] && kat_be_match=1
  [ "$got_le" = "$want_kat" ] && kat_le_match=1

  echo "INTEROP $s: pk_diff=$pk_diff/10 BE->BE=$be_be/10 LE->LE=$le_le/10 BE_pk+LE_enc=$be_le/10 LE_pk+BE_enc=$le_be/10 kat_BE_match=$kat_be_match kat_LE_match=$kat_le_match"
  if [ "$pk_diff" -ne 10 ] || [ "$be_be" -ne 10 ] || [ "$le_le" -ne 10 ] || [ "$be_le" -ne 0 ] || [ "$le_be" -ne 0 ] || [ "$kat_be_match" -ne 1 ] || [ "$kat_le_match" -ne 0 ]; then
    fail=1
  fi
done

[ "$fail" -eq 0 ] && echo "CONFIRMED $ID: big-endian sample_vector breaks Algorithm 8 interoperability and KATs at all four levels while remaining uniform"
exit "$fail"
