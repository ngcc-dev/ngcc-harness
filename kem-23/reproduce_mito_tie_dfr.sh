#!/bin/sh
# kem-23-7: Mito-1's inner decoder resolves exact ties by index, so the event Theorem 4.2.1
# counts depends on the message, while Section 4.3.2 uses the uniform-message DFR as delta.
#
# Default (2 jobs, about 10 s): checks the cited lines and pages, builds the submitted
# reed_muller.c of Mito-1-128/-256/-512 in a temporary directory, runs exact ties through
# reed_muller_decode(), and recomputes Table 4.1 and the per-message bounds exactly.
# NGCC_LONG=1 adds a per-weight Monte Carlo estimate (about 4 minutes with NGCC_JOBS=6).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}"
IMPL=kem-23/Implementations
PDF=kem-23/kem-23-spec.pdf
JOBS=${NGCC_JOBS:-2}
CC=${CC:-cc}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fail() { echo "NOT CONFIRMED: $*"; exit 1; }
[ -d "$IMPL/Reference_Implementation/Mito-1-512" ] || fail "$IMPL not found (set NGCC_ROOT)"

# 1. sources and specification
n=$(md5sum "$IMPL"/*/Mito-*/reed_muller.c | awk '{print $1}' | sort -u | wc -l)
c=$(ls "$IMPL"/*/Mito-*/reed_muller.c | wc -l)
[ "$n" = 1 ] && [ "$c" = 18 ] || fail "reed_muller.c is not one file in 18 trees"
R="$IMPL/Reference_Implementation/Mito-1-512/reed_muller.c"
sed -n '139p' "$R" | grep -q 'void find_peaks' || fail "find_peaks at reed_muller.c:139"
sed -n '147p' "$R" | grep -q 'if (absolute > pro)' || fail "reed_muller.c:147"
sed -n '149p' "$R" | grep -q 'if (absolute > max)' || fail "reed_muller.c:149"
sed -n '230,231p' "$R" | tr -d '\n' | grep -q '#ifdef MITO_1 *message_array\[i\] = peak\[0\];' || fail "reed_muller.c:230-231"
for s in 128 256 512; do
  grep -q '^#define MITO_1 ' "$IMPL/Reference_Implementation/Mito-1-$s/parameters.h" || fail "Mito-1-$s is not MITO_1"
done
echo "CONFIRMED: one reed_muller.c in all 18 trees; find_peaks keeps the first maximum (strict '>' at :147, :149) and Mito-1 returns it (:230-231)"
if command -v pdftotext >/dev/null 2>&1; then
  pdftotext -f 13 -l 13 -layout "$PDF" - | grep -q 'arg max' || fail "Algorithm 1, p. 13"
  pdftotext -f 48 -l 48 -layout "$PDF" - | grep -q 'Proposition 4.2.2' || fail "Proposition 4.2.2, p. 48"
  pdftotext -f 52 -l 52 "$PDF" - | tr '\n' ' ' | grep -q 'completely independent of the encrypted message' || fail "Section 4.3.2, p. 52"
  echo "CONFIRMED: Algorithm 1 (p. 13) takes arg max with no tie rule; Section 4.3.2 (p. 52) uses the DFR as delta by message independence"
else
  echo "NOTE: pdftotext not found; specification pages not checked"
fi

# 2. exact ties through the submitted decoder
for s in 128 256 512; do
  mkdir -p "$TMP/m$s"
  for f in reed_muller.c reed_muller.h parameters.h data_structures.h; do
    cp "$IMPL/Reference_Implementation/Mito-1-$s/$f" "$TMP/m$s/"
  done
  "$CC" -O2 -w -I "$TMP/m$s" -o "$TMP/tie$s" "$here/reproduce_mito_tie_dfr.c" "$TMP/m$s/reed_muller.c" || fail "build Mito-1-$s"
done
for s in 128 256 512; do
  echo "Mito-1-$s:"
  "$TMP/tie$s" tie || fail "tie rule, Mito-1-$s"
  "$TMP/tie$s" check 4000 3 || fail "error-only rule, Mito-1-$s"
done
echo "CONFIRMED: for one error block with an exact tie, the submitted decoder gets exactly the 128 bytes with a^v < a wrong (0x00 never, 0x7f always)"

# 3. optional Monte Carlo (written to the temporary directory only)
MC=""
if [ "${NGCC_LONG:-0}" = 1 ]; then
  mkdir -p "$TMP/mc"
  for s in 128 256 512; do
    case $s in 128) lo=129; hi=182;; 256) lo=132; hi=186;; 512) lo=240; hi=311;; esac
    seq $lo $hi | xargs -P "$JOBS" -I{} sh -c "'$TMP/tie$s' mc {} {} ${NGCC_MC_NS:-4000000} \$(( $s * 1000 + {} )) > '$TMP/mc/mito${s}_w{}.txt'" \
      || fail "Monte Carlo, Mito-1-$s"
  done
  MC="--mc-dir $TMP/mc"
fi

# 4. exact bounds in the specification's error model
# shellcheck disable=SC2086
python3 -B "$here/reproduce_mito_tie_dfr.py" --impl "$IMPL" --jobs "$JOBS" $MC || fail "bounds"
exit 0
