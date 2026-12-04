#!/bin/sh
# CreTAKE K2K-PLAC512 / -PLAC512Star: twopke_dec subtracts two reduced values but adds q only once,
# so Decode_m reads llr_table[-1]. Checks the cited lines, then (in a temporary directory):
#  1. honest K2K-PLAC512 reference sessions (submitted -O2 flags, all KEM sources linked as objects):
#     silent key mismatches with GCC and, if present, x86 Clang; a canonically reducing copy as control;
#  2. GCC AddressSanitizer, build linked through the static archive as in the submitted Makefile:
#     an honest session reads 8 bytes before llr_table; control copy clean;
#  3. GCC AddressSanitizer, malformed responder messages: llr_table[-1] read in all four trees;
#     control copies clean.
# NGCC_LONG=1 runs 10,000 honest sessions per compiler instead of 1,000.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kex-03-14
I=$PWD/kex-03/Implementations
DRV=$here/reproduce_twopke_reduction.c

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc not found"; exit 77; }
[ "$(uname -m)" = x86_64 ] || { echo "SKIP $ID: x86-64 host required"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: AVX2 required for the optimized trees"; exit 77; }
[ -d "$I" ] || { echo "SKIP $ID: kex-03 sources not extracted"; exit 77; }
CLANG=
for c in clang-21 /usr/bin/clang-21 clang; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then CLANG=$c; break; fi
done

fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }

# --- cited source lines -------------------------------------------------------------------
for t in Reference_Implementation Optimized_Implementation; do
  for v in PLAC512:142 PLAC512Star:136; do
    f=$I/$t/CreTAKE512/CreTAKE-K2K-${v%%:*}/twopke.c; l=${v##*:}
    sed -n "${l}p" "$f" | grep -qF 'hatm[i] = v.coeffs[i] - subar_i - suprime_i;' || fail "line $l of $f changed"
    sed -n "$((l + 1))p" "$f" | grep -qF 'hatm[i] += (hatm[i] >> 15) & RL_KEM_Q;' || fail "line $((l + 1)) of $f changed"
  done
done
for p in Reference_Implementation/Common/primitives/kem/POLARLAC-512/poly.c:369 \
         Optimized_Implementation/Common/primitives/kem/POLARLAC-512/poly.c:548 \
         Reference_Implementation/Common/primitives/kem/POLARLAC-512-Star/poly.c:342 \
         Optimized_Implementation/Common/primitives/kem/POLARLAC-512-Star/poly.c:533; do
  f=$I/${p%%:*}; l=${p##*:}
  sed -n "${l}p" "$f" | grep -qF 'llr[i] = llr_table[centered + RATIO - 1];' || fail "line $l of $f changed"
  sed -n "$((l - 3))p" "$f" | grep -qF '} else if (centered < -RATIO) {' || fail "line $((l - 3)) of $f changed"
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# build TREE(ref|opt) VAR(PLAC512|PLAC512Star) CC EXTRA OUT FIX(0|1) LINK(direct|archive)
# Flags and sources follow the submitted protocol and primitive Makefiles.
build() {
  tree=$1 var=$2 cc=$3 extra=$4 out=$5 fix=$6 link=$7
  W="-std=c99 -Wpedantic -Wall -Wextra"
  if [ "$tree" = ref ]; then T=$I/Reference_Implementation; else T=$I/Optimized_Implementation; fi
  P=$T/CreTAKE512/CreTAKE-K2K-$var
  if [ "$var" = PLAC512 ]; then K=$T/Common/primitives/kem/POLARLAC-512; else K=$T/Common/primitives/kem/POLARLAC-512-Star; fi
  if [ "$tree" = ref ]; then
    KF="$W -O2 -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0"
    KS="auxfunc drng fips202 symmetric sample poly pke polar ntt fft KEM_AlgorithmInstance"; PF="$W -O2"
  else
    KF="-O3 -mavx2 -march=native -fomit-frame-pointer -DBIT_USE_SHAKE=0"
    KS="auxfunc drng kem_random symmetric sample poly pke polar ntt ntt_tables ntt_avx2 fft KEM_AlgorithmInstance"
    if [ "$var" = PLAC512 ]; then PF="-O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer $W"; else PF="$W -O2"; fi
  fi
  mkdir -p "$out/k" "$out/p" || return 1
  tp=$P/twopke.c
  if [ "$fix" = 1 ]; then
    tp=$out/twopke_fixed.c
    awk '/hatm\[i\] = v.coeffs\[i\] - subar_i - suprime_i;/ { print "        hatm[i] = rl_kem_mod_q((int32_t)v.coeffs[i] - subar_i - suprime_i);"; next }
         /hatm\[i\] \+= \(hatm\[i\] >> 15\) & RL_KEM_Q;/ { next } { print }' "$P/twopke.c" > "$tp" || return 1
  fi
  ko= ; kd=
  for s in $KS; do
    $cc $KF $extra -I"$K" -c "$K/$s.c" -o "$out/k/$s.o" 2>/dev/null || return 1
    ko="$ko $out/k/$s.o"
    case $s in auxfunc|drng) ;; *) kd="$kd $out/k/$s.o";; esac
  done
  ar rcs "$out/libkem.a" $ko || return 1
  po=
  for s in KEX_AlgorithmInstance twokem twopke auxfunc drng secure_bzero; do
    src=$P/$s.c; [ "$s" = twopke ] && src=$tp
    $cc $PF $extra -I"$P" -I"$K" -c "$src" -o "$out/p/$s.o" 2>/dev/null || return 1
    po="$po $out/p/$s.o"
  done
  if [ "$link" = direct ]; then lk=$kd; else lk=$out/libkem.a; fi
  $cc $PF $extra -I"$P" -I"$K" "$DRV" $po $lk -o "$out/drv" 2>/dev/null
}

N=1000; [ "${NGCC_LONG:-0}" = 1 ] && N=10000
ASAN="-O1 -g -fsanitize=address -fno-omit-frame-pointer"
export ASAN_OPTIONS=detect_leaks=0

# all builds in parallel
compilers=gcc; [ -n "$CLANG" ] && compilers="gcc $CLANG"
for cc in $compilers; do
  tag=$(basename "$cc")
  build ref PLAC512 "$cc" "" "$tmp/h-$tag" 0 direct > "$tmp/h-$tag.log" 2>&1 &
  build ref PLAC512 "$cc" "" "$tmp/hf-$tag" 1 direct > "$tmp/hf-$tag.log" 2>&1 &
done
for tv in ref:PLAC512 opt:PLAC512 ref:PLAC512Star opt:PLAC512Star; do
  build ${tv%%:*} ${tv##*:} gcc "$ASAN" "$tmp/a-${tv%%:*}-${tv##*:}" 0 archive > /dev/null 2>&1 &
  build ${tv%%:*} ${tv##*:} gcc "$ASAN" "$tmp/af-${tv%%:*}-${tv##*:}" 1 archive > /dev/null 2>&1 &
done
wait

# --- 1. honest sessions --------------------------------------------------------------------
for cc in $compilers; do
  tag=$(basename "$cc")
  [ -x "$tmp/h-$tag/drv" ] && [ -x "$tmp/hf-$tag/drv" ] || fail "$tag build of K2K-PLAC512 reference failed"
  "$tmp/h-$tag/drv" honest $N > "$tmp/h-$tag.out" &
  "$tmp/hf-$tag/drv" honest $N > "$tmp/hf-$tag.out" &
done
wait
for cc in $compilers; do
  tag=$(basename "$cc")
  r=$(tail -1 "$tmp/h-$tag.out"); rf=$(tail -1 "$tmp/hf-$tag.out")
  first=$(grep -m1 '^mismatch' "$tmp/h-$tag.out" | sed 's/^mismatch seed=\([0-9]*\).*/\1/')
  bad=$(echo "$r" | sed 's/.*silent_mismatches=\([0-9]*\).*/\1/'); badf=$(echo "$rf" | sed 's/.*silent_mismatches=\([0-9]*\).*/\1/')
  echo "  $tag -O2 reference: $r"
  echo "  $tag -O2 canonical-reduction copy: $rf"
  [ "$bad" -gt 0 ] && [ "$badf" -eq 0 ] || fail "$tag: expected silent mismatches only in the unpatched build (got $bad and $badf)"
  echo "ATTACK $ID K2K-PLAC512 CONFIRMED: $tag -O2, $bad of $N honest sessions derive different keys while both derive calls return 0 (first seed $first); canonical-reduction copy 0 of $N"
done

# --- 2. ASan, honest sessions, archive link as in the submitted Makefile --------------------
[ -x "$tmp/a-ref-PLAC512/drv" ] && [ -x "$tmp/af-ref-PLAC512/drv" ] || fail "ASan build failed"
out=$("$tmp/a-ref-PLAC512/drv" honest 200 2>&1)
echo "$out" | grep -q "8 bytes before global variable 'llr_table'" || fail "no ASan report in 200 honest sessions"
at=$(echo "$out" | grep -m1 -o "poly.c:[0-9]*")
outf=$("$tmp/af-ref-PLAC512/drv" honest 200 2>&1)
echo "$outf" | grep -q 'AddressSanitizer' && fail "ASan report in the canonical-reduction copy"
echo "ATTACK $ID K2K-PLAC512 CONFIRMED: GCC ASan, honest session reads 8 bytes before llr_table at $at (Makefile-style archive link); canonical-reduction copy clean in 200 sessions"

# --- 3. ASan, malformed responder message, all four trees -----------------------------------
for tv in ref:PLAC512:369 opt:PLAC512:548 ref:PLAC512Star:342 opt:PLAC512Star:533; do
  tr=${tv%%:*}; rest=${tv#*:}; var=${rest%%:*}; ln=${rest##*:}
  d=$tmp/a-$tr-$var; df=$tmp/af-$tr-$var
  [ -x "$d/drv" ] && [ -x "$df/drv" ] || fail "ASan build of $tr $var failed"
  hit=
  for t in $(seq 0 29); do
    if "$d/drv" malformed $t 2>&1 | grep -q "poly.c:$ln"; then hit=$t; break; fi
  done
  [ -n "$hit" ] || fail "$tr $var: no llr_table[-1] read in 30 malformed messages"
  for t in $(seq 0 "$hit"); do
    "$df/drv" malformed $t 2>&1 | grep -q AddressSanitizer && fail "$tr $var: ASan report in the canonical-reduction copy"
  done
  "$d/drv" malformed "$hit" 2>&1 | grep -q "8 bytes before global variable 'llr_table'" || fail "$tr $var: report is not llr_table[-1]"
  echo "ATTACK $ID K2K-$var ($tr) CONFIRMED: GCC ASan, malformed m2 trial $hit makes kex_derive_ss_a read llr_table[-1] (poly.c:$ln); canonical-reduction copy clean"
done
exit 0
