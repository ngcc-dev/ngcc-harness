#!/bin/sh
# sign-13 (GreatWall): crypto_sign discards faest_sign()'s bool return value
# and returns 0; sig_sign then copies uninitialized heap memory into sn and
# returns 0 instead of -3. Only reachable on an invalid/corrupted sk (honest
# keygen keys always pass faest_compute_witness; internal heap OOM segfaults
# rather than returning false); output never verifies.
#
# Checks:
#   1. Source lines in all 16 trees (api.c, SIG_AlgorithmInstance.c, faest.c).
#   2. Runtime on Reference 128f, 192f, 256f, 512f (plus OOM check and patched
#      api.c clean control on 128f). NGCC_LONG=1 adds 128s/192s/256s and
#      Optimized 128f/192f/256f.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v cc >/dev/null 2>&1 || { echo 'SKIP sign-13: cc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-13-11: $1"; exit 1; }

R=sign-13/Implementations/Reference_Implementation
O=sign-13/Implementations/Optimized_Implementation
drv=$here/reproduce_sign_error_discard.c
[ -f "$drv" ] || drv=sign-13/reproduce_sign_error_discard.c
[ -d "$R/GreatWall128f" ] || bad "GreatWall tree not found under $(pwd)"
LONG=${NGCC_LONG:-0}

# 1. Source check across all 16 trees
n=0
for d in "$R"/GreatWall* "$O"/GreatWall*; do
  grep -Fq 'faest_sign(sm + mlen, sm, mlen, sk, random_seed, sizeof(random_seed));' "$d/api.c" || bad "$d/api.c changed"
  grep -Fq 'memcpy(sn, signed_msg + m_len_bytes, CRYPTO_BYTES);' "$d/SIG_AlgorithmInstance.c" || bad "$d/SIG_AlgorithmInstance.c changed"
  grep -Fq 'if (!faest_unpack_sk_and_get_pubkey(pk_packed, sk_packed, &sk))' "$d/faest.c" || bad "$d/faest.c changed"
  n=$((n + 1))
done
[ "$n" = 16 ] || bad "expected 16 trees, found $n"
echo "source: 16/16 trees discard faest_sign() in api.c and copy signed_msg + m_len_bytes in SIG_AlgorithmInstance.c"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

build_run() { # kind(r|o) set mode(orig|patched|oom)
  k=$1 s=$2 mode=$3
  lam=${s%?}
  if [ "$k" = r ]; then
    D="$R/GreatWall$s"
    fl="-O2 -march=x86-64"
    extra="aes.c aes_impl.c KeccakP-1600-reference.c"
    lbl="GreatWall$s-ref-$mode"
  else
    D="$O/GreatWall$s"
    fl="-O3 -march=x86-64 -mavx2 -maes -mpclmul -fomit-frame-pointer"
    extra="KeccakHashtimes4.c KeccakP-1600-times2-SIMD128.c KeccakP-1600-times4-SIMD256.c KeccakP-1600-times8-on4.c KeccakSpongetimes4.c KeccakP-1600-AVX2.s"
    [ "$lam" = 512 ] || extra="$extra aes.c aes_impl.c"
    lbl="GreatWall$s-opt-$mode"
  fi
  api="$D/api.c"
  defs="-DGW_LABEL=\"$lbl\""
  ldextra=""
  if [ "$mode" = patched ]; then
    sed 's/faest_sign(sm + mlen, sm, mlen, sk, random_seed, sizeof(random_seed));/if (!faest_sign(sm + mlen, sm, mlen, sk, random_seed, sizeof(random_seed))) { *smlen = 0; return -1; }/' \
      "$api" > "$scratch/api_patched_$k$s.c"
    api="$scratch/api_patched_$k$s.c"
  elif [ "$mode" = oom ]; then
    defs="$defs -DTEST_OOM=1"
    ldextra="-Wl,--wrap=malloc -Wl,--wrap=posix_memalign"
  fi
  srcs=""
  for f in SIG_AlgorithmInstance.c drng.c block.c block_impl.c faest.c greatwall.c "greatwall-${lam}-matrix.c" \
           greatwall_impl.c hash.c KeccakHash.c KeccakSponge.c owf_proof.c polynomials.c polynomials_impl.c prgs.c \
           quicksilver.c randomness_randombytes.c small_vole.c transpose.c universal_hash.c util.c vector_com.c \
           vole_check.c vole_commit.c $extra; do
    srcs="$srcs $D/$f"
  done
  out="$scratch/$k$s-$mode"
  cc $fl -std=c11 -w -Wno-error=implicit-function-declaration $defs -I"$D" \
    "$drv" "$api" $srcs $ldextra -o "$out" > "$out.log" 2>&1 || { tail -15 "$out.log"; bad "build failed for $lbl"; }
  "$out" > "$out.res" 2>> "$out.log" || { tail -15 "$out.log"; bad "run failed for $lbl"; }
  cat "$out.res"
}

check_orig() { # kind set mode
  res="$scratch/$1$2-$3.res"
  line=$(grep '^RESULT ' "$res") || bad "no RESULT for $1 $2 $3"
  echo "$line" | grep -q ' honest_fail=0/10 ' || bad "$1 $2: honest key failed"
  echo "$line" | grep -q ' honest_sign=0 honest_ver=0 ' || bad "$1 $2: honest control failed"
  echo "$line" | grep -q ' cs_rc=0 ' || bad "$1 $2: crypto_sign did not return 0"
  echo "$line" | grep -q ' ss_rc=0 ' || bad "$1 $2: sig_sign did not return 0"
  echo "$line" | grep -q ' ss_ver=-1' || bad "$1 $2: invalid signature unexpectedly verified"
  case "$2" in
    512*) echo "$line" | grep -q ' zero_sk_valid=1 ' || bad "$1 $2: expected zero_sk valid at 512" ;;
    *)    echo "$line" | grep -q ' zero_sk_valid=0 ' || bad "$1 $2: expected zero_sk invalid at $2" ;;
  esac
}

# Run Reference 128f (with OOM check), 192f, 256f, 512f, and patched 128f clean control
build_run r 128f oom
check_orig r 128f oom
oom_line=$(grep '^OOM ' "$scratch/r128f-oom.res") || bad "no OOM line"
echo "$oom_line" | grep -q ' sig_sign_malloc_rc=-4 faest_alloc_signaled=1 faest_alloc_sig=11' || bad "unexpected OOM behavior: $oom_line"

for s in 192f 256f 512f; do
  build_run r "$s" orig
  check_orig r "$s" orig
done

build_run r 128f patched
pline=$(grep '^RESULT ' "$scratch/r128f-patched.res") || bad "no patched RESULT"
echo "$pline" | grep -q ' honest_sign=0 honest_ver=0 cs_rc=-1 cs_smlen=0 ' || bad "patched crypto_sign control failed"
echo "$pline" | grep -q ' ss_rc=-3 ss_snlen=0 ss_cc=0/3396 ss_ver=-99' || bad "patched sig_sign control failed"

if [ "$LONG" = 1 ]; then
  for s in 128s 192s 256s; do
    build_run r "$s" orig
    check_orig r "$s" orig
  done
  if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw aes /proc/cpuinfo && grep -qw pclmulqdq /proc/cpuinfo; then
    for s in 128f 192f 256f; do
      build_run o "$s" orig
      check_orig o "$s" orig
    done
  fi
fi

echo "CONFIRMED sign-13-11: crypto_sign/sig_sign discard faest_sign() failure on invalid sk, returning 0 with untouched/uninitialized heap bytes that fail verification; honest keys never fail, internal OOM segfaults, and patched api.c returns -1/-3"
exit 0
