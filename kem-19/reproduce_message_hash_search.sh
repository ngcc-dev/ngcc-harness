#!/bin/sh
# kem-19-2: Lore-384 and -512 derive (Kbar, r) from the 256-bit H(m). C_u depends on
# pk and r only, so a guess of H(m) is tested on (pk, c) alone and the right guess
# gives K = KDF(Kbar || H(c)): at most 2^256 trials per ciphertext against 384 and
# 512. Runs a reduced search (low 10 bits of H(m) unknown; NGCC_LONG=1: 16 bits).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo "SKIP kem-19-2: gcc unavailable"; exit 77; }
impl="kem-19/Implementations and Test_Vectors/Implementations"
[ -d "$impl" ] || { echo "NOT CONFIRMED kem-19-2: $impl missing"; exit 1; }
bits=10; [ "${NGCC_LONG:-0}" = 1 ] && bits=16

# source lines, all twelve Lore-L3/L4 trees (reference, AVX, NEON; SHAKE and SM3)
n=0
for d in "$impl"/Reference_Implementation/Lore-*/Lore-L[34] "$impl"/Optimized_Implementation/*/Lore-*/Lore-L[34]; do
    grep -qF '#define LORE_SYMBYTES 32' "$d/params.h" &&
    grep -qF '#define LORE_MSG_BYTES (LORE_KAPPA / 8)' "$d/params.h" &&
    grep -qF 'hash_h(buf, coins, LORE_MSG_BYTES);' "$d/kem.c" &&
    grep -qF 'hash_g(kr, buf, 2 * LORE_SYMBYTES);' "$d/kem.c" &&
    grep -qF 'indcpa_enc(ct, coins, pk, kr + LORE_SYMBYTES);' "$d/kem.c" &&
    grep -qF 'memcpy(kdf_buf, kr, LORE_SYMBYTES);' "$d/kem.c" ||
        { echo "NOT CONFIRMED kem-19-2: $d differs from the cited lines"; exit 1; }
    n=$((n + 1))
done
[ $n -eq 12 ] || { echo "NOT CONFIRMED kem-19-2: found $n Lore-L3/L4 trees, expected 12"; exit 1; }
echo "source: 12 Lore-L3/L4 trees: H(m), Kbar, r and K are 32 bytes; m is LORE_KAPPA/8 bytes"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
common="kem.c pke.c indcpa.c polyvec.c poly.c ntt.c sampler.c reduce.c toomcook.c verify.c bch_codec.c randombytes.c"
avx=0; grep -qw avx2 /proc/cpuinfo 2>/dev/null && avx=1
fail=0
run() { # label dir level extra-flags sources...
    label=$1 dir=$2 lvl=$3 flags=$4; shift 4
    (cd "$dir" && gcc -O2 -w $flags -DLORE_LEVEL=$lvl -I. -Isimd -o "$tmp/t" \
        "$here/reproduce_message_hash_search.c" "$@") 2>"$tmp/cc" ||
        { tail -5 "$tmp/cc"; echo "NOT CONFIRMED kem-19-2: $label build failed"; fail=1; return; }
    out=$("$tmp/t" $bits); rc=$?
    echo "$label: $out"
    if [ $rc -ne 0 ]; then echo "NOT CONFIRMED kem-19-2: $label checks failed"; fail=1; return; fi
    case "$out" in
        *"kappa=256 msg_bits=256 hm_bits=256"*) echo "  control: at Lore-256 the 256-bit H(m) equals the level" ;;
        *"hm_bits=256"*"key_ok=1"*) echo "ATTACK kem-19-2 $label CONFIRMED: a guess of the 256-bit H(m) is tested on (pk, c) alone and the right one gives the shared key" ;;
        *) echo "NOT CONFIRMED kem-19-2: $label unexpected output"; fail=1 ;;
    esac
}
for b in SHAKE SM3; do
    d="$impl/Reference_Implementation/Lore-$b"
    if [ $b = SHAKE ]; then x="symmetric-shake.c fips202.c"; f=""; else x="symmetric-sm3.c sm3_xof.c sm3.c auxfunc.c"; f="-DUSE_SM3"; fi
    for l in 2 3 4; do run "Lore-$b-L$l (reference)" "$d/Lore-L$l" $l "$f" $common $x; done
    if [ $avx = 1 ]; then
        for l in 3 4; do
            a="$impl/Optimized_Implementation/AVX/Lore-$b-AVX/Lore-L$l"
            fa="-mavx2 $f"; [ $b = SHAKE ] && fa="$fa -DLORE_USE_AVX2_SHAKE"
            srcs=$(cd "$a" && ls *.c simd/*.c 2>/dev/null | grep -v -e '^KAT_KEM.c$' -e '^KEM_AlgorithmInstance.c$' -e '^drng.c$')
            run "Lore-$b-L$l (AVX)" "$a" $l "$fa" $srcs
        done
    else
        echo "AVX trees not run: no AVX2 (source lines checked above)"
    fi
done
[ $fail -eq 0 ] || exit 1
echo "NEON trees: source lines only"
exit 0
