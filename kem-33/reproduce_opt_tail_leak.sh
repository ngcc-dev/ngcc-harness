#!/bin/sh
# kem-33-10: in the optimized QUBE-256, -384 and -512 trees (qube-3/4/5, the
# sets CMake builds) the concatenated code is longer than the ring, so the last
# 589, 3,259 and 9,557 bits of v are the unmasked codeword and the last 1, 4 and
# 10 message bytes can be read from the ciphertext.
#
# Checks the source lines, builds qube-1/3/4/5 with the CMake flags (plus
# -D_GNU_SOURCE for randombytes.c) in a temporary directory, and runs
# kem-33/reproduce_opt_tail_leak.c through the unmodified kem_keygen/kem_enc.
# Controls: qube-1 (code shorter than the ring) and, in every set, the first
# fully masked symbol, which decodes only by chance; flipping one unknown bit of
# m breaks the re-encryption match.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-33-10
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: optimized tree is x86-64/AVX2 only"; exit 77 ;; esac
grep -q '\bavx2\b' /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 unavailable"; exit 77; }

opt=kem-33/Implementations/Optimized_Implementation
x=$opt/src/x86
grep -Fq 'foreach(PROJ qube-1 qube-3 qube-4 qube-5)' "$opt/CMakeLists.txt" &&
    grep -Fq 'size_t new_full_words = PARAM_N1N2 / 64;' "$x/vector.c" &&
    grep -Fq 'tmp_reduce[LAST64] &= BITMASK(PARAM_N, 64);' "$x/qube-3/gf2x.c" &&
    grep -Fq 'pseudohash((SHARED_SECRET_BYTES+SEED_BYTES)*8,randomness,8*(PARAM_SECURITY_BYTES+32+SALT_BYTES),K_theta);' \
        "$opt/src/common/kem.c" || bad 'CMakeLists.txt, vector.c, gf2x.c or kem.c differs from the archive'
for spec in 1:13109:13056 3:41651:42240 4:82757:86016 5:135851:145408; do
    p=${spec%%:*}; rl=${spec#*:}; r=${rl%%:*}; l=${rl#*:}
    grep -Eq "define PARAM_N +$r " "$x/qube-$p/parameters.h" &&
        grep -Eq "define PARAM_N1N2 +$l " "$x/qube-$p/parameters.h" &&
        grep -Fq 'vect_truncate(tmp3);' "$x/qube-$p/qube.c" &&
        grep -Fq 'memcpy(cdw_bytes + PARAM_N1 - PARAM_K, msg_bytes, PARAM_K);' "$x/qube-$p/reed_solomon.c" ||
        bad "qube-$p parameters, qube.c or reed_solomon.c differ from the archive"
done
echo 'source: qube-3/4/5 set PARAM_N1N2 = 42240/86016/145408 > PARAM_N = 41651/82757/135851; the mask is reduced mod X^PARAM_N - 1 and the RS encoder is systematic'

trials=100
[ "${NGCC_LONG:-0}" = 1 ] && trials=1000
scratch=$(mktemp -d) || exit 2
trap 'rm -rf "$scratch"' EXIT HUP INT TERM

field() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }
for spec in 1:0:QUBE-128 3:8:QUBE-256 4:32:QUBE-384 5:80:QUBE-512; do
    p=${spec%%:*}; rest=${spec#*:}; want=${rest%%:*}; name=${rest#*:}
    P=$x/qube-$p
    gcc -O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -mavx -mbmi -mpclmul \
        -Wno-incompatible-pointer-types -D_GNU_SOURCE -w \
        -I"$P" -I"$opt/src/common" -I"$x" -I"$opt/lib/fips202" -I"$opt/lib/api_pkc" \
        -I"$opt/lib/bitpolymul_x86" -I"$opt/benchmark" \
        "$here/reproduce_opt_tail_leak.c" "$opt"/src/common/*.c "$x"/*.c "$opt"/lib/api_pkc/*.c \
        "$opt"/lib/bitpolymul_x86/*.c "$opt/lib/fips202/fips202.c" "$P"/*.c -o "$scratch/tl-$p" ||
        bad "qube-$p failed to build"
    out=$("$scratch/tl-$p" "$trials") || bad "qube-$p run failed"
    echo "$name (qube-$p): $out"
    eb=$(field "$out" exposed_bits); eo=$(field "$out" exposed_ok); co=$(field "$out" control_ok)
    te=$(field "$out" tail_exact); km=$(field "$out" k_from_m)
    rt=$(field "$out" reenc_true); rf=$(field "$out" reenc_flipped)
    [ "$eb" = "$want" ] || bad "$name exposes $eb bits, expected $want"
    [ "$km" = "$trials" ] && [ "$rt" = "$trials" ] && [ "$rf" = 0 ] ||
        bad "$name key or re-encryption control differs"
    [ $((co * 10)) -lt "$trials" ] || bad "$name masked control symbol decoded $co/$trials times"
    if [ "$want" = 0 ]; then
        [ "$te" = 0 ] || bad "$name control has an unmasked tail"
    else
        [ "$eo" = "$trials" ] && [ "$te" = "$trials" ] || bad "$name tail not exposed in every encapsulation"
        unk=$(field "$out" m_bits); unk=$((unk - want))
        echo "ATTACK $id $name CONFIRMED: last $want message bits read from the ciphertext in $eo/$trials encapsulations; key search over the other $unk bits of m"
    fi
done
exit 0
