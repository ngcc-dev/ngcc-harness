#!/bin/sh
# sign-24: the degree-6 regularity check accepts a planted response at 6 Deltas,
# so a key-free forger wins each Fiat-Shamir trial with probability 6/2^(16*tau).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-24-8
csrc="$here/reproduce_regularity_planting.c"

command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }
command -v awk >/dev/null 2>&1 || { echo "SKIP $id: awk not found"; exit 77; }
[ -f "$csrc" ] || { echo "NOT CONFIRMED $id: missing $csrc"; exit 1; }
opt=1
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id optimized trees: CPU lacks AVX2"; opt=0; }

impl=sign-24/Implementations
check() { # file, fixed string
    grep -Fq -- "$2" "$1" || { echo "NOT CONFIRMED $id: $1 no longer contains: $2"; exit 1; }
}
for L in 256 512; do
    case $L in 256) tau=16 ;; 512) tau=32 ;; esac
    for t in Reference_Implementation Optimized_Implementation; do
        f=$impl/$t/Sigurd-$L/sig_core.c
        check "$f" 'sig_hash_ctx_update(&ws->sha_ctx, (const unsigned char *)G_coeffs_raw, 6 * sizeof(RawGF2EX));'
        check "$f" 'hash_to_rand_Mask(delta_raw, ws->fs_value_mask);'
        check "$f" 'delta_raw->coeffs[i] = load_u16_be(stream + ((size_t)i * 2u));'
        check "$f" 'return raw_equals(vc_poly_challenge_raw, vc_verifier_check_raw);'
        check "$impl/$t/Sigurd-$L/sig_core.h" "RAW_POLY_LEN = $tau,"
    done
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-sigurd-planting.XXXXXX") || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
scale() { # keep only the constant GF(2^16) coefficient of Delta (signer and verifier alike)
    awk '{print} /^static void hash_to_rand_Mask\(/{m=1} m && /free\(stream\);/{print "    for (i = 1; i < RAW_POLY_LEN; ++i) delta_raw->coeffs[i] = 0;"; m=0}' "$1" > "$2"
    [ "$(grep -c 'delta_raw->coeffs\[i\] = 0;' "$2")" = 1 ] || { echo "NOT CONFIRMED $id: scaling patch failed for $1"; exit 1; }
}
REF="-std=c99 -O2 -w"
OPT="-std=c99 -O3 -DNDEBUG -w -mavx2 -march=native -mtune=native -flto -fomit-frame-pointer -funroll-loops -falign-functions=32 -falign-loops=32 -fno-semantic-interposition -pthread"
SRCS="SIG_AlgorithmInstance.c rsencode.c rsencode_common.c auxfunc.c drng.c"
fail=0
for L in 256 512; do
    case $L in 256) tau=16 ;; 512) tau=32 ;; esac
    for t in ref opt; do
        [ $t = opt ] && [ $opt = 0 ] && continue
        case $t in ref) src=$impl/Reference_Implementation/Sigurd-$L ;; opt) src=$impl/Optimized_Implementation/Sigurd-$L ;; esac
        for v in full scaled; do
            d=$tmp/$t$L$v; mkdir -p "$d"
            cp "$src"/*.c "$src"/*.h "$d"/ && rm -f "$d/KAT_SIG.c" && cp "$csrc" "$d/witness.c" || exit 2
            [ $v = scaled ] && scale "$src/sig_core.c" "$d/sig_core.c"
            if [ $t = ref ]; then
                def=; [ $v = scaled ] && def=-DSCALED_DELTA
                (cd "$d" && gcc $REF $def -I. witness.c $SRCS -lpthread -lm -o forge &&
                    gcc $REF -DVERIFY_ONLY -I. witness.c sig_core.c $SRCS -lpthread -lm -o verify) || { echo "NOT CONFIRMED $id: build failed ($t $L $v)"; exit 1; }
            else
                (cd "$d" && gcc $OPT -DVERIFY_ONLY -I. witness.c sig_core.c $SRCS -lm -o verify) || { echo "NOT CONFIRMED $id: build failed ($t $L $v)"; exit 1; }
            fi
        done
    done
    w=$tmp/files$L; mkdir -p "$w"
    long=0; [ "${NGCC_LONG:-0}" = 1 ] && [ $L = 256 ] && long=1048576
    echo "== Sigurd-$L, full size (unmodified reference tree)"
    "$tmp/ref${L}full/forge" full 7 0 "$w/fpk" "$w/fmsg" "$w/fsig" "$w/fhmsg" "$w/fhsig"; r1=$?
    echo "== Sigurd-$L, scaled challenge space (Delta in GF(2^16), signer and verifier)"
    "$tmp/ref${L}scaled/forge" scaled 7 $long "$w/spk" "$w/smsg" "$w/ssig" "$w/shmsg" "$w/shsig"; r2=$?
    "$tmp/ref${L}full/verify" "$w/spk" "$w/smsg" "$w/ssig"; r3=$?
    echo "   unmodified reference verifier on the scaled forgery: $([ $r3 = 0 ] && echo accept || echo reject)"
    ok=$([ $r1 = 0 ] && [ $r2 = 0 ] && [ $r3 != 0 ] && echo 1 || echo 0)
    if [ $opt = 1 ]; then
        "$tmp/opt${L}full/verify" "$w/fpk" "$w/fhmsg" "$w/fhsig"; o1=$?
        "$tmp/opt${L}full/verify" "$w/fpk" "$w/fmsg" "$w/fsig"; o2=$?
        "$tmp/opt${L}scaled/verify" "$w/spk" "$w/smsg" "$w/ssig"; o3=$?
        "$tmp/opt${L}full/verify" "$w/spk" "$w/smsg" "$w/ssig"; o4=$?
        echo "   optimized verifier: honest full-size signature $([ $o1 = 0 ] && echo accept || echo reject);" \
            "planted full-size forgery $([ $o2 = 0 ] && echo accept || echo reject);" \
            "scaled forgery with scaled verifier $([ $o3 = 0 ] && echo accept || echo reject), with unmodified $([ $o4 = 0 ] && echo accept || echo reject)"
        [ $o1 = 0 ] && [ $o2 != 0 ] && [ $o3 = 0 ] && [ $o4 != 0 ] || ok=0
    fi
    if [ "$ok" = 1 ]; then
        echo "ATTACK $id Sigurd-$L CONFIRMED: key-free fresh-message forgery wins each Fiat-Shamir trial with probability 6/2^$((16 * tau)):" \
            "$(awk -v b=$((16 * tau)) -v l=$L 'BEGIN { printf "2^%.2f trials (2^%.2f hash and XOF calls) against a %d-bit claim", b - log(6) / log(2), b + 1 - log(6) / log(2), l }')"
    else
        echo "NOT CONFIRMED $id Sigurd-$L: unexpected result (full=$r1 scaled=$r2 unmodified-verify=$r3)"
        fail=1
    fi
done
exit $fail
