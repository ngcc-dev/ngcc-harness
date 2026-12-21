#!/bin/sh
# sign-05: In all 12 Chinith EM trees, <inst>_sign_with_randomness declares unpacked_sk
# uninitialized and calls <inst>_clear_unpacked_private_key(&unpacked_sk) whenever
# <inst>_unpack_private_key returns nonzero. When an invalid secret key has (SK_KEY(sk)[0] & 3) == 3,
# unpack_private_key returns 1 before initializing unpacked_sk->witness, so clear_unpacked_private_key
# runs explicit_bzero and free on an uninitialized stack pointer.
#
# 1. Source check across all 12 EM trees (6 reference, 6 optimized).
# 2. Runtime test across the 3 fast reference EM sets (NGCC_LONG=1 adds the 3 fast optimized EM sets):
#    - Control: valid key from sig_keygen signs and verifies after 0x5a stack fill.
#    - Positive (poison): invalid key after 0x5a stack fill crashes sig_sign with SIGSEGV (139).
#    - Positive (unpoisoned, ublockith_em_d3_256f): invalid key right after sig_keygen with no
#      stack poisoning aborts sig_sign with SIGABRT (134, double free / invalid heap size).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-05-13
cand=sign-05
cc=${CC:-gcc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }

top=$cand/Implementations
ref=$top/Reference_Implementation
opt=$top/Optimized_Implementation

em_sets="sm4th_em_d2_128f_loose sm4th_em_d2_128f_tight sm4th_em_d2_128s_loose sm4th_em_d2_128s_tight ublockith_em_d3_256f ublockith_em_d3_256s"
n=0
for tree in "$ref" "$opt"; do
    for s in $em_sets; do
        f="$tree/$s/$s.c"
        grep -qF "${s}_unpacked_private_key_t unpacked_sk;" "$f" &&
        grep -A3 -F "int ret = ${s}_unpack_private_key(&unpacked_sk, sk);" "$f" | grep -qF "${s}_clear_unpacked_private_key(&unpacked_sk);" &&
        grep -A2 -E 'EM_SECRET_WITNESS_VALID\(SK_KEY|ptr_get_bit\(SK_KEY' "$f" | grep -qF 'return 1;' &&
        n=$((n + 1))
    done
done
if [ "$n" -ne 12 ]; then
    echo "NOT CONFIRMED $id: uninitialized witness cleanup pattern found in $n of 12 EM trees"; exit 1
fi
echo "source: all 12 EM trees (6 reference, 6 optimized) pass uninitialized unpacked_sk to clear_unpacked_private_key after early return 1"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

if [ "${NGCC_LONG:-0}" = 1 ]; then
    TREES="Reference_Implementation Optimized_Implementation"
else
    TREES="Reference_Implementation"
fi
RUN_SETS="sm4th_em_d2_128f_loose sm4th_em_d2_128f_tight ublockith_em_d3_256f"

build_one() {
    tree=$1; s=$2
    d="$top/$tree/$s"
    common="auxfunc.c bavc.c compat.c drng.c fields.c params.c prg.c random_oracle.c sig_impl.c universal_hashing.c utils.c vole.c"
    sm4="owf.c sm4_witness.c sm4th_sm4_128.c utils_sm4/sm4_affine.c utils_sm4/sm4_core.c utils_sm4/sm4_ecb.c utils_sm4/sm4_sbox.c"
    ublock="owf.c utils_ublock/sig_impl_ublock.c utils_ublock/ublock_affine.c utils_ublock/ublock_constraints.c utils_ublock/ublock_core.c utils_ublock/ublock_ecb.c utils_ublock/ublock_witness.c utils_ublock/ublockith_ublock_256.c"
    ballet="utils_ballet/Ballet256256_coreE.c"
    bdef="-DUSE_BALLET=1 -DHAVE_BALLET_CORE=1"
    extra_opt=""
    case $s in
        sm4th_em_*_loose) srcs="$sm4"; inc="utils_sm4"; defs="-DSM4_SBOX_TABLE"; lto="-flto=auto" ;;
        sm4th_em_*_tight) srcs="$sm4 $ballet"; inc="utils_ballet utils_sm4"; defs="-DSM4_SBOX_TABLE $bdef"; lto="-flto=auto" ;;
        ublockith_em_*) srcs="$ublock $ballet"; inc="utils_ballet utils_ublock"; defs="$bdef"; lto="" ;;
    esac
    if [ "$tree" = "Optimized_Implementation" ]; then
        extra_opt="-march=native"
        case $s in
            sm4th_*) extra_opt="$extra_opt -mpclmul -DSM4TH_FIELD_PCLMUL" ;;
        esac
    fi
    files=""; for f in $common $srcs "$s.c" "${s}_AlgorithmInstance.c"; do files="$files $d/$f"; done
    incs="-I$d"; for i in $inc; do incs="$incs -I$d/$i"; done
    case $tree in
        Reference_Implementation) tag="ref_$s" ;;
        *) tag="opt_$s" ;;
    esac
    # shellcheck disable=SC2086
    "$cc" -O2 -std=gnu11 -w $incs -DSET_LABEL="\"$tag\"" \
        -c -o "$tmp/drv_$tag.o" "$here/reproduce_em_uninit_witness.c" > "$tmp/build_$tag.log" 2>&1 &&
    "$cc" -O3 -std=c11 -pedantic -w $incs -include "$d/fallbacks.h" $defs $extra_opt -DNDEBUG $lto \
        -o "$tmp/bin_$tag" "$tmp/drv_$tag.o" $files -lm >> "$tmp/build_$tag.log" 2>&1
}

for tree in $TREES; do
    for s in $RUN_SETS; do
        build_one "$tree" "$s" &
    done
done
wait

status=0
for tree in $TREES; do
    for s in $RUN_SETS; do
        case $tree in
            Reference_Implementation) tag="ref_$s" ;;
            *) tag="opt_$s" ;;
        esac
        if [ ! -x "$tmp/bin_$tag" ]; then
            cat "$tmp/build_$tag.log"
            echo "NOT CONFIRMED $id $tag: build failed"
            status=1
            continue
        fi
        "$tmp/bin_$tag" control > "$tmp/ctrl" 2>&1
        rc_ctrl=$?
        sed 's/^/  /' "$tmp/ctrl"

        "$tmp/bin_$tag" poison > "$tmp/poison" 2>&1
        rc_poison=$?

        extra_ok=1
        extra_msg=""
        if [ "$s" = "ublockith_em_d3_256f" ]; then
            "$tmp/bin_$tag" clean > "$tmp/clean" 2>&1
            rc_clean=$?
            clean_txt=$(tr '\n' ' ' < "$tmp/clean")
            extra_msg=" unpoisoned_rc=$rc_clean ($clean_txt)"
            [ "$rc_clean" -gt 128 ] || extra_ok=0
        fi
        echo "  $tag: ctrl_rc=$rc_ctrl poison_rc=$rc_poison$extra_msg"
        if [ "$rc_ctrl" -eq 0 ] && [ "$rc_poison" -gt 128 ] && [ "$extra_ok" -eq 1 ]; then
            echo "ATTACK $id $tag CONFIRMED: invalid EM secret key crashes sig_sign via uninitialized witness cleanup"
        else
            echo "NOT CONFIRMED $id $tag"
            status=1
        fi
    done
done
exit "$status"
