#!/bin/sh
# sign-05: new_hash_final (random_oracle.c) leaves ctx->output NULL and ctx->output_bytes_len 0
# when realloc(ctx->output, output_bytes_len) fails, and returns void. H3_final ignores
# ctx->finalized and calls new_hash_squeeze twice, which zero-fills both rootkey and iv_pre.
# sig_sign returns 0 with a valid signature (accepted by sig_verify) whose all-zero iv_pre flags
# the fault; recomputing vole_commit(0, H4(iv_pre)) from public (pk, sig) recovers the exact
# long-term secret key sk and forges a fresh message accepted by sig_verify.
#
# 1. Source check across all 28 reference and optimized trees.
# 2. Runtime end-to-end 1-signature exact secret-key recovery and fresh-message forgery across all
#    seven fast ("f") reference sets (about 15 s); NGCC_LONG=1 also runs all seven fast optimized
#    sets (about 25 s).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-05-12
cand=sign-05
cc=${CC:-gcc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }

top=$cand/Implementations
ref=$top/Reference_Implementation
opt=$top/Optimized_Implementation

n=0
for d in "$ref"/*/ "$opt"/*/; do
    grep -qF 'void new_hash_final(new_hash_context_t* ctx, uint8_t domain_sep, size_t output_bytes_len) {' "$d/random_oracle.c" &&
    grep -A4 -F 'uint8_t* new_out = realloc(ctx->output, output_bytes_len);' "$d/random_oracle.c" | grep -qF 'ctx->finalized = 0;' &&
    grep -A4 -F 'void H3_final(' "$d/random_oracle.c" | grep -qF 'new_hash_squeeze(ctx, digest,' &&
    grep -qF 'memset(dst + take, 0, len - take);' "$d/random_oracle.c" &&
    grep -qF 'H3_final(params, &h3_ctx, root_key, iv_pre);' "$d/sig_impl.c" &&
    n=$((n + 1))
done
if [ "$n" -ne 28 ]; then
    echo "NOT CONFIRMED $id: unchecked H3_final / new_hash_final realloc pattern found in $n of 28 trees"; exit 1
fi
echo "source: new_hash_final ignores realloc failure and H3_final zero-fills root_key and iv_pre via new_hash_squeeze in all 14 reference and 14 optimized trees"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# Format: tree:set:params_fn:has_lambda_f:is_sm4_non_em:is_em:tight_h4:realloc_occ
SPECS_REF="
Reference_Implementation:sm4th_d3_128f_loose:sm4th_params_d3_f:1:1:0:0:2
Reference_Implementation:sm4th_d3_128f_tight:sm4th_params_d3_f:1:1:0:1:2
Reference_Implementation:sm4th_em_d2_128f_loose:sm4th_params_em_128f:1:0:1:0:2
Reference_Implementation:sm4th_em_d2_128f_tight:sm4th_params_em_128f:1:0:1:1:2
Reference_Implementation:ublockith_d3_256f:ublockith_params_d3_256f:0:0:0:0:4
Reference_Implementation:ublockith_em_d3_256f:ublockith_params_em_d3_256f:0:0:1:0:4
Reference_Implementation:vistrutith_d3_512f:vistrutith_params_d3_512f:0:0:0:0:1
"
SPECS_OPT="
Optimized_Implementation:sm4th_d3_128f_loose:sm4th_params_d3_f:1:1:0:0:2
Optimized_Implementation:sm4th_d3_128f_tight:sm4th_params_d3_f:1:1:0:1:2
Optimized_Implementation:sm4th_em_d2_128f_loose:sm4th_params_em_128f:1:0:1:0:2
Optimized_Implementation:sm4th_em_d2_128f_tight:sm4th_params_em_128f:1:0:1:1:2
Optimized_Implementation:ublockith_d3_256f:ublockith_params_d3_256f:0:0:0:0:4
Optimized_Implementation:ublockith_em_d3_256f:ublockith_params_em_d3_256f:0:0:1:0:4
Optimized_Implementation:vistrutith_d3_512f:vistrutith_params_d3_512f:0:0:0:0:1
"

if [ "${NGCC_LONG:-0}" = 1 ]; then
    SPECS="$SPECS_REF $SPECS_OPT"
else
    SPECS="$SPECS_REF"
fi

build_one() {
    tree=$1; s=$2; pfn=$3; has_lf=$4; is_sm4_non_em=$5; is_em=$6; tight_h4=$7
    d="$top/$tree/$s"
    common="auxfunc.c bavc.c compat.c drng.c fields.c params.c prg.c random_oracle.c sig_impl.c universal_hashing.c utils.c vole.c"
    sm4="owf.c sm4_witness.c sm4th_sm4_128.c utils_sm4/sm4_affine.c utils_sm4/sm4_core.c utils_sm4/sm4_ecb.c utils_sm4/sm4_sbox.c"
    ublock="owf.c utils_ublock/sig_impl_ublock.c utils_ublock/ublock_affine.c utils_ublock/ublock_constraints.c utils_ublock/ublock_core.c utils_ublock/ublock_ecb.c utils_ublock/ublock_witness.c utils_ublock/ublockith_ublock_256.c"
    vis="utils_vistrutah/sig_impl_vistrutith.c utils_vistrutah/vistrutah.c utils_vistrutah/vistrutith_constraints.c utils_vistrutah/vistrutith_vistrutah_512.c utils_vistrutah/vistrutith_witness.c"
    ballet="utils_ballet/Ballet256256_coreE.c"
    bdef="-DUSE_BALLET=1 -DHAVE_BALLET_CORE=1"
    extra_opt=""
    case $s in
        sm4th_d3_*_loose) srcs="$sm4 sig_timing.c"; inc="utils_sm4"; defs="-DSM4_SBOX_TABLE"; lto="-flto=auto" ;;
        sm4th_d3_*_tight) srcs="$sm4 sig_timing.c $ballet"; inc="utils_ballet utils_sm4"; defs="-DSM4_SBOX_TABLE $bdef"; lto="-flto=auto" ;;
        sm4th_em_*_loose) srcs="$sm4"; inc="utils_sm4"; defs="-DSM4_SBOX_TABLE"; lto="-flto=auto" ;;
        sm4th_em_*_tight) srcs="$sm4 $ballet"; inc="utils_ballet utils_sm4"; defs="-DSM4_SBOX_TABLE $bdef"; lto="-flto=auto" ;;
        ublockith_*) srcs="$ublock $ballet"; inc="utils_ballet utils_ublock"; defs="$bdef"; lto="" ;;
        vistrutith_*) srcs="$vis"; inc="utils_vistrutah"; defs="-DSBOX_TABLE"; lto="" ;;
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
    "$cc" -O2 -std=gnu11 -w $incs \
        -DPARAMS_FN="$pfn" -DHAS_LAMBDA_F="$has_lf" -DIS_SM4_NON_EM="$is_sm4_non_em" \
        -DIS_EM="$is_em" -DTIGHT_H4="$tight_h4" -DSET_LABEL="\"$tag\"" \
        -c -o "$tmp/drv_$tag.o" "$here/reproduce_h3_zero_rootkey.c" > "$tmp/build_$tag.log" 2>&1 &&
    "$cc" -O3 -std=c11 -pedantic -w $incs -include "$d/fallbacks.h" $defs $extra_opt -DNDEBUG $lto \
        -Wl,--wrap=realloc -o "$tmp/bin_$tag" "$tmp/drv_$tag.o" $files -lm >> "$tmp/build_$tag.log" 2>&1
}

set -- $SPECS
while [ $# -gt 0 ]; do
    for k in 1 2 3 4; do
        [ $# -gt 0 ] || break
        IFS=: read -r tree s pfn lf nonem isem th4 occ <<EOF
$1
EOF
        build_one "$tree" "$s" "$pfn" "$lf" "$nonem" "$isem" "$th4" &
        shift
    done
    wait
done

status=0
for spec in $SPECS; do
    IFS=: read -r tree s pfn lf nonem isem th4 occ <<EOF
$spec
EOF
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
    "$tmp/bin_$tag" "$occ" > "$tmp/out" 2>/dev/null
    rc=$?
    sed 's/^/  /' "$tmp/out"
    if [ "$rc" -eq 0 ]; then
        echo "ATTACK $id $tag CONFIRMED: 1-signature exact secret-key recovery and universal forgery on H3_final realloc failure"
    else
        echo "NOT CONFIRMED $id $tag: see output above"
        status=1
    fi
done
exit "$status"
