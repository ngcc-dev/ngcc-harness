#!/bin/sh
# sign-05: new_hash_update (random_oracle.c) returns without copying its input when the realloc that
# grows its buffer fails. hash_mu absorbs the message last, so mu becomes the value for the empty
# message, and a signature on "" verifies for a long message.
#
# 1. Source check: the silent return in all 28 reference and optimized copies of random_oracle.c, and
#    the message as the last H2_update of hash_mu in all 28 trees.
# 2. For each reference set, a driver linked with the unmodified sources, the flags of the set's
#    submitted Makefile (default NDEBUG=1) and -Wl,--wrap=realloc signs "" once, then fails the one
#    realloc that would hold a 1 MiB message M: the signature on "" verifies for M and for M with a bit
#    flipped; a signer whose realloc fails returns 0 with a signature that verifies for "" only.
#    Control: without the failure the signature on "" is rejected for M.
#    By default the seven fast ("f") sets run, about 30 seconds; the "s" sets share random_oracle.c and
#    hash_mu (source check above). NGCC_LONG=1 runs all 14 sets and adds the check for
#    sm4th_d3_128f_loose and vistrutith_d3_512f with a 300 MiB message, RLIMIT_AS and no injected
#    failure (about 2 minutes and 1.2 GB of memory).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-05-8
cand=sign-05
cc=${CC:-gcc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }

top=$cand/Implementations
ref=$top/Reference_Implementation
fsets="sm4th_d3_128f_loose sm4th_d3_128f_tight sm4th_em_d2_128f_loose sm4th_em_d2_128f_tight
ublockith_d3_256f ublockith_em_d3_256f vistrutith_d3_512f"
ssets="sm4th_d3_128s_loose sm4th_d3_128s_tight sm4th_em_d2_128s_loose sm4th_em_d2_128s_tight
ublockith_d3_256s ublockith_em_d3_256s vistrutith_d3_512s"

n=0
for d in "$ref"/*/ "$top"/Optimized_Implementation/*/; do
    grep -qF 'void new_hash_update(new_hash_context_t* ctx, const uint8_t* input, size_t input_bytes_len) {' "$d/random_oracle.c" &&
    grep -A2 -F 'uint8_t* new_buf = realloc(ctx->buffer, new_cap);' "$d/random_oracle.c" | grep -qF 'return;' &&
    grep -A2 -F 'H2_update(&h1_ctx, msg, msglen);' "$d/sig_impl.c" | grep -qF 'H2_0_final(params, &h1_ctx, mu);' &&
    n=$((n + 1))
done
if [ "$n" -ne 28 ]; then
    echo "NOT CONFIRMED $id: silent realloc return or message update found in $n of 28 trees"; exit 1
fi
echo "source: new_hash_update returns without copying when realloc fails (random_oracle.c), and msg is the last H2_update before H2_0_final in hash_mu (sig_impl.c), in all 14 reference and 14 optimized trees"

if [ "${NGCC_LONG:-0}" = 1 ]; then run_sets="$fsets $ssets"; else run_sets=$fsets; fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

build() {
    s=$1; d="$ref/$s"
    common="auxfunc.c bavc.c compat.c drng.c fields.c params.c prg.c random_oracle.c sig_impl.c universal_hashing.c utils.c vole.c"
    sm4="owf.c sm4_witness.c sm4th_sm4_128.c utils_sm4/sm4_affine.c utils_sm4/sm4_core.c utils_sm4/sm4_ecb.c utils_sm4/sm4_sbox.c"
    ublock="owf.c utils_ublock/sig_impl_ublock.c utils_ublock/ublock_affine.c utils_ublock/ublock_constraints.c
            utils_ublock/ublock_core.c utils_ublock/ublock_ecb.c utils_ublock/ublock_witness.c utils_ublock/ublockith_ublock_256.c"
    vis="utils_vistrutah/sig_impl_vistrutith.c utils_vistrutah/vistrutah.c utils_vistrutah/vistrutith_constraints.c
         utils_vistrutah/vistrutith_vistrutah_512.c utils_vistrutah/vistrutith_witness.c"
    ballet="utils_ballet/Ballet256256_coreE.c"
    bdef="-DUSE_BALLET=1 -DHAVE_BALLET_CORE=1"
    # Sources and CFLAGS of the set's submitted Makefile, with its default NDEBUG=1 (-DNDEBUG -O3, plus
    # -flto=auto for the SM4th sets); hard-coded because the harness copy lacks those Makefiles.
    case $s in
        sm4th_d3_*_loose) srcs="$sm4 sig_timing.c"; inc=utils_sm4; defs="-DSM4_SBOX_TABLE"; lto=-flto=auto ;;
        sm4th_d3_*_tight) srcs="$sm4 sig_timing.c $ballet"; inc="utils_ballet utils_sm4"; defs="-DSM4_SBOX_TABLE $bdef"; lto=-flto=auto ;;
        sm4th_em_*_loose) srcs=$sm4; inc=utils_sm4; defs="-DSM4_SBOX_TABLE"; lto=-flto=auto ;;
        sm4th_em_*_tight) srcs="$sm4 $ballet"; inc="utils_ballet utils_sm4"; defs="-DSM4_SBOX_TABLE $bdef"; lto=-flto=auto ;;
        ublockith_*) srcs="$ublock $ballet"; inc="utils_ballet utils_ublock"; defs=$bdef; lto= ;;
        vistrutith_*) srcs=$vis; inc=utils_vistrutah; defs="-DSBOX_TABLE"; lto= ;;
    esac
    files=""; for f in $common $srcs "$s.c" "${s}_AlgorithmInstance.c"; do files="$files $d/$f"; done
    incs="-I$d"; for i in $inc; do incs="$incs -I$d/$i"; done
    # shellcheck disable=SC2086
    "$cc" -O2 -std=gnu11 -w -I"$d" -c -o "$tmp/drv$s.o" "$here/reproduce_dropped_message.c" > "$tmp/build$s.log" 2>&1 &&
    "$cc" -O2 -std=c11 -pedantic -w $incs -include "$d/fallbacks.h" $defs -DNDEBUG -O3 $lto -Wl,--wrap=realloc \
        -o "$tmp/t$s" "$tmp/drv$s.o" $files -lm >> "$tmp/build$s.log" 2>&1
}
set -- $run_sets
while [ $# -gt 0 ]; do
    for k in 1 2 3; do
        [ $# -gt 0 ] || break
        build "$1" &
        shift
    done
    wait
done

status=0
for s in $run_sets; do
    if [ ! -x "$tmp/t$s" ]; then
        cat "$tmp/build$s.log"; echo "NOT CONFIRMED $id $s: build failed"; status=1; continue
    fi
    "$tmp/t$s" "$s" > "$tmp/out" 2>/dev/null
    rc=$?
    sed 's/^/  /' "$tmp/out"
    if [ "$rc" -eq 0 ]; then
        echo "ATTACK $id $s CONFIRMED: with the message buffer's realloc failed, one signature on \"\" verifies for a 1 MiB message and its one-bit variant"
    else
        echo "NOT CONFIRMED $id $s: see output above"; status=1
    fi
done
if [ "${NGCC_LONG:-0}" = 1 ]; then
    for s in sm4th_d3_128f_loose vistrutith_d3_512f; do
        [ -x "$tmp/t$s" ] || continue
        "$tmp/t$s" "$s" rlimit > "$tmp/out" 2>/dev/null
        rc=$?
        sed 's/^/  /' "$tmp/out"
        if [ "$rc" -eq 0 ]; then
            echo "ATTACK $id $s CONFIRMED (RLIMIT_AS, 300 MiB message, no injection)"
        else
            echo "NOT CONFIRMED $id $s (RLIMIT_AS): see output above"; status=1
        fi
    done
fi
exit "$status"
