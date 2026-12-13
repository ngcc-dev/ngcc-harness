#!/bin/sh
# sign-11-11: at n > 32 FlexTree's tweakable hash, PRF and PORS index hash
# call the contest pseudoXOF and drop its status. One failed allocation while
# a layer D-2 subtree is built gives a valid signature whose top-layer WOTS
# key signs a non-canonical root, the precondition for grafting.
#
# Checks the n > 32 branches in all sixteen trees, then builds the
# FlexTree-384f reference with the harness flags and malloc wrapped, signs one
# message honestly and then again with one WOTS-chain allocation failing at
# each of 4 leaves of the layer D-2 subtree (same DRBG state). Each faulted
# signature must verify and carry a different top-layer one-time signature
# under the same WOTS key. About 30 seconds. NGCC_LONG=1 uses 8 positions and
# runs the grafting forgery (about 4 minutes), then 4 positions at 512f.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-11-11
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
impl=sign-11/Implementations
n=0
for d in "$impl"/*_Implementation/Flextree-*; do
    grep -Fq '        pseudoXOF(out_len_bits, buf, in_len_bits, out);' "$d/thash_sm3_simple.c" &&
        grep -Fq '        pseudoXOF(out_len_bits, buf, in_len_bits, out);' "$d/hash_sm3.c" &&
        grep -Fq '    pseudoXOF((unsigned long long)sizeof(hpors) * 8u,' "$d/pors_fp.c" &&
        grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" && n=$((n + 1))
done
[ "$n" = 16 ] || bad "unchecked pseudoXOF calls found in $n of 16 trees"
echo "source: thash, prf_addr and pors_hpors_mod drop the pseudoXOF status in all 16 trees (taken when SPX_N > 32)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
run() {   # set npos [FORGE]
    src="$impl/Reference_Implementation/Flextree-$1"
    srcs=$(ls "$src"/*.c | grep -v -e '/KAT_SIG\.c$' -e '/SIG_AlgorithmInstance\.c$')
    # shellcheck disable=SC2086
    gcc -O2 -fPIC -std=gnu11 -w -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -I"$src" \
        -o "$tmp/w$1" "$here/reproduce_thash_alloc_graft.c" $srcs -Wl,--wrap=malloc -lm >"$tmp/cc" 2>&1 ||
        { cat "$tmp/cc"; bad "Flextree-$1 build failed"; }
    if [ -n "${3:-}" ]; then out=$(FORGE=1 "$tmp/w$1" "$2" 2>/dev/null); else out=$("$tmp/w$1" "$2" 2>/dev/null); fi
    printf '%s\n' "$out"
    case "$out" in *"RESULT=OK ($2 of $2 faults"*) ;; *) bad "Flextree-$1: not every fault gave a valid non-canonical signature";; esac
    echo "ATTACK $id Flextree-$1 CONFIRMED: $2 of $2 single allocation failures returned 0 with a valid signature whose top-layer WOTS key signed a non-canonical root"
    if [ -n "${3:-}" ]; then
        case "$out" in *FORGERY=OK*) echo "ATTACK $id Flextree-$1 CONFIRMED: grafted signature on a never-signed message verifies under the victim key";;
            *) bad "Flextree-$1: grafting forgery did not complete";; esac
    fi
}
if [ "${NGCC_LONG:-0}" = 1 ]; then run 384f 8 forge; run 512f 4; else run 384f 4; fi
exit 0
