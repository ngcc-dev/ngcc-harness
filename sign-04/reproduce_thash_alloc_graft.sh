#!/bin/sh
# sign-04: at SPX_N > 32 CEDRUS-alpha's tweakable hash and secret-seed PRF call
# the contest pseudoXOF and drop its status. One failed allocation while a layer
# D-2 subtree is built gives a valid signature whose top-layer WOTS key signs a
# non-canonical root; with ordinary signatures through that key, anyone grafts
# signatures on new messages.
#
# Checks the n > 32 branches in all sixteen trees, then builds the
# CEDRUSALPHA-384f reference with the harness flags and malloc wrapped, signs
# one message honestly and then again with one WOTS-chain allocation failing at
# each of 8 leaves of the layer D-2 subtree (same DRNG state). Each faulted
# signature must verify and carry a different top-layer one-time signature under
# the same WOTS key. It then grafts a signature on a message the victim never
# signed, which must verify, while the attacker's ungrafted signature and the
# grafted bytes on the victim's message must not. About 30 seconds on 2 jobs
# (NGCC_JOBS). NGCC_LONG=1 also grafts at 512f and checks 2 positions at 384s
# and 512s (about 3 minutes in all).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-04-7
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
jobs=${NGCC_JOBS:-2}
impl=sign-04/Implementations
n=0
for d in "$impl"/*_Implementation/CEDRUSALPHA-*; do
    grep -Fq '        pseudoXOF(out_len_bits, buf, in_len_bits, out);' "$d/thash_sm3_simple.c" &&
        grep -Fq '        pseudoXOF(out_len_bits, buf, in_len_bits, out);' "$d/hash_sm3.c" &&
        grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" && n=$((n + 1))
done
[ "$n" = 16 ] || bad "unchecked pseudoXOF calls found in $n of 16 trees"
echo "source: thash and prf_addr drop the pseudoXOF status in all 16 trees (taken when SPX_N > 32)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
run() {   # set npos [forge]
    src="$impl/Reference_Implementation/CEDRUSALPHA-$1"
    srcs=$(ls "$src"/*.c | grep -v -e '/KAT_SIG\.c$' -e '/SIG_AlgorithmInstance\.c$')
    # shellcheck disable=SC2086
    gcc -O2 -fPIC -std=gnu11 -w -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -I"$src" \
        -o "$tmp/w$1" "$here/reproduce_thash_alloc_graft.c" $srcs -Wl,--wrap=malloc -lm >"$tmp/cc" 2>&1 ||
        { cat "$tmp/cc"; bad "CEDRUSALPHA-$1 build failed"; }
    if [ -n "${3:-}" ]; then out=$(FORGE=1 "$tmp/w$1" "$2" "$jobs" 2>/dev/null); else out=$("$tmp/w$1" "$2" "$jobs" 2>/dev/null); fi
    printf '%s\n' "$out"
    case "$out" in *"RESULT=OK ($2 of $2 faults"*) ;; *) bad "CEDRUSALPHA-$1: not every fault gave a valid non-canonical signature";; esac
    echo "CONFIRMED $id CEDRUSALPHA-$1: $2 of $2 single allocation failures returned 0 with a valid signature whose top-layer WOTS key signed a non-canonical root"
    if [ -n "${3:-}" ]; then
        case "$out" in *FORGERY=OK*) echo "ATTACK $id CEDRUSALPHA-$1 CONFIRMED: grafted signature on a never-signed message verifies under the victim key";;
            *) bad "CEDRUSALPHA-$1: grafting forgery did not complete";; esac
    fi
}
run 384f 8 forge
if [ "${NGCC_LONG:-0}" = 1 ]; then run 512f 8 forge; run 384s 2; run 512s 2; fi
exit 0
