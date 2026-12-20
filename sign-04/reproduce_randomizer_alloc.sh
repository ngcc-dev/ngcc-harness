#!/bin/sh
# sign-04-5: gen_message_random and hash_message return without writing their
# outputs when their buffers (every n) or the contest pseudoXOF (the randomizer
# at n > 32, the digest at every n) cannot allocate.
#
# Checks the silent returns in all sixteen trees, then builds the
# CEDRUSALPHA-160f and -384f references with the harness flags and malloc
# wrapped, and signs a 1000-byte message honestly and with allocations failing.
# With only the randomizer's buffer failing (into buffers prefilled with 0xCC
# and 0x00; at 384f also its pseudoXOF copy), signing must return 0 with R equal
# to the prefill and a signature that verifies, and is rejected for another
# message. With both message-sized buffers failing, as a long message would, or
# with the digest's pseudoXOF copy failing, signing must return 0 with a
# signature that does not verify. About 30 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-04-5
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
impl=sign-04/Implementations
n=0
for d in "$impl"/*_Implementation/CEDRUSALPHA-*; do
    [ "$(grep -A2 'malloc(total_bytes);' "$d/hash_sm3.c" | grep -c '^[[:space:]]*return;')" = 2 ] &&
        grep -Fq '        pseudoXOF(out_len_bits, buf, in_len_bits, R);' "$d/hash_sm3.c" &&
        grep -Fq '    pseudoXOF(out_len_bits, buf, in_len_bits, buf_out);' "$d/hash_sm3.c" && n=$((n + 1))
done
[ "$n" = 16 ] || bad "silent returns found in $n of 16 trees"
echo "source: gen_message_random and hash_message return silently on a failed allocation, and drop the pseudoXOF status, in all 16 trees"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
build() {
    src="$impl/Reference_Implementation/CEDRUSALPHA-$1"
    srcs=$(ls "$src"/*.c | grep -v -e '/KAT_SIG\.c$' -e '/SIG_AlgorithmInstance\.c$')
    # shellcheck disable=SC2086
    gcc -O2 -fPIC -std=gnu11 -w -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -DALPHA -I"$src" \
        -o "$tmp/w$1" "$here/reproduce_randomizer_alloc.c" $srcs -Wl,--wrap=malloc -lm >"$tmp/cc$1" 2>&1 &&
        "$tmp/w$1" >"$tmp/out$1" 2>/dev/null
    echo $? >"$tmp/rc$1"
}
build 160f & build 384f & wait
for s in 160f 384f; do
    [ -x "$tmp/w$s" ] || { cat "$tmp/cc$s"; bad "CEDRUSALPHA-$s build failed"; }
    cat "$tmp/out$s"
    [ "$(cat "$tmp/rc$s")" = 0 ] || bad "CEDRUSALPHA-$s: a faulted signature did not keep the prefill as R or did not verify"
    echo "CONFIRMED $id CEDRUSALPHA-$s: with only the randomizer allocation failing, signing returned 0 and a valid signature whose R is the caller's buffer content"
    grep -q '^both message-sized buffers fail: sign rc=0 .* verify=-1$' "$tmp/out$s" &&
        grep -q 'success with a valid signature 0, success with an invalid signature 1$' "$tmp/out$s" ||
        bad "CEDRUSALPHA-$s: a failed digest did not give a success return with an invalid signature"
    echo "CONFIRMED $id CEDRUSALPHA-$s: with the digest's buffer or pseudoXOF copy failing, signing returned 0 and a signature that does not verify"
done
exit 0
