#!/bin/sh
# sign-03: gen_message_random returns without writing R when its buffer (every
# n) or, at n > 32, the contest pseudoXOF cannot allocate. The signer passes it
# the signature buffer, so R keeps what the caller's buffer held, signing
# returns 0, and the signature verifies, because the verifier reads R from it.
#
# Checks the silent return in all sixteen trees, then builds the CEDRUSC-160f
# and -384f references with the harness flags and malloc wrapped, and signs a
# 1000-byte message honestly and with only the randomizer's allocation failing,
# into buffers prefilled with 0xCC and 0x00 (at 384f also with only its
# pseudoXOF copy failing). Each faulted signature must keep the prefill as R,
# verify, and be rejected for another message. Failing both message-sized
# buffers, as a long message would, must make signing return -1. The digest's
# pseudoXOF calls are failed in turn and the outcomes counted. About 30 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-03-8
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
impl=sign-03/Implementations
n=0
for d in "$impl"/*_Implementation/CEDRUSC-*; do
    awk '/^void gen_message_random/ { g = 1 } g && /buf == NULL/ { getline; if ($0 ~ /^[ \t]*return;/) ok = 1; exit } END { exit !ok }' \
        "$d/hash_sm3.c" && grep -Fq '        pseudoXOF(out_len_bits, buf, in_len_bits, R);' "$d/hash_sm3.c" &&
        grep -Fq '    gen_message_random(sig, sk_prf, optrand, m, mlen, &ctx);' "$d/sign.c" && n=$((n + 1))
done
[ "$n" = 16 ] || bad "silent randomizer return found in $n of 16 trees"
echo "source: gen_message_random returns without writing R on a failed allocation, and drops the pseudoXOF status, in all 16 trees"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
build() {
    src="$impl/Reference_Implementation/CEDRUSC-$1"
    srcs=$(ls "$src"/*.c | grep -v -e '/KAT_SIG\.c$' -e '/SIG_AlgorithmInstance\.c$')
    # shellcheck disable=SC2086
    gcc -O2 -fPIC -std=gnu11 -w -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -I"$src" \
        -o "$tmp/w$1" "$here/reproduce_randomizer_alloc.c" $srcs -Wl,--wrap=malloc -lm >"$tmp/cc$1" 2>&1 &&
        "$tmp/w$1" >"$tmp/out$1" 2>/dev/null
    echo $? >"$tmp/rc$1"
}
build 160f & build 384f & wait
for s in 160f 384f; do
    [ -x "$tmp/w$s" ] || { cat "$tmp/cc$s"; bad "CEDRUSC-$s build failed"; }
    cat "$tmp/out$s"
    [ "$(cat "$tmp/rc$s")" = 0 ] || bad "CEDRUSC-$s: a faulted signature did not keep the prefill as R or did not verify"
    grep -q '^both message-sized buffers fail: sign rc=-1' "$tmp/out$s" || bad "CEDRUSC-$s: a message-length failure did not abort signing"
    echo "CONFIRMED $id CEDRUSC-$s: with only the randomizer allocation failing, signing returned 0 and a valid signature whose R is the caller's buffer content"
done
exit 0
