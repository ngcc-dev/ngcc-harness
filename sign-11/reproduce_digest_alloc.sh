#!/bin/sh
# sign-11-9: at every n FlexTree's message digest (hash_message_digest) and
# PORS index hash (pors_hpors_mod) call the contest pseudoXOF and drop its
# status, so a failed allocation inside pseudoXOF leaves the digest or the
# index hash unwritten while signing returns 0.
#
# Checks both call sites in all sixteen trees, then builds the
# FlexTree-160f reference (n = 20) with the harness flags and malloc and
# pseudoXOF wrapped, records every pseudoXOF call of one signature, and fails
# the input copy of each call in turn with the DRBG re-seeded to the control's
# state. Every failure must fire and no call may return an error; the failed
# digest must give a success return with a signature that does not verify.
# About 20 seconds on 28 cores.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-11-9
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
impl=sign-11/Implementations
n=0
for d in "$impl"/*_Implementation/Flextree-*; do
    grep -Fq '    pseudoXOF(out_len_bits, buf, in_len_bits, buf_out);' "$d/hash_sm3.c" &&
        grep -Fq '    pseudoXOF((unsigned long long)sizeof(hpors) * 8u,' "$d/pors_fp.c" &&
        grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" && n=$((n + 1))
done
[ "$n" = 16 ] || bad "unchecked digest and index-hash pseudoXOF calls found in $n of 16 trees"
echo "source: hash_message_digest and pors_hpors_mod drop the pseudoXOF status in all 16 trees (at every n)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
src="$impl/Reference_Implementation/Flextree-160f"
srcs=$(ls "$src"/*.c | grep -v -e '/KAT_SIG\.c$' -e '/SIG_AlgorithmInstance\.c$')
# shellcheck disable=SC2086
gcc -O2 -fPIC -std=gnu11 -w -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -I"$src" \
    -o "$tmp/w" "$here/reproduce_digest_alloc.c" $srcs -Wl,--wrap=malloc,--wrap=pseudoXOF -lm >"$tmp/cc" 2>&1 ||
    { cat "$tmp/cc"; bad "Flextree-160f build failed"; }
out=$("$tmp/w" 2>/dev/null)
printf '%s\n' "$out"
case "$out" in *RESULT=OK*) ;; *) bad "Flextree-160f: a failure did not fire, returned an error, or the digest failure gave no invalid success";; esac
echo "ATTACK $id Flextree-160f CONFIRMED: a failed pseudoXOF allocation in the message digest returns 0 with a signature that does not verify; index-hash failures never return an error"
exit 0
