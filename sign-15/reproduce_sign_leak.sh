#!/bin/sh
# sign-15-19: sig_sign allocates buf = calloc(CRHBYTES + m_len_bytes, 1)
# (SIG_lwrdsa*.c:285; :284 in reference lwrdsa512) for CRH(tr || m) and never
# frees it; sig_verify frees the same buffer on both exits.
# Checks the source in all eight trees, then builds each with its Makefile
# optimisation flags (no LTO) and malloc/calloc/free wrapped: 100 signatures
# of a 100-byte message must leave 100 blocks of 148 bytes; 100 verifications
# (accepting and rejecting) must leave none.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-15-19: gcc unavailable'; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo 'SKIP sign-15-19: CPU lacks avx2'; exit 77; }
bad() { echo "NOT CONFIRMED sign-15-19: $1"; exit 1; }
drv=$here/reproduce_sign_leak.c
impl=sign-15/Implementation
for t in Reference Optimized; do for L in 128 192 256 512; do
    f=$impl/${t}_Implementation/lwrdsa$L/SIG_lwrdsa$L.c
    [ -f "$f" ] || bad "$f not found"
    sg=$(sed -n '/^int sig_sign/,/^}/p' "$f"); vf=$(sed -n '/^int sig_verify/,/^}/p' "$f")
    echo "$sg" | grep -Fq 'buf = (unsigned char *)calloc(CRHBYTES + m_len_bytes, sizeof(unsigned char));' &&
        ! echo "$sg" | grep -q 'free(' && [ "$(echo "$vf" | grep -c 'free(buf)')" = 2 ] || bad "$f differs from the archive"
done; done
echo 'source: sig_sign allocates CRHBYTES + m_len_bytes and calls free on nothing, in all eight trees'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for t in Reference Optimized; do for L in 128 192 256 512; do
    fl='-O2 -std=c99'; [ $t = Optimized ] && fl='-O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99'
    (cd "$impl/${t}_Implementation/lwrdsa$L" && gcc $fl -w -I. -Wl,--wrap=calloc,--wrap=malloc,--wrap=free \
        -o "$scratch/$t$L" "$drv" SIG_lwrdsa$L.c polyvec.c packing.c poly.c rounding.c auxfunc.c drng.c) >"$scratch/c$t$L" 2>&1 &
done; done
wait
for t in Reference Optimized; do for L in 128 192 256 512; do
    [ -x "$scratch/$t$L" ] || { cat "$scratch/c$t$L"; bad "$t lwrdsa$L build failed"; }
    out=$("$scratch/$t$L") || bad "$t lwrdsa$L run failed"
    echo "$t lwrdsa$L:$out" | sed 's/;  */; /g'
    echo "$out" | grep -q '100/100 signed; after 100 signatures: 100 blocks, 14800 bytes left; after 100 verifications: 0 blocks, 0 bytes left;' ||
        bad "$t lwrdsa$L counts differ"
    echo "$out" | grep -q ' [1-9][0-9]*/100 accepted' || bad "$t lwrdsa$L: no verification accepted"
done; done
echo 'ATTACK sign-15-19 all eight ATLAS trees CONFIRMED: every sig_sign call leaks CRHBYTES + m_len_bytes bytes; sig_verify leaks nothing'
exit 0
