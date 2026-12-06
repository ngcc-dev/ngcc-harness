#!/bin/sh
# sign-15: MORNING-ATLAS discards the status of the contest pseudoXOF, which returns an error without
# writing its output when it cannot allocate its copy of the input.
#
# 1. Source check (all four reference sets): sig_verify keeps mu in an uninitialised stack array and
#    ignores the status of the pseudoXOF call that computes it; poly_uniform_gamma1m1 returns from its
#    void error branch without writing the mask polynomial.
# 2. For each reference set, a driver linked with the unmodified sources and -Wl,--wrap=malloc:
#    verify  verifies (A, sigA), then (B, sigA) while pseudoXOF's copy of tr || B fails: accepted.
#            Controls: (B, sigA) without the failure, and with the failure after verifying (C, sigC).
#    sign    signs m1, then m2 while the L mask expansions of the first attempt fail: the faulted
#            signature verifies, and the two public signatures give s1, which rebuilds a signing key
#            that signs a fresh message. With one failed expansion, one polynomial of s1 follows.
#            Control: two ordinary signatures give no short solution.
#    NGCC_LONG=1 adds the verify check with |B| = 200 MiB under RLIMIT_AS and no injected failure.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-15-20
cc=${CC:-cc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }

ref=sign-15/Implementation/Reference_Implementation
n=0
for s in 128 192 256 512; do
    d="$ref/lwrdsa$s"
    grep -qF 'unsigned char mu[CRHBYTES];' "$d/SIG_lwrdsa$s.c" &&
    grep -qF '(CRHBYTES + m_len_bytes) * 8,       // input bits' "$d/SIG_lwrdsa$s.c" &&
    grep -qF 'challenge(&cp, mu, &w1);' "$d/SIG_lwrdsa$s.c" &&
    grep -qF 'poly_uniform_gamma1m1(y.vec+i, key, nonce++); // Sampling y' "$d/SIG_lwrdsa$s.c" &&
    grep -A3 -F '/* Handle error */' "$d/poly.c" | grep -qF 'return;' &&
    grep -qF 'void poly_uniform_gamma1m1(poly *a,' "$d/poly.c" &&
    n=$((n + 1))
done
if [ "$n" -ne 4 ]; then
    echo "NOT CONFIRMED $id: unchecked digest or void sampler error branch found in $n of 4 sets"; exit 1
fi
echo "source: mu is an uninitialised stack array filled by an unchecked pseudoXOF in sig_verify, and poly_uniform_gamma1m1 returns without writing on error, in all 4 sets"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

build() {
    d="$ref/lwrdsa$1"
    # Flags of the candidate Makefile (-std=c99 -O2).
    "$cc" -O2 -std=c99 -w -I"$d" "-DATLAS_NAME=\"$1\"" -Wl,--wrap=malloc -o "$tmp/t$1" \
        "$here/reproduce_pseudoxof_status.c" "$d/SIG_lwrdsa$1.c" "$d/polyvec.c" "$d/packing.c" \
        "$d/poly.c" "$d/rounding.c" "$d/auxfunc.c" "$d/drng.c" > "$tmp/build$1.log" 2>&1
}
build 128 & build 192 & build 256 & wait
build 512

status=0
for s in 128 192 256 512; do
    if [ ! -x "$tmp/t$s" ]; then
        cat "$tmp/build$s.log"; echo "NOT CONFIRMED $id ATLAS-$s: build failed"; status=1; continue
    fi
    modes="verify sign sign1"
    [ "${NGCC_LONG:-0}" = 1 ] && modes="$modes rlimit"
    for mode in $modes; do
        case $mode in
            sign1) "$tmp/t$s" sign 1 > "$tmp/out" 2>/dev/null ;;
            *)     "$tmp/t$s" "$mode" > "$tmp/out" 2>/dev/null ;;
        esac
        rc=$?
        sed 's/^/  /' "$tmp/out"
        case $mode in
            verify) what="after verifying (A, sigA), a failed copy of tr || B makes sig_verify accept sigA for B" ;;
            rlimit) what="the same acceptance under RLIMIT_AS with a 200 MiB message, no injected failure" ;;
            sign)   what="failed mask expansions give a valid signature; with the previous one it yields s1 and a fresh-message forgery" ;;
            sign1)  what="one failed mask expansion gives one polynomial of s1" ;;
        esac
        if [ "$rc" -eq 0 ]; then
            echo "ATTACK $id ATLAS-$s CONFIRMED: $what"
        else
            echo "NOT CONFIRMED $id ATLAS-$s $mode: see output above"; status=1
        fi
    done
done
exit "$status"
