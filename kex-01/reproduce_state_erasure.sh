#!/bin/sh
# kex-01-7: kex_derive_ss_a leaves st_A = sk_e || ss_s || m1 in the
# caller's buffer, although Figure 1 (physical p. 24) ends the initiator's
# run with "erase sk_e, m1". Builds each reference level with the Makefile's
# sources and defines, runs eight honest sessions through the KEX API, and
# re-derives ss_A from a later copy of st_A; zeroing sk_e and m1 in the copy
# is the control. Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-01-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kex-01/Implementations
for d in "$impl"/*/ADKEX-* "$impl"/Additional_Implementation/*/ADKEX-*; do
    [ -f "$d/adkex_derand.c" ] || continue
    grep -Fq '    const uint8_t sta[ADKEX_STA_MAX_BITS / 8],' "$d/adkex_derand.c" &&
    grep -Fq '    memset(kdf_in, 0, sizeof kdf_in);' "$d/adkex_derand.c" || bad "$d differs from the archive"
    ! grep -Eq 'memset\((sta|stb)[,)]' "$d/adkex_derand.c" || bad "$d clears the state"
    if [ -f "$d/KEX_AlgorithmInstance.c" ]; then
        grep -Fq '    ADKEX_derive_ss_a(ssa, mb, sta, pkb);' "$d/KEX_AlgorithmInstance.c" || bad "$d wrapper differs"
        ! grep -Eq 'memset\((sta|stb)[,)]' "$d/KEX_AlgorithmInstance.c" || bad "$d wrapper clears the state"
    fi
done
command -v pdftotext >/dev/null 2>&1 &&
    { pdftotext -f 24 -l 24 -layout kex-01/kex-01-spec.pdf - | grep -Fq 'erase ske , m1' || bad 'Figure 1 text not found'; } &&
    echo 'spec: Figure 1 (physical p. 24) ends the initiator run with "erase sk_e, m1"'
echo 'source: derive_ss_a reads st_A through a const pointer; no tree clears sta or stb'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for N in 128 256 512; do
    D="$impl/Reference_Implementation/ADKEX-$N"; S=
    for f in sm3 dke_sm3 dke_hash reduce ntt poly polyvec random_sampling dke_utils packing verify dkecpa dkecca \
             drng auxfunc adkex_derand KEX_AlgorithmInstance; do S="$S $D/$f.c"; done
    # shellcheck disable=SC2086
    gcc -O2 -std=gnu11 -w -fcommon -fno-strict-aliasing -fwrapv -D_GNU_SOURCE -DADKEX_MODE=$N -DDKE_MODE=$N \
        -DDKE_HASH=0 -DDKE_RANDOM=0 -DDKE_FORCE_SCALAR -I"$D" -o "$scratch/era$N" \
        "$here/reproduce_state_erasure.c" $S -lm 2>"$scratch/cc" || { cat "$scratch/cc"; bad "ADKEX-$N build failed"; }
    out=$("$scratch/era$N") || bad "ADKEX-$N run failed"
    printf '%s\n' "$out" | sed "s/^/ADKEX-$N: /"
    for w in 'honest ss_A==ss_B 8/8' 'st_A unchanged by kex_derive_ss_a 8/8' \
             'retained st_A + m2 + pk_B gives ss_A 8/8' 'control: after erasing sk_e and m1, ss_A not derived 8/8'; do
        printf '%s\n' "$out" | grep -Fqx -- "$w" || bad "ADKEX-$N: missing '$w'"
    done
    echo "ATTACK $id ADKEX-$N CONFIRMED: st_A is unchanged after kex_derive_ss_a in 8/8 sessions and re-derives the session key with public m2 and pk_B"
done
exit 0
