#!/bin/sh
# kex-01 (ADKEX): the embedded DKEM key generation ignores the status of dke_hash_g, a void wrapper around
# the contest pseudoXOF that expands the coins in place. One failed helper allocation in kex_init_b (static
# key) or kex_generate_pass1_msg_a (ephemeral key) publishes the raw DRNG coins as rho and samples the
# secret from an unwritten noise seed, and every call returns its normal code. Checks the cited lines in
# the reference, optimized and AArch64 trees, builds the three reference sets (gcc -O2, Makefile defines)
# and runs N fresh processes per call (default 8; NGCC_LONG=1: 30). Requires the coins in the published
# key, unchanged status codes and agreeing session keys in every faulted run; reports how many noise-seed
# bytes vary between runs. Control: no failure.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-01-6
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id (key generation): $1"; exit 1; }
N=8; [ "${NGCC_LONG:-0}" = 1 ] && N=30
impl=kex-01/Implementations
for n in 128 256 512; do
    for d in "$impl"/Reference_Implementation/ADKEX-$n "$impl"/Optimized_Implementation/ADKEX-$n "$impl"/Additional_Implementation/AArch64_NEON/ADKEX-$n; do
        grep -Fq '    dke_hash_g(buffer, DKE_SEEDBYTES, buffer);' "$d/dkecpa.c" &&
        grep -Fq '    pseudoXOF(seed_bytes * 8 * 2, seed, seed_bytes * 8, out64);' "$d/dke_hash.c" || bad "$d differs from the archive"
    done
done
echo 'source: the ADKEX trees expand the key-generation coins in place through a void pseudoXOF wrapper'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
vary() { awk -F'sigma:' '{ n = split($2, c, " "); for (i = 1; i <= n; i++) { if (NR == 1) f[i] = c[i]; else if (f[i] != c[i]) d[i] = 1 } }
                         END { k = 0; for (i in d) k++; print k " of " n }' "$1"; }
fail=0
for n in 128 256 512; do
    D="$impl/Reference_Implementation/ADKEX-$n"; S=
    for f in sm3 dke_sm3 dke_hash reduce ntt poly polyvec random_sampling dke_utils packing verify dkecpa dkecca \
             drng auxfunc adkex_derand KEX_AlgorithmInstance; do S="$S $D/$f.c"; done
    # shellcheck disable=SC2086
    gcc -O2 -std=gnu11 -w -fcommon -fno-strict-aliasing -fwrapv -D_GNU_SOURCE -DADKEX_MODE=$n -DDKE_MODE=$n \
        -DDKE_HASH=0 -DDKE_RANDOM=0 -DDKE_FORCE_SCALAR -I"$D" -Wl,--wrap=malloc,--wrap=pseudoXOF -o "$scratch/w$n" \
        "$here/reproduce_keygen_hash_g.c" $S -lm 2>"$scratch/cc" || { cat "$scratch/cc"; bad "ADKEX-$n build failed"; }
    ctl=$("$scratch/w$n" 0 1 2>/dev/null); crc=$(printf '%s\n' "$ctl" | sed 's/.* rc=\([^ ]*\) .*/\1/')
    case "$ctl" in "faults=0 rc=$crc agree=1 initb_coins_in_pkB=0 pass1_coins_in_m1=0 sigma:"*) ;; *) bad "ADKEX-$n control: $ctl" ;; esac
    for w in 1 2; do
        : >"$scratch/f"; i=1; while [ $i -le $N ]; do "$scratch/w$n" $w $i 2>/dev/null >>"$scratch/f"; i=$((i + 1)); done
        if [ $w = 1 ]; then call=kex_init_b; want="faults=1 rc=$crc agree=1 initb_coins_in_pkB=1 pass1_coins_in_m1=0 sigma:"
        else call=kex_generate_pass1_msg_a; want="faults=1 rc=$crc agree=1 initb_coins_in_pkB=0 pass1_coins_in_m1=1 sigma:"; fi
        ok=$(grep -cF "$want" "$scratch/f")
        echo "ADKEX-$n $call: rc as unfaulted ($crc), coins published, sessions agree: $ok/$N; noise-seed bytes that vary between runs: $(vary "$scratch/f")"
        if [ "$ok" -eq "$N" ]; then
            echo "ATTACK $id ADKEX-$n $call key generation CONFIRMED: one failed dke_hash_g allocation publishes the DRNG coins as rho and samples the key from an unwritten noise seed, with normal status codes"
        else echo "NOT CONFIRMED $id (key generation): ADKEX-$n $call"; fail=1; fi
    done
done
exit $fail
