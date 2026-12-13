#!/bin/sh
# kex-04 (DKEX): the ephemeral DKE key generation in kex_generate_pass1_msg_a ignores the status of
# dke_hash_g, a void wrapper around the contest pseudoXOF that expands the coins in place. One failed
# helper allocation publishes the raw DRNG coins as rho in m1 and samples the ephemeral secret from an
# unwritten noise seed, and every call returns its normal code. The ML-DSA static keys of kex_init_b do
# not reach this code (negative control). Checks the cited lines in the reference, optimized and AArch64
# trees, builds the three reference sets with the ML-DSA defines (gcc -O2) and runs N fresh processes
# (default 8; NGCC_LONG=1: 30); reports how many noise-seed bytes vary between runs. Control: no failure.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-04-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id (key generation): $1"; exit 1; }
N=8; [ "${NGCC_LONG:-0}" = 1 ] && N=30
impl=kex-04/Implementations
for n in 128 256 512; do
    for d in "$impl"/Reference_Implementation/DKEX-$n "$impl"/Optimized_Implementation/DKEX-$n "$impl"/Additional_Implementation/AArch64_NEON/DKEX-$n; do
        grep -Fq '    dke_hash_g(buffer, DKE_SEEDBYTES, buffer);' "$d/dkecpa.c" &&
        grep -Fq '    pseudoXOF(seed_bytes * 8 * 2, seed, seed_bytes * 8, out64);' "$d/dke_hash.c" || bad "$d differs from the archive"
    done
done
echo 'source: the DKEX trees expand the ephemeral key-generation coins in place through a void pseudoXOF wrapper'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for v in 128:2 256:5 512:5; do
    n=${v%:*}; lv=${v#*:}; D="$impl/Reference_Implementation/DKEX-$n"; o="$scratch/o$n"; mkdir -p "$o"
    CF="-std=c99 -O2 -w -fcommon -DDKE_FORCE_SCALAR -DADKEX_MODE=$n -DDKE_MODE=$n -DDKE_HASH=0 -DDKE_RANDOM=0 -DADKEX_SIG_BACKEND_MLDSA -DADKEX_SIG_MLDSA_LEVEL=$lv -DDILITHIUM_MODE=$lv"
    {
        for f in sm3 dke_sm3 dke_hash reduce ntt poly polyvec random_sampling dke_utils packing verify dkecpa drng auxfunc; do
            gcc $CF -c "$D/$f.c" -o "$o/core_$f.o" || exit 1; done
        for f in fips202 ntt packing poly polyvec reduce rounding sign symmetric-shake; do
            gcc $CF -I"$D/dilithium" -c "$D/dilithium/$f.c" -o "$o/dil_$f.o" || exit 1; done
        for f in adkex_derand adkex_sig_mldsa KEX_AlgorithmInstance randombytes; do
            gcc $CF -I"$D" -I"$D/dilithium" -c "$D/$f.c" -o "$o/lay_$f.o" || exit 1; done
        gcc $CF -D_GNU_SOURCE -I"$D" -c "$here/reproduce_keygen_hash_g.c" -o "$o/drv.o" &&
        gcc "$o"/*.o -Wl,--wrap=malloc,--wrap=pseudoXOF -o "$scratch/w$n" -lm
    } >"$scratch/b$n.log" 2>&1 &
done
wait
vary() { awk -F'sigma:' '{ n = split($2, c, " "); for (i = 1; i <= n; i++) { if (NR == 1) f[i] = c[i]; else if (f[i] != c[i]) d[i] = 1 } }
                         END { k = 0; for (i in d) k++; print k " of " n }' "$1"; }
fail=0
for n in 128 256 512; do
    [ -x "$scratch/w$n" ] || { cat "$scratch/b$n.log"; bad "DKEX-$n build failed"; }
    ctl=$("$scratch/w$n" 0 1 2>/dev/null); crc=$(printf '%s\n' "$ctl" | sed 's/.* rc=\([^ ]*\) .*/\1/')
    case "$ctl" in "faults=0 rc=$crc agree=1 initb_coins_in_pkB=0 pass1_coins_in_m1=0 sigma:"*) ;; *) bad "DKEX-$n control: $ctl" ;; esac
    neg=$("$scratch/w$n" 1 1 2>/dev/null)
    case "$neg" in "faults=0 rc=$crc agree=1 "*) ;; *) bad "DKEX-$n kex_init_b negative control: $neg" ;; esac
    : >"$scratch/f"; i=1; while [ $i -le $N ]; do "$scratch/w$n" 2 $i 2>/dev/null >>"$scratch/f"; i=$((i + 1)); done
    ok=$(grep -cF "faults=1 rc=$crc agree=1 initb_coins_in_pkB=0 pass1_coins_in_m1=1 sigma:" "$scratch/f")
    echo "DKEX-$n kex_generate_pass1_msg_a: rc as unfaulted ($crc), coins published in m1, sessions agree: $ok/$N; noise-seed bytes that vary between runs: $(vary "$scratch/f"); kex_init_b (ML-DSA) makes no such allocation"
    if [ "$ok" -eq "$N" ]; then
        echo "ATTACK $id DKEX-$n ephemeral key generation CONFIRMED: one failed dke_hash_g allocation publishes the DRNG coins as rho and samples the ephemeral key from an unwritten noise seed, with normal status codes"
    else echo "NOT CONFIRMED $id (key generation): DKEX-$n"; fail=1; fi
done
exit $fail
