#!/bin/sh
# kem-11-3 (extension): COMPASS-KEM key generation ignores the status of its in-place hash_g (contest pseudohash).
# One failed helper allocation makes kem_keygen return 0 with a working key pair whose secret is
# sampled from K || 31 stale stack bytes. Builds the four reference trees with the candidate Makefile
# flags (-O3 -fomit-frame-pointer, gcc) and malloc wrapped, runs N fresh processes with different DRBG
# seeds (default 16; NGCC_LONG=1: 64) and counts the noise-seed bytes that vary between them. Requires
# rc 0, a working key pair and a secret recomputed from the stale seed in every faulted run, and at -256,
# -384 and -512 fewer than level/8 varying bytes (a seed space below the level; byte 0 is always the
# constant K, so -256 has at most 2^248 seeds in any build); -128 depends on the build and is reported
# only. Control: unfaulted runs.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-11-3
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id (key generation): $1"; exit 1; }
N=16; [ "${NGCC_LONG:-0}" = 1 ] && N=64
I="kem-11/Implementations and Test_Vectors/Implementations"
for l in 128 256 384 512; do
    for t in Reference_Implementation Optimized_Implementation; do
        d="$I/$t/COMPASS-KEM-$l"
        grep -Fq '  hash_g(buf, buf, COMPASS_KEM_SYMBYTES+1);' "$d/indcpa.c" &&
        grep -Fq '  pseudohash(512, (const unsigned char *)(IN), (unsigned long long)(INBYTES) * 8, (OUT))' "$d/symmetric.h" ||
            bad "$d differs from the archive"
    done
    d="$I/Reference_Implementation/COMPASS-KEM-$l"
    grep -Fq '  buf[COMPASS_KEM_SYMBYTES] = COMPASS_KEM_K;' "$d/indcpa.c" &&
    grep -Fq '    poly_getnoise_eta1(&skpv.vec[i], noiseseed, nonce++);' "$d/indcpa.c" || bad "$d differs from the archive"
    # the per-directory Makefile (absent from the public harness copy) names the flags used below
    [ ! -f "$d/Makefile" ] || grep -Fq -- '-O3 -fomit-frame-pointer' "$d/Makefile" || bad "$d/Makefile differs from the archive"
done
echo 'source: all eight trees hash the key-generation seed in place with an unchecked pseudohash'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
fail=0
for l in 128 256 384 512; do
    d="$I/Reference_Implementation/COMPASS-KEM-$l"
    (cd "$d" && gcc -O3 -fomit-frame-pointer -w -DSECURITY_LEVEL=$l -I. -Wl,--wrap=malloc,--wrap=pseudohash \
        -o "$scratch/w$l" "$here/reproduce_keygen_stale_seed.c" kem.c indcpa.c polyvec.c poly.c ntt.c cbd.c reduce.c \
        verify.c drng.c auxfunc.c symmetric-shake.c KEM_AlgorithmInstance.c) 2>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "COMPASS-KEM-$l build failed"; }
    : >"$scratch/f"; : >"$scratch/c"
    i=1; while [ $i -le $N ]; do "$scratch/w$l" 1 $i 2>/dev/null >>"$scratch/f"; "$scratch/w$l" 0 $i 2>/dev/null >>"$scratch/c"; i=$((i + 1)); done
    ok=$(grep -c '^rc=0 faults=1 hash_rc=-[0-9]* roundtrip=1 sk_from_stale_seed=1 seed:' "$scratch/f")
    cok=$(grep -c '^rc=0 faults=0 hash_rc=0 roundtrip=1 sk_from_stale_seed=1 seed:' "$scratch/c")
    v=$(awk -F'seed:' '{ n = split($2, c, " "); for (i = 1; i <= n; i++) { if (NR == 1) f[i] = c[i]; else if (f[i] != c[i]) d[i] = 1 } }
                        END { k = 0; for (i in d) k++; print k }' "$scratch/f")
    cv=$(awk -F'seed:' '{ n = split($2, c, " "); for (i = 1; i <= n; i++) { if (NR == 1) f[i] = c[i]; else if (f[i] != c[i]) d[i] = 1 } }
                         END { k = 0; for (i in d) k++; print k }' "$scratch/c")
    echo "COMPASS-KEM-$l: faulted kem_keygen rc 0, working key pair, secret from the stale seed: $ok/$N; noise-seed bytes that vary between fresh processes: $v of 32 (at most 2^$((8 * v)) secrets); control $cok/$N, $cv bytes vary"
    [ "$cok" -eq "$N" ] && [ "$cv" -ge 30 ] || { echo "NOT CONFIRMED $id: COMPASS-KEM-$l control"; fail=1; continue; }
    if [ $l = 128 ] && [ "$ok" -eq "$N" ]; then
        echo "COMPASS-KEM-128: reported only (the number of varying bytes depends on the build and the caller)"
    elif [ "$ok" -eq "$N" ] && [ $((8 * v)) -lt $l ]; then
        echo "ATTACK $id COMPASS-KEM-$l key generation CONFIRMED: one failed hash_g allocation gives kem_keygen rc 0 with a working key pair whose secret comes from at most 2^$((8 * v)) noise seeds, below the $l-bit level"
    else echo "NOT CONFIRMED $id: COMPASS-KEM-$l ($ok/$N, $v varying bytes)"; fail=1; fi
done
exit $fail
