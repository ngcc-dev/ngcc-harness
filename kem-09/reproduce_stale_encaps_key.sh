#!/bin/sh
# kem-09 (stale key): CheetahKEM's kem_enc discards the status of pseudoXOF
# and copies the uninitialised stack buffer k_gamma into the shared secret and
# the coins. Called again from the same place, it returns the previous
# session's key.
#
# Checks the unchecked pseudoXOF call and the copy in all twelve trees, then
# builds each with its makefile flags and malloc wrapped so that exactly one
# allocation of the size pseudoXOF first requests for kem_enc's input fails.
# Alice encapsulates to Mallory, then to Bob with the failure: Mallory's own
# decapsulated key must equal the Alice-Bob key. Controls: no failure, and the
# failure after the stack is overwritten between the sessions.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-09-8
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

impl=kem-09/Implementations
[ -d "$impl" ] || bad "implementation tree not found"
driver="$here/reproduce_stale_encaps_key.c"
[ -f "$driver" ] || bad "driver $driver not found"
for t in Reference Optimized Additional; do
    for l in 128 256 384 512; do
        d="$impl/${t}_Implementation/Cheetah$l"
        tr -d '\r' <"$d/KEM_Cheetah.c" | grep -Fxq '    unsigned char k_gamma[SHARED_KEY_BYTES+3*SEED_BYTES];' &&
            tr -d '\r' <"$d/KEM_Cheetah.c" | grep -Fq '    status = pseudoXOF((SHARED_KEY_BYTES+3*SEED_BYTES)*8, buf, (MSG_BYTES+HASH_BYTES)*8, k_gamma); ' &&
            tr -d '\r' <"$d/KEM_Cheetah.c" | grep -Fxq '        ss[i] = k_gamma[i];' &&
            tr -d '\r' <"$d/KEM_Cheetah.c" | grep -Fxq '    indcpa_encrypt(buf, pk, k_gamma+SHARED_KEY_BYTES, ct);' &&
            tr -d '\r' <"$d/auxfunc.c" | grep -Fxq '	cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);' ||
            bad "$t Cheetah$l differs from the archive"
    done
done
echo 'source: all twelve trees leave k_gamma uninitialised and ignore pseudoXOF failures in encapsulation'

avx2=0
grep -qw avx2 /proc/cpuinfo 2>/dev/null && avx2=1
trees='Reference Optimized'
[ $avx2 = 1 ] && trees='Reference Optimized Additional'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for t in $trees; do
    case $t in   # the makefile flags of each tree (all name /usr/bin/gcc)
        Reference) f='-O3 -march=native -flto -fomit-frame-pointer' ;;
        Optimized) f='-O3 -march=native -fomit-frame-pointer' ;;
        Additional) f='-O3 -mavx2 -march=native -fomit-frame-pointer' ;;
    esac
    for l in 128 256 384 512; do
        d="$impl/${t}_Implementation/Cheetah$l"
        gcc $f -w -I"$d" -Wl,--wrap=malloc -o "$scratch/$t-$l" "$driver" "$d/auxfunc.c" "$d/drng.c" \
            "$d/mod.c" "$d/ntt.c" "$d/poly.c" "$d/KEM_Cheetah.c" >"$scratch/$t-$l.log" 2>&1 &
    done
done
wait
n=0
for t in $trees; do
    for l in 128 256 384 512; do
        b="$scratch/$t-$l"
        [ -x "$b" ] || { cat "$b.log"; bad "$t Cheetah$l build failed"; }
        out=$("$b" 2>"$scratch/err") || bad "$t Cheetah$l run failed"
        echo "$t Cheetah$l: $(echo "$out" | tr '\n' ' ')"
        [ "$(grep -c 'Memory allocation failed at .*auxfunc.c, line 489' "$scratch/err")" = 2 ] ||
            bad "$t Cheetah$l: the failed allocation was not pseudoXOF's first"
        case "$out" in *'control: rc=0,0 alloc=0 mallory_has_M=1 mallory_predicts_AB=0 bob_agrees=1'*) ;; *) bad "$t Cheetah$l control differs" ;; esac
        case "$out" in *'faulted: rc=0,0 alloc=1 mallory_has_M=1 mallory_predicts_AB=1 bob_agrees=0'*) ;; *) bad "$t Cheetah$l faulted run differs" ;; esac
        case "$out" in *'scrubbed: rc=0,0 alloc=1 mallory_has_M=1 mallory_predicts_AB=0 bob_agrees=0'*) ;; *) bad "$t Cheetah$l scrubbed run differs" ;; esac
        n=$((n + 1))
    done
done
[ $avx2 = 1 ] || echo 'additional trees not run: CPU lacks AVX2 (source checks above still cover them)'
echo "ATTACK $ID CheetahKEM CONFIRMED: in $n GCC builds a failed pseudoXOF allocation makes kem_enc return 0 with the previous session key, which an earlier recipient already holds"
exit 0
