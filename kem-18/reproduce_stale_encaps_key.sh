#!/bin/sh
# kem-18 (stale key): LoongKEM's kem_enc discards the status of pseudoXOF and
# copies the uninitialised stack buffer k_gamma into the shared secret and the
# coins. Called again from the same place, it returns the previous session's
# key.
#
# Checks the unchecked pseudoXOF call and the copy in all twelve trees, then
# builds each with its makefile flags and malloc wrapped so that exactly one
# allocation of the size pseudoXOF first requests for kem_enc's input fails.
# Alice encapsulates to Mallory, then to Bob with the failure: Mallory's own
# decapsulated key must equal the Alice-Bob key. Controls: no failure, and the
# failure after the stack is overwritten between the sessions.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-18-10
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

impl=kem-18/Implementations
[ -d "$impl" ] || bad "implementation tree not found"
driver="$here/reproduce_stale_encaps_key.c"
[ -f "$driver" ] || bad "driver $driver not found"
for t in Reference Optimized Additional; do
    for l in 128 256 384 512; do
        d="$impl/${t}_Implementation/Loong$l"
        tr -d '\r' <"$d/KEM_Loong.c" | grep -Fxq '    unsigned char k_gamma[SHARED_KEY_BYTES+3*SEED_BYTES];' &&
            tr -d '\r' <"$d/KEM_Loong.c" | grep -Fq '    status = pseudoXOF((SHARED_KEY_BYTES+3*SEED_BYTES)*8, buf, (MSG_BYTES+HASH_BYTES)*8, k_gamma); ' &&
            tr -d '\r' <"$d/KEM_Loong.c" | grep -Fxq '        ss[i] = k_gamma[i];' &&
            tr -d '\r' <"$d/KEM_Loong.c" | grep -Fxq '    indcpa_encrypt(buf, pk, k_gamma+SHARED_KEY_BYTES, ct);' &&
            tr -d '\r' <"$d/auxfunc.c" | grep -Fxq '	cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);' ||
            bad "$t Loong$l differs from the archive"
    done
done
echo 'source: all twelve trees leave k_gamma uninitialised and ignore pseudoXOF failures in encapsulation'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for t in Reference Optimized Additional; do
    for l in 128 256 384 512; do
        d="$impl/${t}_Implementation/Loong$l"
        # the makefile flags of every tree (all name /usr/bin/gcc)
        gcc -O3 -march=native -fomit-frame-pointer -w -I"$d" -Wl,--wrap=malloc -o "$scratch/$t-$l" "$driver" \
            "$d/auxfunc.c" "$d/drng.c" "$d/poly.c" "$d/KEM_Loong.c" >"$scratch/$t-$l.log" 2>&1 &
    done
    wait
done
n=0
for t in Reference Optimized Additional; do
    for l in 128 256 384 512; do
        b="$scratch/$t-$l"
        [ -x "$b" ] || { cat "$b.log"; bad "$t Loong$l build failed"; }
        out=$("$b" 2>"$scratch/err") || bad "$t Loong$l run failed"
        echo "$t Loong$l: $(echo "$out" | tr '\n' ' ')"
        [ "$(grep -c 'Memory allocation failed at .*auxfunc.c, line 489' "$scratch/err")" = 2 ] ||
            bad "$t Loong$l: the failed allocation was not pseudoXOF's first"
        case "$out" in *'control: rc=0,0 alloc=0 mallory_has_M=1 mallory_predicts_AB=0 bob_agrees=1'*) ;; *) bad "$t Loong$l control differs" ;; esac
        case "$out" in *'faulted: rc=0,0 alloc=1 mallory_has_M=1 mallory_predicts_AB=1 bob_agrees=0'*) ;; *) bad "$t Loong$l faulted run differs" ;; esac
        case "$out" in *'scrubbed: rc=0,0 alloc=1 mallory_has_M=1 mallory_predicts_AB=0 bob_agrees=0'*) ;; *) bad "$t Loong$l scrubbed run differs" ;; esac
        n=$((n + 1))
    done
done
echo "ATTACK $ID LoongKEM CONFIRMED: in $n GCC builds a failed pseudoXOF allocation makes kem_enc return 0 with the previous session key, which an earlier recipient already holds"
exit 0
