#!/bin/sh
# kem-14-7: DTRU kem_enc computes (K, coins) with the contest pseudohash
# into the uninitialised stack array buf, ignores the status, copies buf into
# ss and returns 0 (KEM_AlgorithmInstance.c:75, :87, :93, :97 in DTRU-1024).
# When the helper's first allocation fails (auxfunc.c:229) it returns an error
# without writing buf, and kem_enc returns the previous call's key.
# For the seven reference sets and the five PACK_PK builds (unmodified
# sources, the candidate Makefile's -std=c99 -O2, GCC), one process
# encapsulates to Mallory, then to Bob with that allocation failing. The key
# returned for Bob must equal Mallory's key, and must not without the fault
# or when the stack is overwritten between the two calls.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-14-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_stale_encaps_key.c
[ -f "$drv" ] || bad "driver $drv missing"
R="kem-14/Implementations and Test_Vectors/Implementations/Reference_Implementation"
[ -d "$R/DTRU-1024" ] || bad "$R not found"
for s in 648 768 1024 1536 2048 Light Prime; do
    k="$R/DTRU-$s/KEM_AlgorithmInstance.c"
    [ -f "$k" ] || bad "$k not found"
    grep -Fq 'unsigned char buf[DTRU_SHAREDKEYBYTES + DTRU_COINBYTES_ENC], m[DTRU_MSGBYTES];' "$k" || bad "$k buf differs"
    grep -Fq '  pseudohash(512,buf2,(DTRU_PREFIXHASHBYTES + DTRU_MSGBYTES' "$k" || bad "$k pseudohash call differs"
    grep -Fq '    ss[i] = buf[i];' "$k" || bad "$k ss copy differs"
    grep -Fq 'cascade_0200_msg = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 2);' "$R/DTRU-$s/auxfunc.c" || bad "DTRU-$s auxfunc.c differs"
done
echo "source: kem_enc ignores the pseudohash status, copies the uninitialised stack buffer into ss and returns 0 (all seven sets)"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
build() { # set label extra-flags
    d="$R/DTRU-$1"
    set -- "$1" "$2" "$3"
    srcs=$(cd "$d" && ls *.c | grep -v '^test_' | grep -v '^KAT_KEM\.c$')
    # shellcheck disable=SC2086
    (cd "$d" && gcc -std=c99 -O2 -w $3 -I. -o "$scratch/$2" "$drv" $srcs \
        -Wl,--wrap=malloc,--wrap=pseudohash) >"$scratch/cc_$2" 2>&1
}
labels=""
n=0
for s in 648 768 1024 1536 2048 Light Prime; do
    build $s "DTRU-$s" "" & labels="$labels DTRU-$s"; n=$((n + 1)); [ $((n % 3)) = 0 ] && wait
done
for s in 648 768 1024 1536 2048; do
    build $s "DTRU-$s-PACK_PK" "-DPK_PACK_OPT=1" & labels="$labels DTRU-$s-PACK_PK"; n=$((n + 1)); [ $((n % 3)) = 0 ] && wait
done
wait
for b in $labels; do
    [ -x "$scratch/$b" ] || { cat "$scratch/cc_$b"; bad "$b build failed"; }
    out=$("$scratch/$b" 2>/dev/null) || bad "$b run failed"
    echo "$out" | sed "s/^/$b: /"
    exp() { echo "$out" | grep -Eq -- "$1" || bad "$b: expected /$1/"; }
    exp '^fault=none \(control\) size=0 enc_rc=0,0 mallory_dec_rc=0 alice_key_for_bob==mallory_key=0 bob_rc=0 bob_agrees=1$'
    exp '^fault=pseudohash malloc#1 size=[0-9]+ enc_rc=0,0 mallory_dec_rc=0 alice_key_for_bob==mallory_key=1 bob_rc=[0-9-]+ bob_agrees=0$'
    exp '^fault=pseudohash malloc#1 \+ stack scrub \(control\) size=[0-9]+ enc_rc=0,0 mallory_dec_rc=0 alice_key_for_bob==mallory_key=0 bob_rc=[0-9-]+ bob_agrees=0$'
    sz=$(echo "$out" | sed -n 's/^fault=pseudohash malloc#1 size=\([0-9]*\) .*/\1/p')
    echo "ATTACK $id $b CONFIRMED: with the helper's ${sz}-byte allocation failing, kem_enc returns 0 with the key of the previous encapsulation, which Mallory holds; Bob's key differs"
done
exit 0
