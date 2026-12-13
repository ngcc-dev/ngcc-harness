#!/bin/sh
# kem-02-9: CCAKEM_Encaps/Decaps zero the key (ccakem.c:33, :57), fill it with pseudoXOF and drop
# the status (:51, :82, :85). One failed helper allocation makes kem_enc and both kem_dec branches
# return 0 with the all-zero 64-byte key. Builds the ten trees with the CMake flags (-O3 -march=native
# -fPIC, GCC) and malloc wrapped. It also checks two key-generation failures in a process whose
# first KEM call is kem_keygen: the s/e seed pseudoXOF (cpapke.c:196, helper allocation) must give
# the same working secret key in two fresh processes at Amoeba-576 and -2304 (one of up to eight
# pairs; at Amoeba-576 about one process in four gets another key), and PolyMul's own
# malloc (poly.c:43) must give a key that s = 0 decapsulates at Amoeba-864, -1728 and -2304 (one
# of up to three fresh processes). Other sets are reported only. In a fresh process whose first KEM call
# is kem_enc, the own malloc of ForwardNussbamuer(b, pk->b) or PolyMul(v, r, b) (cpapke.c:223, :225) must
# give a ciphertext from which an outsider holding pk and ct computes the session key, in all ten trees,
# with an unfaulted and an earlier-call control (second binary, -DAMOEBA_ENC). Never writes into the tree.
# About 35 s.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-02-9
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kem-02/Implementations
for T in Reference Optimized; do for n in 576 864 1152 1728 2304; do
    s=$impl/${T}_Implementation/Amoeba-$n/src
    grep -Fq '    memset(key, 0, RLWE_KEY_LEN);' "$s/backend/ccakem.c" &&
    grep -Fq 'pseudoXOF(RLWE_KEY_LEN << 3, state, (RLWE_CCA_CT_LEN + RLWE_SEED_LEN) << 3, key);' "$s/backend/ccakem.c" &&
    grep -Fq '    pseudoXOF(RLWE_SEED_LEN << 3, state, (RLWE_SEED_LEN + 1) << 3, seed);' "$s/backend/cpapke.c" &&
    grep -Fq '    PolyMul(b, a, s);' "$s/backend/cpapke.c" &&
    grep -Fq '    ForwardNussbamuer(b, pk->b);' "$s/backend/cpapke.c" &&
    grep -Fq '    PolyMul(v, r, b);' "$s/backend/cpapke.c" &&
    grep -Fq '    if (TMP) {' "$s/backend/poly.c" &&
    grep -Fq 'MEMORY_ALLOCATION_FAILED;' "$s/symmetric/auxfunc.c" || bad "$s differs from the archive"
done; done
echo 'source: ten Amoeba trees zero the key, then call pseudoXOF without checking its status'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
build() {
    s=$impl/$1_Implementation/Amoeba-$2/src
    gcc -O3 -march=native -fPIC -w -DSECURITY_LEVEL="$3" -I"$s/api" -I"$s/backend" -I"$s/symmetric" \
        -Wl,--wrap=malloc,--wrap=pseudoXOF,--wrap=PolyMul -o "$scratch/w$1$2" "$here/reproduce_alloc_failure.c" \
        "$s"/api/*.c "$s"/backend/*.c "$s"/symmetric/*.c -lm 2>"$scratch/cc$1$2" &&
    gcc -O3 -march=native -fPIC -w -DSECURITY_LEVEL="$3" -DAMOEBA_ENC -I"$s/api" -I"$s/backend" -I"$s/symmetric" \
        -Wl,--wrap=malloc,--wrap=pseudoXOF,--wrap=PolyMul,--wrap=ForwardNussbamuer -o "$scratch/we$1$2" \
        "$here/reproduce_alloc_failure.c" "$s"/api/*.c "$s"/backend/*.c "$s"/symmetric/*.c -lm 2>>"$scratch/cc$1$2"
}
for p in 576:128 864:192 1152:256 1728:384 2304:512; do
    n=${p%%:*}; L=${p##*:}
    build Reference "$n" "$L" & p1=$!; build Optimized "$n" "$L" & p2=$!
    wait $p1 || { cat "$scratch/ccReference$n"; bad "Reference Amoeba-$n build failed"; }
    wait $p2 || { cat "$scratch/ccOptimized$n"; bad "Optimized Amoeba-$n build failed"; }
done
fail=0
for T in Reference Optimized; do for n in 576 864 1152 1728 2304; do
    w=$scratch/w$T$n
    out=$("$w" kdf 2>/dev/null); rc=$?
    echo "$T Amoeba-$n: $out"
    if [ $rc -eq 0 ]; then
        echo "ATTACK $id $T-Amoeba-$n CONFIRMED: one failed KDF allocation returns rc 0 with the all-zero key in kem_enc and both kem_dec branches"
    else
        echo "NOT CONFIRMED $id: $T Amoeba-$n"; fail=1
    fi
    # key generation as the first KEM call of a fresh process
    # the stale seed is the same in most fresh processes but not all (address-layout dependent at
    # Amoeba-576), so up to eight pairs of processes are tried
    r1='not seen'; o1=''
    for k in 1 2 3 4 5 6 7 8; do
        "$w" seed $((2 * k - 1)) "$scratch/a" >/dev/null 2>&1
        o1=$("$w" seed $((2 * k)) "$scratch/b" "$scratch/a" 2>/dev/null) && { r1=seen; break; }
    done
    [ -n "$o1" ] || o1='run ended without output'
    o2=$("$w" none 2 "$scratch/d" "$scratch/a" 2>/dev/null) || { echo "NOT CONFIRMED $id: $T Amoeba-$n unfaulted key-generation control: $o2"; fail=1; }
    r3='not seen'; o3=''
    for k in 3 4 5; do o3=$("$w" mul $k 2>/dev/null) && { r3=seen; break; }; done
    [ -n "$o3" ] || o3='run ended without output'
    echo "$T Amoeba-$n fresh-process keygen: seed-XOF fixed secret key $r1 ($o1); PolyMul public-decryptable key $r3 ($o3)"
    case $n in 576|2304)
        if [ "$r1" = seen ]; then echo "ATTACK $id $T-Amoeba-$n keygen-seed CONFIRMED: a failed seed allocation gives the same working secret key in two fresh processes with different DRBG seeds"
        else echo "NOT CONFIRMED $id: $T Amoeba-$n seed-allocation key generation"; fail=1; fi ;;
    esac
    case $n in 864|1728|2304)
        if [ "$r3" = seen ]; then echo "ATTACK $id $T-Amoeba-$n keygen-polymul CONFIRMED: a failed PolyMul buffer gives a published key whose encapsulations s = 0 decapsulates"
        else echo "NOT CONFIRMED $id: $T Amoeba-$n PolyMul key generation"; fail=1; fi ;;
    esac
    # encapsulation as the first KEM call of a fresh process (key pair from another process)
    we=$scratch/we$T$n
    "$we" gen 7 "$scratch/pk" "$scratch/sk" || { echo "NOT CONFIRMED $id: $T Amoeba-$n key pair for enc"; fail=1; continue; }
    ok=1; line=''
    for m in none fwd mul +mul; do
        o=$("$we" enc 13 $m "$scratch/pk" "$scratch/sk" 2>/dev/null) || ok=0
        line="$line | $o"
    done
    echo "$T Amoeba-$n fresh-process encapsulation$line"
    if [ $ok -eq 1 ]; then echo "ATTACK $id $T-Amoeba-$n enc-poly CONFIRMED: after a failed ForwardNussbamuer or PolyMul buffer kem_enc returned 0 and an outsider computed the sender's session key from pk and ct; not in the unfaulted and earlier-call controls"
    else echo "NOT CONFIRMED $id: $T Amoeba-$n PolyMul/Nussbaumer encapsulation"; fail=1; fi
done; done
exit $fail
