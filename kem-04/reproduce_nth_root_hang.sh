#!/bin/sh
# kem-04: a public-key-only ciphertext makes BAG-Piglet decapsulation loop
# forever.
#   Source: ffi_elt_nth_root(o, e, n) squares e once before its loop, so for
#   n = 0 it returns e^2 instead of e; q_polynomial_left_div passes the
#   divisor's q-degree as n. The two files are identical in all eight trees.
#   Runtime: each set is built from its unmodified sources (reference flags,
#   and the optimized trees with the CMake -O3 -mpclmul) with
#   reproduce_nth_root_hang.c. An honest ciphertext decapsulates correctly;
#   a ciphertext built from pk alone (u = 0) is still running after LIMIT
#   seconds inside q_polynomial_left_div with a divisor of q-degree 0. A
#   copy of ffi_elt.c that returns e for n = 0 (built in the scratch
#   directory) makes the same ciphertext return.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v cc >/dev/null 2>&1 || { echo 'SKIP kem-04: cc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-04: $1"; exit 1; }
impl=kem-04/Implementations
drv=$here/reproduce_nth_root_hang.c
[ -f "$drv" ] || drv=kem-04/reproduce_nth_root_hang.c
[ -d "$impl/Reference_Implementation/bag_piglet128" ] || bad "tree not found"
LIMIT=${LIMIT:-3}
JOBS=${JOBS:-2}

n=0
for f in $(find "$impl/" -path '*src/ffi/ffi_elt.c' | sort); do
    body=$(tr -d '\r' <"$f" | sed -n '/^void ffi_elt_nth_root(/,/^}/p')
    echo "$body" | grep -q 'int exp = n \* (FIELD_M - 1) % FIELD_M;' || bad "$f: exponent line changed"
    first=$(echo "$body" | grep -v '^ *$' | sed -n '3p')
    echo "$first" | grep -q 'rbc_elt_sqr(o->value, e->value);' || bad "$f: no unconditional first squaring"
    q=${f%/ffi/ffi_elt.c}/common/q_polynomial.c
    grep -q 'ffi_elt_nth_root(&s_lead_coeff, &s_lead_coeff, b->degree);' "$q" || bad "$q: call changed"
    n=$((n + 1))
done
[ $n = 8 ] || bad "expected 8 trees, found $n"
echo "source: 8/8 trees square once before the loop in ffi_elt_nth_root; q_polynomial_left_div passes b->degree"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null

build() { # tree level variant
    D=$impl/$1/bag_piglet$2
    out=$scratch/$1-$2-$3
    flags="-O2"
    if [ "$1" = Optimized_Implementation ]; then
        flags="-O3"
        case $(uname -m) in x86_64 | amd64 | i?86) flags="-O3 -mpclmul" ;; esac
    fi
    elt=$D/src/ffi/ffi_elt.c
    if [ "$3" = fixed ]; then
        sed 's/^\(  int exp = n \* (FIELD_M - 1) % FIELD_M;\)$/\1\n  if(exp == 0) { rbc_elt_set(o->value, e->value); return; }/' \
            "$elt" >"$out-ffi_elt.c"
        grep -q 'if(exp == 0)' "$out-ffi_elt.c" || { echo "patch failed" >"$out.log"; return 1; }
        elt=$out-ffi_elt.c
    fi
    lbl=BAG-Piglet-$2
    [ "$1" = Optimized_Implementation ] && lbl="$lbl-opt"
    [ "$3" = fixed ] && lbl="$lbl-fixed"
    cc $flags -w -DLIMIT="$LIMIT" -DPIGLET_LABEL="\"$lbl\"" -I$D/src/common -I$D/src/scheme -I$D/src/ffi -I$D/src/rbc \
        -I$D/src/kat -I$D/lib/api_pkc -I$D/lib/randombytes -o "$out" "$drv" \
        $D/src/kat/KEM_AlgorithmInstance.c \
        $D/src/common/aes256ctr.c $D/src/common/augabidulin.c $D/src/common/ccakem.c \
        $D/src/common/ccapke.c $D/src/common/gabidulin.c $D/src/common/parsing.c \
        $D/src/common/q_polynomial.c $D/src/common/tools.c "$elt" \
        $D/src/ffi/ffi_field.c $D/src/ffi/ffi_vec.c $D/src/rbc/rbc_elt.c $D/src/rbc/rbc_poly.c \
        $D/src/rbc/rbc_qre.c $D/src/rbc/rbc_vec.c $D/src/rbc/rbc_vspace.c \
        $D/src/scheme/bag_piglet.c $D/lib/api_pkc/auxfunc.c $D/lib/api_pkc/drng.c \
        $D/lib/randombytes/randombytes.c -Wl,--wrap=q_polynomial_left_div -lm >"$out.log" 2>&1 || return 1
    "$out" >"$out.res" 2>>"$out.log"
}

jobs=""
for t in Reference_Implementation Optimized_Implementation; do
    for l in 128 256 384 512; do
        jobs="$jobs $t:$l:plain"
        [ "$t" = Reference_Implementation ] && jobs="$jobs $t:$l:fixed"
    done
done
running=0
for j in $jobs; do
    IFS=: read -r t l v <<EOF
$j
EOF
    ( build "$t" "$l" "$v" || echo "BUILDFAIL" >"$scratch/$t-$l-$v.res" ) &
    running=$((running + 1))
    if [ $running -ge "$JOBS" ]; then wait; running=0; fi
done
wait

ok=0
for j in $jobs; do
    IFS=: read -r t l v <<EOF
$j
EOF
    res=$scratch/$t-$l-$v.res
    line=$(grep '^RESULT ' "$res" 2>/dev/null) || { tail -20 "$scratch/$t-$l-$v.log" 2>/dev/null; cat "$res" 2>/dev/null; bad "$t $l $v: no result"; }
    echo "$line"
    echo "$line" | grep -q ' honest=ok ' || bad "$t $l $v: honest control failed"
    if [ "$v" = plain ]; then
        echo "$line" | grep -q ' crafted=hang deg_b=0 ' || bad "$t $l: crafted ciphertext did not hang in a q-degree-0 division"
        ok=$((ok + 1))
    else
        echo "$line" | grep -q ' crafted=ok ' || bad "$t $l: patched ffi_elt_nth_root still hangs"
    fi
done
[ $ok = 8 ] || bad "only $ok of 8 trees hang"
echo "8/8 trees: public-key-only ciphertext keeps kem_dec in q_polynomial_left_div (divisor q-degree 0) past ${LIMIT} s; returning e for n = 0 makes it terminate"
echo 'ATTACK kem-04: a ciphertext computed from the public key alone makes decapsulation loop forever: CONFIRMED'
exit 0
