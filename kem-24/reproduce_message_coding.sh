#!/bin/sh
# kem-24 (message coding): interoperability of the submitted MORNING-Scabbard
# reference code with message coding written from the specification
# (reproduce_message_coding_spec.c, linked in place of poly_frommsg and
# poly_tomsg). Builds per level, all from the unmodified sources:
#   ship   the submitted code;
#   emu    the specification's Algorithms 5-8 with the submitted bit order and
#          the submitted (q-1)/2, (q-1)/4 constants (control: must agree with ship);
#   order  Algorithm 7 with BytesToBits (eq. 1.5), submitted constants  -> kem-24-6;
#   const  submitted bit order, eq. (1.7)'s q/2 and q/4                  -> kem-24-7;
#   spec   both.
# Each build encapsulates N times against one key pair (identical in every
# build) and another build decapsulates; agreement = equal shared secrets.
# Default N = 200, about 30 seconds; NGCC_LONG=1 uses N = 2000.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID1=kem-24-6; ID2=kem-24-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID1 $ID2: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID1 $ID2: $1"; exit 1; }
drv=$here/reproduce_message_coding.c; spc=$here/reproduce_message_coding_spec.c
[ -f "$drv" ] && [ -f "$spc" ] || bad "driver files missing"
I=kem-24/Implementations
for t in Reference_Implementation Optimized_Implementation Additional_Implementations/Cortex_M4/scabbard; do
    for L in 128 256 512; do
        grep -Fq 'msg_bits[0] = (msg[i] >> (j + 3)) & 1;' "$I/$t/scabbard$L/poly.c" &&
            grep -Fq 'msg_bits[3] = (msg[i] >> (j + 0)) & 1;' "$I/$t/scabbard$L/poly.c" &&
            grep -Fq '#define KEM_Q SCABBARD_Q' "$I/$t/scabbard$L/minal.c" &&
            grep -Fq '#define B2_MINAL_HALF_Q (B2_MINAL_Q / 2)' "$I/$t/scabbard$L/minal.c" &&
            grep -Fq '#define MINAL_ALPHA (MINAL_Q / 2)' "$I/$t/scabbard$L/minal.c" || bad "$t/scabbard$L differs from the archive"
    done
done
echo 'source: nibble-reversed msg_bits (poly.c) and q-1-based Minal constants (minal.c) in all nine trees'
N=200; [ "${NGCC_LONG:-0}" = 1 ] && N=2000
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
status=0
for L in 128 256 512; do
    D="$I/Reference_Implementation/scabbard$L"
    beta=$(sed -n 's/^#define MINAL_BETA \([0-9]*\).*/\1/p' "$D/minal.c")
    [ -n "$beta" ] || bad "scabbard$L: MINAL_BETA not found"
    q=$(sed -n 's/^#define SCABBARD_Q \([0-9]*\).*/\1/p' "$D/params.h")
    echo "scabbard$L: SCABBARD_Q = $q (mask q-1), beta = $beta"
    srcs="auxfunc.c cbd.c drng.c indcpa.c KEM_scabbard$L.c packing.c polyvec.c verify.c minal.c"
    F="-O3 -fomit-frame-pointer -w -I. -include KEM_scabbard$L.h"
    (cd "$D" && gcc $F $srcs poly.c "$drv" -o "$scratch/ship$L") >"$scratch/cc" 2>&1 ||
        { cat "$scratch/cc"; bad "scabbard$L ship build failed"; }
    for v in emu:0:0 order:1:0 const:0:1 spec:1:1; do
        n=${v%%:*}; o=${v#*:}; c=${o#*:}; o=${o%:*}
        (cd "$D" && gcc $F -Dpoly_frommsg=ngcc_ship_poly_frommsg -Dpoly_tomsg=ngcc_ship_poly_tomsg \
            -c poly.c -o "$scratch/poly_$n$L.o" && gcc $F -DSPEC_ORDER=$o -DSPEC_CONST=$c -DMINAL_BETA_SPEC=$beta \
            $srcs "$scratch/poly_$n$L.o" "$spc" "$drv" -o "$scratch/$n$L") >"$scratch/cc" 2>&1 ||
            { cat "$scratch/cc"; bad "scabbard$L $n build failed"; }
    done
    for e in ship emu order const spec; do "$scratch/$e$L" enc "$N" >"$scratch/ct_$e$L" || bad "scabbard$L $e enc failed"; done
    pair() {  # enc dec -> agreement count
        r=$("$scratch/$2$L" dec <"$scratch/ct_$1$L")
        case $r in *same_pk=1) ;; *) bad "scabbard$L $1/$2: key pairs differ ($r)" ;; esac
        a=${r#agree=}; a=${a%%/*}; echo "$a"
    }
    for p in ship:ship emu:ship ship:emu order:order const:const spec:spec order:ship ship:order const:ship ship:const spec:ship ship:spec; do
        eval "a_$(echo $p | tr : _)=$(pair ${p%:*} ${p#*:})"
        eval "echo \"  scabbard$L enc=${p%:*} dec=${p#*:}: \$a_$(echo $p | tr : _)/$N\""
    done
    for p in ship_ship emu_ship ship_emu order_order const_const spec_spec; do
        eval "x=\$a_$p"; [ "$x" = "$N" ] || { echo "NOT CONFIRMED $ID1 $ID2 scabbard$L: control $p $x/$N"; status=1; }
    done
    if [ "$a_order_ship" = 0 ] && [ "$a_ship_order" = 0 ]; then
        echo "ATTACK $ID1 scabbard$L CONFIRMED: with Algorithm 7's BytesToBits order the shipped code and the conformant build agree on 0 of $N shared secrets in each direction; controls $N/$N"
    else echo "NOT CONFIRMED $ID1 scabbard$L: order agreement $a_order_ship/$a_ship_order"; status=1; fi
    if [ "$L" = 512 ]; then
        if [ "$a_const_ship" -lt $((N / 10)) ] && [ "$a_ship_const" -lt $((N / 10)) ]; then
            echo "ATTACK $ID2 scabbard$L CONFIRMED: with eq. (1.7)'s q/2 and q/4 only $a_const_ship and $a_ship_const of $N shared secrets agree (derived 1.95%); controls $N/$N"
        else echo "NOT CONFIRMED $ID2 scabbard$L: constants agreement $a_const_ship/$a_ship_const"; status=1; fi
    else
        [ "$a_const_ship" = "$N" ] && [ "$a_ship_const" = "$N" ] &&
            echo "  control $ID2 scabbard$L: q/2, q/4 interoperate ($N/$N), as derived" ||
            { echo "NOT CONFIRMED $ID2 scabbard$L: expected $N/$N, got $a_const_ship/$a_ship_const"; status=1; }
    fi
done
exit "$status"
