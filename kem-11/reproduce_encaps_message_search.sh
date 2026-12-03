#!/bin/sh
# kem-11-1: COMPASS-KEM encapsulation is a deterministic function of pk and a
# 32-byte message m at every level (kem.c draws 32 bytes, G(m || H(pk)) gives the
# key and the coins). Re-encrypting candidate messages against a captured ciphertext
# finds m and the key: at most 2^256 trials against the 384- and 512-bit levels.
# Runs a reduced search (low 10 bits of m unknown; NGCC_LONG=1: 16 bits).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo "SKIP kem-11-1: gcc unavailable"; exit 77; }
impl="kem-11/Implementations and Test_Vectors/Implementations"
[ -d "$impl" ] || { echo "NOT CONFIRMED kem-11-1: $impl missing"; exit 1; }
bits=10; [ "${NGCC_LONG:-0}" = 1 ] && bits=16

for t in Reference Optimized; do
    for l in 128 256 384 512; do
        d="$impl/${t}_Implementation/COMPASS-KEM-$l"
        grep -qF '#define COMPASS_KEM_SYMBYTES 32' "$d/params.h" &&
        grep -qF '#define COMPASS_KEM_SSBYTES  32' "$d/params.h" &&
        grep -qF '#define COMPASS_KEM_INDCPA_MSGBYTES       COMPASS_KEM_SYMBYTES' "$d/params.h" &&
        grep -qF 'get_random_number(&drng_algorithm, coins, COMPASS_KEM_SYMBYTES * 8);' "$d/kem.c" &&
        grep -qF 'memcpy(buf, coins, COMPASS_KEM_SYMBYTES);' "$d/kem.c" &&
        grep -qF 'hash_g(kr, buf, 2*COMPASS_KEM_SYMBYTES);' "$d/kem.c" &&
        grep -qF 'indcpa_enc(ct, buf, pk, kr+COMPASS_KEM_SYMBYTES);' "$d/kem.c" &&
        grep -qF 'memcpy(ss,kr,COMPASS_KEM_SYMBYTES);' "$d/kem.c" ||
            { echo "NOT CONFIRMED kem-11-1: $t COMPASS-KEM-$l differs from the cited lines"; exit 1; }
    done
done
echo "source: in all eight trees encapsulation draws a 32-byte m and derives the key and coins from G(m || H(pk))"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
trees=Reference
if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo 2>/dev/null; then
    trees="Reference Optimized"
else
    echo "optimized trees not run: no AVX2/BMI2 (source lines checked above)"
fi
fail=0
for t in $trees; do
    for l in 128 256 384 512; do
        d="$impl/${t}_Implementation/COMPASS-KEM-$l"
        if [ $t = Reference ]; then
            src="kem.c indcpa.c polyvec.c poly.c ntt.c cbd.c reduce.c verify.c drng.c auxfunc.c symmetric-shake.c"; x=""
        else
            src="kem.c indcpa.c polyvec.c poly.c ntt.c cbd.c reduce.c verify.c consts.c rejsample.c drng.c auxfunc.c symmetric-shake.c fq.S"
            x="-mavx2 -mbmi2 -mpopcnt -march=native"
        fi
        (cd "$d" && gcc -O3 -w $x -DSECURITY_LEVEL=$l -I. -o "$tmp/t" "$here/reproduce_encaps_message_search.c" $src -lm) 2>"$tmp/cc" ||
            { tail -5 "$tmp/cc"; echo "NOT CONFIRMED kem-11-1: $t COMPASS-KEM-$l build failed"; fail=1; continue; }
        out=$("$tmp/t" $bits); rc=$?
        echo "$t COMPASS-KEM-$l: $out"
        [ $rc -eq 0 ] || { echo "NOT CONFIRMED kem-11-1: $t COMPASS-KEM-$l checks failed"; fail=1; continue; }
        case "$l:$out" in
            128:*|256:*) echo "  control: the 256-bit message meets the $l-bit level" ;;
            *"msg_bits=256 ss_bits=256"*"key_ok=1"*)
                echo "ATTACK kem-11-1 $t COMPASS-KEM-$l CONFIRMED: m and the key of a ciphertext found by re-encryption over a 256-bit message space" ;;
            *) echo "NOT CONFIRMED kem-11-1: $t COMPASS-KEM-$l unexpected output"; fail=1 ;;
        esac
    done
done
[ $fail -eq 0 ] || exit 1
exit 0
