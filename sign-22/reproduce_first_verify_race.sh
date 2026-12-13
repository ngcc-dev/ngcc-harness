#!/bin/sh
# sign-22-12: Rhyme builds its rANS decoding tables on first use behind a plain int flag.
#   src/encoding.c: encoding_init returns if tables_ready, else build_one(&T1); build_one(&TS);
#   tables_ready = 1. build_one replaces t->lut with a fresh malloc'd 128 KiB buffer and only then
#   fills it. decode_z (called by crypto_sign_verify) reads T->lut[slot]. When threads make the
#   first verifications in a process, a thread that already passed the flag decodes through a
#   buffer another thread has just replaced and not yet filled, and rejects an honest signature.
# Builds reference Rhyme-SM3-128 with its Makefile CFLAGS in a temporary directory (the ICCS
# DRBG serialised; verification does not draw from it). Each trial is a fresh child process.
# Control: one thread per trial. NGCC_LONG=1 adds Rhyme-SM3-512 and Rhyme-SHAKE-128.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-22-12
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
T="sign-22/Implementations and Test_Vectors/Implementations"
drv=$here/reproduce_first_verify_race.c
[ -f "$drv" ] || bad "driver missing"
n=0
for f in "$T"/*/Rhyme-*/Rhyme-*/src/encoding.c; do
    grep -Fq 'static int tables_ready;' "$f" &&
        grep -Fq 't->lut = malloc((size_t)(1u << SCALE_BITS) * sizeof(uint16_t));' "$f" &&
        grep -Fq '    if (tables_ready) return;' "$f" &&
        grep -Fq '    tables_ready = 1;' "$f" &&
        grep -Fq '            uint32_t hi = T->lut[slot];' "$f" || bad "$f differs from the archive"
    n=$((n + 1))
done
[ "$n" = 16 ] || bad "expected 16 encoding.c files, found $n"
grep -Fq 'rhyme_encoding_init();   /* ensure tables exist for verify-only processes */' \
    "$T/Reference_Implementation/Rhyme-SM3/Rhyme-SM3-128/src/sign.c" || bad "sign.c differs"
echo 'source: encoding.c builds the rANS tables behind "static int tables_ready" with a fresh malloc per build, in all 16 trees'
t=$(mktemp -d) || exit 2
trap 'rm -rf -- "$t"' EXIT HUP INT TERM
build() { # family level -> $t/<family>-<level>
    d="$T/Reference_Implementation/Rhyme-$1/Rhyme-$1-$2"
    extra='sm3.c sm3_xof.c'; [ "$1" = SHAKE ] && extra=src/fips202.c
    set -- "$1" "$2" -O3 -std=c99 -w -I. -Iinclude -Isrc/keygen -DRHYME_NO_AES -DRHYME_MODE="$2" \
        -DOUTPUT_BLANK_TEST_VECTORS=0 -DALGORITHM_INSTANCE="\"Rhyme-$1-$2\""
    o=$t/$1-$2; shift 2
    (cd "$d" &&
        gcc "$@" -Dget_random_number=ngcc_real_get_random_number -c -o "$o.drng.o" drng.c &&
        gcc -O2 -std=gnu11 -w -I. -c -o "$o.drv.o" "$drv" &&
        gcc "$@" -pthread -o "$o" "$o.drv.o" "$o.drng.o" SIG_AlgorithmInstance.c src/poly.c src/ntt.c src/ntt_tables.c \
            src/sampler.c src/encoding.c src/packing.c src/sign.c src/zpntt.c src/symmetric-shake.c $extra rhyme_xof.c \
            src/keygen/kg_main.c src/keygen/kg_solver.c src/keygen/kg_zint.c src/keygen/kg_ntt.c src/keygen/kg_primes.c \
            randombytes.c auxfunc.c -lm) >"$o.log" 2>&1
}
sets='SM3:128'
[ "${NGCC_LONG:-0}" = 1 ] && sets='SM3:128 SM3:512 SHAKE:128'
for s in $sets; do
    f=${s%%:*} l=${s#*:}
    build "$f" "$l" || { cat "$t/$f-$l.log"; bad "Rhyme-$f-$l build failed"; }
    c=$("$t/$f-$l" 1 200) || bad "Rhyme-$f-$l control run failed"
    echo "Rhyme-$f-$l one thread:  $c"
    case "$c" in *'rejected 0 of 200,'*'abnormal children 0') ;; *) bad "Rhyme-$f-$l single-thread control failed" ;; esac
    hit=0
    for n in 2 8; do
        r=$("$t/$f-$l" $n 200) || bad "Rhyme-$f-$l run failed"
        echo "Rhyme-$f-$l $n threads: $r"
        k=$(echo "$r" | sed -n 's/.*rejected \([0-9]*\) of.*/\1/p')
        [ "${k:-0}" -gt 0 ] && hit=1
    done
    [ $hit = 1 ] || bad "Rhyme-$f-$l: no concurrent first verification failed"
    echo "ATTACK $ID Rhyme-$f-$l CONFIRMED: concurrent first verifications in a fresh process reject the honest signature; one thread never does"
done
exit 0
