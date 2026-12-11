#!/bin/sh
# sign-18: Theorem 14 (physical p. 44) bounds the EUF-CMA advantage with the terms Qs * B_bad and
# (Qh + Qs) Qs 2^-lambda_salt. Assumption 9 (p. 43) defines B_bad as a bound on Pr[sigma not in GoodSig]
# for uniform sigma, and GoodSig (eq. 107) requires every zone matrix to have full row rank.
#
# 1. Specification (if pdftotext is available) and source: the theorem's terms, Assumption 9, square
#    zone systems (ORIGAMI_MAIN_DELTA 0, ORIGAMI_TAIL_DELTA 0) in all four sets, and a 16-byte salt at
#    Origami-128.
# 2. Monte Carlo of Pr[sigma not in GoodSig] at Origami-128 (1000 samples, about 15 s) with the
#    candidate's zone builder and an independent rank test; controls: honest signatures are all in
#    GoodSig, and the independent rank test agrees with the candidate's solver. NGCC_LONG=1 adds
#    Origami-256 (120 samples, about 100 s).
# 3. The salt term at Origami-128: Qs^2 2^-128 >= 1 at Qs = 2^64.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
cc=${CC:-gcc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP sign-18-9: no C compiler"; exit 77; }
ref='sign-18/Implementations and Test_Vectors/Implementations/Reference_Implementation'
status=0

if command -v pdftotext >/dev/null 2>&1; then
    p43=$(pdftotext -layout -f 43 -l 43 sign-18/sign-18-spec.pdf - 2>/dev/null)
    p44=$(pdftotext -layout -f 44 -l 44 sign-18/sign-18-spec.pdf - 2>/dev/null)
    if echo "$p43" | grep -q 'Assumption 9 (Bad-set density bound)' &&
       echo "$p44" | grep -q 'Theorem 14 (EUF-CMA security of Origami)' &&
       echo "$p44" | grep -Fq 'Qs Bbad + (Qh + Qs )Qs 2' ; then
        echo "spec: Theorem 14 (p. 44) carries Qs*B_bad and (Qh+Qs)Qs 2^-lambda_salt; Assumption 9 on p. 43"
    else
        echo "NOT CONFIRMED sign-18-9: Theorem 14 / Assumption 9 text not found on physical pp. 43-44"; status=1
    fi
else
    echo "spec: pdftotext unavailable, text check skipped"
fi
n=0
for l in 128 256 384 512; do
    h="$ref/Origami-$l/origami_params.h"
    grep -q '^#define ORIGAMI_MAIN_DELTA 0' "$h" && grep -q '^#define ORIGAMI_TAIL_DELTA 0' "$h" && n=$((n + 1))
done
[ "$n" -eq 4 ] || { echo "NOT CONFIRMED sign-18-9: square zone systems in $n of 4 sets"; status=1; }
echo "source: delta_j = 0 (square zone systems) in $n of 4 sets"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
runs="128:1000"
[ "${NGCC_LONG:-0}" = 1 ] && runs="$runs 256:120"
for r in $runs; do
    l=${r%%:*}; k=${r#*:}; d="$ref/Origami-$l"
    "$cc" -std=c11 -O3 -w -D_DEFAULT_SOURCE -DORIGAMI_OPT=REF -I"$d" -o "$tmp/b$l" "$here/reproduce_bad_set_density.c" \
        "$d/SIG_AlgorithmInstance.c" "$d/drng.c" "$d/auxfunc.c" "$d/symmetric_iccs.c" "$d/aes.c" -lm >"$tmp/b$l.log" 2>&1 ||
        { cat "$tmp/b$l.log"; echo "NOT CONFIRMED sign-18-9 Origami-$l: build failed"; status=1; continue; }
    "$tmp/b$l" "$k" >"$tmp/b$l.out" 2>/dev/null
    rc=$?
    sed 's/^/  /' "$tmp/b$l.out"
    if [ "$rc" = 0 ]; then
        echo "ATTACK sign-18-9 Origami-$l CONFIRMED: Theorem 14's Qs*B_bad term exceeds 1 within 10 signing queries"
    else
        echo "NOT CONFIRMED sign-18-9 Origami-$l"; status=1
    fi
done

salt=$(tr -d '\r' <"$ref/Origami-128/origami_params.h" | sed -n 's/^#define ORIGAMI_SALT_BYTES //p')
if [ "$salt" = 16 ]; then
    # (Qh + Qs) Qs 2^-(8*salt) >= Qs^2 2^-128 = 2^(2*64 - 128) = 1 at Qs = 2^64, and 2^32 at Qs = 2^80
    echo "ATTACK sign-18-10 Origami-128 CONFIRMED: lambda_salt = $((8 * salt)), so (Qh+Qs)Qs 2^-$((8 * salt)) >= 1 at Qs = 2^64 and >= 2^32 at Qs = 2^80"
else
    echo "NOT CONFIRMED sign-18-10: ORIGAMI_SALT_BYTES is $salt"; status=1
fi
exit "$status"
