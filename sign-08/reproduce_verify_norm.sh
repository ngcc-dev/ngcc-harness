#!/bin/sh
# sign-08: the DARTS verifier's norm test cannot fail, so it accepts signatures with
# ||z~|| >= B'' that Algorithm 8, step 12 rejects.
#
# 1. Source check: all 15 sign.c compare the squared norm with B11SQ * LN * LN, and the
#    reference poly_compose adds low and high bits without reducing or centring.
# 2. For each reference set: the driver shows that (k+l) n (2q)^2 is below that threshold;
#    honest signatures verify with ||z~|| < B''; signatures made with the secret key by a
#    copy of the submitted signer (sparse mask with spikes, norm rejection inverted, same
#    commitment, challenge, hint and rANS packing with its size cap) verify under the
#    unmodified verifier with ||z~|| >= B''. A changed message is rejected.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-08-10
cc=${CC:-cc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $id: python3 not found"; exit 77; }

impl=sign-08/Implementations
test_line='if (sqnorm2 + polyveck_sqnorm2(&z2) >= B11SQ * LN * LN) {'
compose_line='r->coeffs[i] = a_low->coeffs[i] + a_mid.coeffs[i];'
n=0; total=0
for f in $(find "$impl" -name sign.c | sort); do
    total=$((total + 1))
    grep -qF "$test_line" "$f" && n=$((n + 1))
done
if [ "$total" -ne 15 ] || [ "$n" -ne 15 ]; then
    echo "NOT CONFIRMED $id: norm-test line found in $n of $total sign.c (expected 15 of 15)"; exit 1
fi
for s in 128 256 512; do
    grep -qF "$compose_line" "$impl/Reference_Implementation/DARTS$s/poly.c" || {
        echo "NOT CONFIRMED $id: poly_compose changed in reference DARTS$s"; exit 1; }
done
echo "source: the norm test 'sqnorm2 + polyveck_sqnorm2(&z2) >= B11SQ * LN * LN' is in all 15 sign.c"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# The key-holder signer: a copy of sign.c in $tmp, API renamed crypto_sign_* -> wide_*.
cat > "$tmp/patch.py" <<'EOF'
import sys
src, out = sys.argv[1], sys.argv[2]
t = open(src, encoding="utf-8", errors="replace").read()
def sub_once(old, new):
    global t
    if t.count(old) != 1:
        sys.exit("patch: source changed near %r" % old[:60])
    t = t.replace(old, new)
sub_once("DRNG_ctx drng_algorithm;", "extern DRNG_ctx drng_algorithm;\nstatic unsigned long wide_attempts;\n")
sub_once("    counter = polyfixveclk_sample_hyperball(&y1, &y2, &b, seedbuf, counter);\n",
"""    counter = polyfixveclk_sample_hyperball(&y1, &y2, &b, seedbuf, counter);
    if (++wide_attempts > 20000) return -1;
    for (unsigned wi = 0; wi < L; ++wi) for (unsigned wj = 0; wj < N; ++wj)
        y1.vec[wi].coeffs[wj] = (int32_t)((int64_t)y1.vec[wi].coeffs[wj] * WIDE_Y1);
    for (unsigned wi = 0; wi < K; ++wi) for (unsigned wj = 0; wj < N; ++wj)
        y2.vec[wi].coeffs[wj] = (int32_t)((int64_t)y2.vec[wi].coeffs[wj] * WIDE_Y2);
    for (unsigned wk = 0; wk < WIDE_SPIKES; ++wk) {
        unsigned pos = (wk * ((L * N) / WIDE_SPIKES) + wide_attempts) % (L * N);
        int32_t *yc = &y1.vec[pos / N].coeffs[pos % N];
        *yc = (*yc < 0 ? -1 : 1) * (WIDE_SPIKE << LNBITS) + *yc / 64;
    }
""")
sub_once("    if (reject1 || (reject2 && reject3 && ((b & 0x2) == 0))) {\n        goto reject;\n    }\n",
"""    (void)reject1; (void)reject2; (void)reject3;
    {   polyvecl r1; polyveck r2; uint64_t sq = 0;
        polyfixvecl_round(&r1, &z1); polyfixveck_round(&r2, &z2);
        for (unsigned wi = 0; wi < L; ++wi) for (unsigned wj = 0; wj < N; ++wj)
            sq += (uint64_t)((int64_t)r1.vec[wi].coeffs[wj] * r1.vec[wi].coeffs[wj]);
        for (unsigned wi = 0; wi < K; ++wi) for (unsigned wj = 0; wj < N; ++wj)
            sq += (uint64_t)((int64_t)r2.vec[wi].coeffs[wj] * r2.vec[wi].coeffs[wj]);
        if (sq < (uint64_t)B11SQ) goto reject;
    }
""")
t = t.replace("crypto_sign_", "wide_")
open(out, "w", encoding="utf-8").write(t)
EOF

srcs="sign.c packing.c polyvec.c poly.c ntt.c reduce.c sampler.c encoding.c polyfix.c polymat.c fft.c fixpoint.c symmetric.c drng.c auxfunc.c SIG_AlgorithmInstance.c"
status=0
# set : spikes : spike magnitude : scale of y1 : scale of y2
for cfg in 128:128:685:1/32:1/32 256:150:1620:1/32:1/1 512:200:4330:27/40:1/1; do
    IFS=: read -r s spikes mag y1 y2 <<EOF
$cfg
EOF
    d="$impl/Reference_Implementation/DARTS$s"
    python3 -B -I "$tmp/patch.py" "$d/sign.c" "$tmp/wide$s.c" || { echo "NOT CONFIRMED $id DARTS$s: patch failed"; status=1; continue; }
    files=""; for f in $srcs; do files="$files $d/$f"; done
    # shellcheck disable=SC2086
    if ! "$cc" -O2 -std=gnu99 -fcommon -w -I"$d" -DWIDE_SPIKES="$spikes" -DWIDE_SPIKE="$mag" \
            "-DWIDE_Y1=$y1" "-DWIDE_Y2=$y2" -o "$tmp/t$s" "$here/reproduce_verify_norm.c" "$tmp/wide$s.c" $files -lm; then
        echo "NOT CONFIRMED $id DARTS$s: build failed"; status=1; continue
    fi
    "$tmp/t$s" "${NGCC_TRIALS:-3}" > "$tmp/out$s" 2>&1
    rc=$?
    sed 's/^/  /' "$tmp/out$s"
    if [ "$rc" -eq 0 ]; then
        echo "ATTACK $id DARTS$s CONFIRMED: $(sed -n 's/^RESULT OK DARTS[0-9]* //p' "$tmp/out$s")"
    else
        echo "NOT CONFIRMED $id DARTS$s: see output above"; status=1
    fi
done
exit "$status"
