#!/bin/sh
# sign-08-2 at DARTS-128, -256 and -512: Step 9 restarts only b = 0 attempts.
# Default: Step 9 abort counts by b for 1,000 signatures per set, with a (1-2b)
# control.  NGCC_LONG=1 adds the 40,000-signature correlation of the public
# responses with the secret at DARTS-256 and DARTS-512 (about 15 minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ref=sign-08/Implementations/Reference_Implementation
command -v gcc >/dev/null 2>&1 || { echo "SKIP sign-08-2: gcc not found"; exit 77; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-sign-08-2.XXXXXX") || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
fail=0
nsig=${NGCC_DARTS_COUNT:-1000}
lsig=${NGCC_DARTS_SIGS:-40000}

build() {  # build <set> <orig|fix>
    d="$tmp/$1-$2"; mkdir "$d"; cp "$ref/DARTS$1"/*.c "$ref/DARTS$1"/*.h "$d"/
    sed -i 's|^\(    int compress_reject = poly_equal(&w0_highbits, &w0_cb_highbits);\)$|\1\n    ngcc_att[b \& 1]++; if (compress_reject == 0) ngcc_rej[b \& 1]++;|' "$d/sign.c"
    sed -i 's|^DRNG_ctx drng_algorithm;|DRNG_ctx drng_algorithm;\nunsigned long ngcc_att[2], ngcc_rej[2];|' "$d/sign.c"
    grep -qF 'ngcc_rej[b & 1]++' "$d/sign.c" && grep -qF 'unsigned long ngcc_att[2]' "$d/sign.c" || return 1
    if [ "$2" = fix ]; then  # (1-2b)c in the Step 9 comparison only
        sed -i 's|^\(    poly_add(&w0_cb, &w0, &c_1_b);.*\)$|\1\n    if (b \& 0x1) { for (unsigned jj = 0; jj < N; jj++) w0_cb.coeffs[jj] = w0.coeffs[jj] - c.coeffs[jj] + Q; }|' "$d/sign.c"
        grep -qF 'w0.coeffs[jj] - c.coeffs[jj] + Q' "$d/sign.c" || return 1
    fi
    (cd "$d" && gcc -O3 -march=native -mtune=native -std=gnu99 -fcommon -w -I. -o run \
        "$here/reproduce_restart_bias_all_sets.c" sign.c packing.c polyvec.c poly.c ntt.c reduce.c \
        sampler.c encoding.c polyfix.c polymat.c fft.c fixpoint.c symmetric.c drng.c auxfunc.c -lm) >"$tmp/cc.log" 2>&1
}

for set in 128 256 512; do
    src=$ref/DARTS$set
    grep -qF 'poly_mul_1_b(&c_1_b, &c, b & 0x1);' "$src/sign.c" &&
    grep -qF 'poly_add(&w0_cb, &w0, &c_1_b); // w0_cb = w0 + (1-b)c' "$src/sign.c" &&
    grep -qF 'int compress_reject = poly_equal(&w0_highbits, &w0_cb_highbits);' "$src/sign.c" &&
    grep -qF 'int32_t factor = 1 - (int32_t)b;' "$src/poly.c" &&
    grep -qF "#define DARTS_MODE $set" "$src/config.h" || {
        echo "NOT CONFIRMED sign-08-2: cited DARTS$set source lines changed"; exit 1; }
    build "$set" orig && build "$set" fix || { cat "$tmp/cc.log"; echo "NOT CONFIRMED sign-08-2: DARTS$set build failed"; exit 1; }
    o=$("$tmp/$set-orig/run" count "$nsig"); f=$("$tmp/$set-fix/run" count "$nsig")
    verdict=$(printf '%s\n%s\n' "$o" "$f" | awk -v set="$set" '
        /^set=/ { vf[++n] = $NF }
        /^step9/ { k++; a0[k] = $3; r0[k] = $4; a1[k] = $6; r1[k] = $7; p = $9 }
        END {
            ok = (vf[1] == "verify_failures=0" && vf[2] == "verify_failures=0")
            q0 = r0[1] / a0[1]; q1 = r1[2] / a1[2]; se = sqrt(p * (1 - p) / a0[1])
            ok = ok && r1[1] == 0 && a1[1] > 0 && (q0 - p) < 5 * se && (p - q0) < 5 * se
            ok = ok && q1 > p - 5 * sqrt(p * (1 - p) / a1[2])
            printf "%s Step 9 aborted %d/%d b=0 attempts (%.3f; analytic %.3f) and %d/%d b=1 attempts; (1-2b) control aborted %d/%d b=1 attempts (%.3f)\n",
                (ok ? "OK" : "BAD"), r0[1], a0[1], q0, p, r1[1], a1[1], r1[2], a1[2], q1 }')
    case $verdict in
        OK*) echo "ATTACK sign-08-2 DARTS$set CONFIRMED: ${verdict#OK }" ;;
        *) printf '%s\n%s\n' "$o" "$f"; echo "NOT CONFIRMED sign-08-2 DARTS$set: ${verdict#BAD }"; fail=1 ;;
    esac
done

if [ "${NGCC_LONG:-0}" = 1 ]; then
    for set in 256 512; do
        "$tmp/$set-orig/run" corr "$lsig" >"$tmp/o$set" & "$tmp/$set-fix/run" corr "$lsig" >"$tmp/f$set"; wait
        verdict=$(cat "$tmp/o$set" "$tmp/f$set" | awk '
            /^set=/ { vf[++n] = $NF }
            /^corr/ { k++; r[k] = $5; z[k] = $6; rc[k] = $8; zc[k] = $9; m = $3 }
            END {
                ok = vf[1] == "verify_failures=0" && vf[2] == "verify_failures=0"
                ok = ok && z[1] < -3.2 && zc[1] > -3.2 && zc[1] < 3.2 && z[2] > -3.2 && z[2] < 3.2
                printf "%s corr(public T, secret) over %d coefficients r=%s Z=%s; unrelated key Z=%s; (1-2b) control Z=%s\n",
                    (ok ? "OK" : "BAD"), m, r[1], z[1], zc[1], z[2] }')
        case $verdict in
            OK*) echo "ATTACK sign-08-2 DARTS$set CONFIRMED: $lsig signatures, ${verdict#OK }" ;;
            *) cat "$tmp/o$set" "$tmp/f$set"; echo "NOT CONFIRMED sign-08-2 DARTS$set: ${verdict#BAD }"; fail=1 ;;
        esac
    done
fi
exit $fail
