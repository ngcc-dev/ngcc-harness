#!/bin/sh
# kem-35-3: Scloud+-512's Eq. (9) ball-test failure probability, evaluated with the exact
# noise law instead of Eq. (10)'s independent Gaussians.
#
# Checks the cited parameter, sampler and block-layout lines, then runs reproduce_dfr_ball.c:
#   model G: Eq. (10) as specified (Table 16: 2^-552.6 = 2 x 2^-553.6 per block), control;
#   model I: independent coordinates with the exact marginal law, exact squares;
#   model R: the 16 coordinates of one row share hw(S'_i) + hw(E1_i) (block = rows 0-7 or 8-15
#            of the row-major 16 x 16 D); proven lower/upper bracket for that model.
# Default: lower bound of R with squares binned by 8 and every W (about a minute on 2 jobs).
# NGCC_LONG=1: both bounds with exact squares and every W, for the row model and for the column
# model (8 coordinates of a column share hw(E_:j) + hw(S_:j)); about 40 minutes on 2 jobs, 15 on 5
# (NGCC_JOBS overrides). Exit 0 if model G reproduces Table 16 and the row-model lower bound for a
# single block already exceeds 2^-512.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-35-3
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
drv=$here/reproduce_dfr_ball.c
[ -f "$drv" ] || drv=$(pwd)/kem-35/reproduce_dfr_ball.c
[ -f "$drv" ] || { echo "SKIP $id: reproduce_dfr_ball.c missing"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
I="kem-35/Implementations and Test_Vectors/Implementations"
P="$I/Reference_Implementation/Scloudplus-512/kem/parameters.h"
C="$I/_shared/scloudplus_core/common"
for l in '#define scloudplus_m 2400' '#define scloudplus_n 2400' '#define scloudplus_mbar 16' '#define scloudplus_nbar 16' \
         '#define scloudplus_tau 4' '#define scloudplus_secret_bd 12' '#define scloudplus_error_bd 12' '#define scloudplus_bw_k 7'; do
    grep -qF "$l" "$P" || bad "parameters.h no longer contains '$l'"
done
echo "parameters.h:$(grep -nF '#define scloudplus_m 2400' "$P" | cut -d: -f1)-$(grep -nF '#define scloudplus_bw_k 7' "$P" | cut -d: -f1): m = n = 2400, mbar = nbar = 16, tau = 4, BD12 secrets and errors, 128-coordinate blocks"
for l in 'bits[count] = (uint8_t)ct_is_zero_u32(lo);' 'count += sample_accept_lt_u32(lo, 12U);' 'out[i] = sample_coeff_from_bits(lhs, rhs);'; do
    n=$(grep -nF "$l" "$C/sample.c" | cut -d: -f1 | paste -sd, -)
    [ -n "$n" ] || bad "sample.c no longer contains '$l'"
    echo "sample.c:$n: $l"
done
for l in 'read_matrix_block(matrix, target, block * scloudplus_bw_n);' 'write_matrix_block(v, matrix, block * scloudplus_bw_n);'; do
    n=$(grep -nF "$l" "$C/encode.c" | cut -d: -f1)
    [ -n "$n" ] || bad "encode.c no longer contains '$l'"
    echo "encode.c:$n: $l"
done
n=$(grep -nF 'mat_sub(C1, D, scloudplus_mbar * scloudplus_nbar, D);' "$C/pke.c" | cut -d: -f1)
[ -n "$n" ] || bad "pke.c decryption line changed"
echo "pke.c:$n: D = C2 - C1 S, then msg_decode(D)"
tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
gcc -O3 -march=native -fopenmp "$drv" -o "$tmp/dfr" -lm 2>"$tmp/cc.log" ||
    gcc -O3 -fopenmp "$drv" -o "$tmp/dfr" -lm || { cat "$tmp/cc.log"; echo "SKIP $id: build failed (needs OpenMP)"; exit 77; }
J=${NGCC_JOBS:-2}
# m+n rho_den d T(r^2 (q/g)^2 = 32 * 64^2) c BW WS threads
if [ "${NGCC_LONG:-0}" = 1 ]; then
    "$tmp/dfr" 4800 12 128 131072 16 1 1 "$J" > "$tmp/out" || bad "run failed"
    "$tmp/dfr" 4800 12 128 131072 8 1 1 "$J" 1 | grep 'model R' | sed 's/model R/column model/' >> "$tmp/out" || bad "column run failed"
else
    "$tmp/dfr" 4800 12 128 131072 16 8 1 "$J" 0 1 > "$tmp/out" || bad "run failed"
fi
cat "$tmp/out"
g=$(sed -n 's/^model G .* = \(-*[0-9.]*\)$/\1/p' "$tmp/out")
lo=$(sed -n 's/^model R .*lower bound block log2 P(fail) = \(-*[0-9.]*\)$/\1/p' "$tmp/out")
[ -n "$g" ] && [ -n "$lo" ] || bad "output not parsed"
awk -v g="$g" 'BEGIN { exit !(g + 1 > -552.65 && g + 1 < -552.55) }' || bad "Eq. (10) control does not reproduce Table 16 (2 x 2^$g)"
echo "control: 2 x 2^$g = 2^$(awk -v g="$g" 'BEGIN { printf "%.1f", g + 1 }') reproduces Table 16 (2^-552.6)"
awk -v lo="$lo" 'BEGIN { exit !(lo > -512) }' || bad "row-model lower bound 2^$lo per block is not above 2^-512"
echo "ATTACK $id Scloud+-512 CONFIRMED: Eq. (9) ball-test failure is at least 2^$lo for one block in the row model (above 2^-512 without any union; two blocks: 2^$(awk -v lo="$lo" 'BEGIN { printf "%.2f", lo + 1 }')), against 2^-552.6 in Table 16"
exit 0
