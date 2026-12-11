#!/bin/sh
# sign-15-7 ATLAS-256 and -512: the finite mask support leaks s1 at these sets too.
#
# 1. Exact law of a coefficient of c*s1 (Table 2, physical p. 22): how often the
#    bound ||c s1||_inf < beta1 assumed on p. 21 fails, the per-signature statistical
#    distance from the uniform simulator (p. 25), and the leaked information.
# 2. Census of the submitted reference signers: accepted, verifying signatures with
#    ||c*s1||_inf > beta1 (secret key used only to evaluate the statistic).
# 3. Simulation of the specified rejection rule: a public linear estimator over
#    boundary responses, correlated with the true s1, an unrelated key, and with
#    the reachability selection removed.  Decoding fits each polynomial's response
#    scale from the statistic and rounds at the midpoints of the public response
#    curve; the measured sampling noise is extrapolated to rounding recovery of
#    every coefficient of a key (all l polynomials, median over 64 keys).
#
#   sh sign-15/reproduce_atlas256_mask_leak.sh             # about 2 minutes
#   NGCC_LONG=1 sh sign-15/reproduce_atlas256_mask_leak.sh # 4e9 / 8e9 rows, 4x1000 signatures
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-15-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
ref=sign-15/Implementation/Reference_Implementation
fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }
for s in 256 512; do
    d=$ref/lwrdsa$s
    grep -qF '#define BETA1 73U' "$d/params.h" || fail "lwrdsa$s BETA1 not 73"
    grep -qF '#define KAPPA 60U' "$d/params.h" || fail "lwrdsa$s KAPPA not 60"
    grep -qF 'if(polyvecl_chknorm(&z, GAMMA1 - BETA1, Q))' "$d/SIG_lwrdsa$s.c" || fail "lwrdsa$s z check changed"
done

if [ "${NGCC_LONG:-0}" = 1 ]; then rows256=4e9; rows512=8e9; keys=4; nsig=1000
else rows256=1e9; rows512=2e9; keys=1; nsig=500; fi

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
start=$(date +%s)

# 1. exact law
PYTHONDONTWRITEBYTECODE=1 python3 -B - <<'PY' || fail "law check"
import math, sys
SETS = {'ATLAS-256': (256, 7, 4, 60, 73, 2**19), 'ATLAS-512': (512, 7, 4, 60, 73, 2**21)}
ok = True
for nm, (n, l, eta, kappa, b1, g1) in SETS.items():
    d = {0: 1}
    for _ in range(kappa):
        nd = {}
        for v, c in d.items():
            for j in range(-eta, eta + 1):
                nd[v + j] = nd.get(v + j, 0) + c
        d = nd
    P = {v: c / (2 * eta + 1) ** kappa for v, c in d.items()}
    M, nl, J = 2 * (g1 - b1) - 1, n * l, kappa * eta - b1
    dv = {v: max(0, abs(v) - b1) for v in P}
    pex = sum(p for v, p in P.items() if dv[v])
    eps = nl * sum(p * dv[v] for v, p in P.items()) / M
    pint = sum(p / (M - dv[v]) for v, p in P.items())
    Hz = -(M - 2 * J) * pint * math.log2(pint)
    for e in range(J):
        pe = sum(p / (M - dv[v]) for v, p in P.items() if v <= b1 + e)
        Hz -= 2 * pe * math.log2(pe)
    I = nl * (Hz - sum(p * math.log2(M - dv[v]) for v, p in P.items()))
    H = nl * math.log2(2 * eta + 1)
    q = math.log2(0.5 / eps)
    print(f"LAW {nm}: P(|c s1|>beta1)={pex:.4e} per coefficient; P(signature has ||c s1||>beta1)={1-(1-pex)**nl:.4f}; "
          f"SD(real,simulator)/signature={eps:.3e} -> q*SD<1/2 only for q<2^{q:.1f}; I<={I:.3e} bit/signature, "
          f"H(s1)={H:.0f} bits, floor 2^{math.log2(H/I):.1f} signatures")
    ok &= q < 64 and 1 - (1 - pex) ** nl > 0.25
sys.exit(0 if ok else 1)
PY

# 2. census of the submitted reference signers
for s in 256 512; do
    d=$ref/lwrdsa$s
    gcc -O2 -std=gnu11 -fwrapv -w -I"$d" -o "$scratch/census$s" "$here/reproduce_atlas256_mask_leak.c" \
        "$d/SIG_lwrdsa$s.c" "$d/polyvec.c" "$d/packing.c" "$d/poly.c" "$d/rounding.c" "$d/auxfunc.c" "$d/drng.c" -lm \
        || fail "lwrdsa$s build failed"
done
gcc -O3 -o "$scratch/sim" "$here/reproduce_atlas256_mask_sim.c" -lm || fail "simulation build failed"

# 3. simulation (two jobs) while the census runs
"$scratch/sim" 256 60 4 73 19 7 16 "$rows256" 21 > "$scratch/e256" &
"$scratch/sim" 512 60 4 73 21 7 16 "$rows512" 22 > "$scratch/e512" &
wait
"$scratch/sim" 256 60 4 73 19 7 16 2e8 21 nosel > "$scratch/n256" &
"$scratch/census256" "$keys" "$nsig" k256 > "$scratch/c256" || fail "census 256"
wait
"$scratch/sim" 512 60 4 73 21 7 16 2e8 22 nosel > "$scratch/n512" &
"$scratch/census512" "$keys" "$nsig" k512 > "$scratch/c512" || fail "census 512"
wait
cat "$scratch/c256" "$scratch/c512" "$scratch/e256" "$scratch/e512" "$scratch/n256" "$scratch/n512"

val() { sed -n "s/.* $2=\([-0-9.e+]*\).*/\1/p" "$1"; }
status=0
for s in 256 512; do
    c=$scratch/c$s; e=$scratch/e$s; n=$scratch/n$s
    [ "$(val "$c" verify_fail)" = 0 ] && [ "$(val "$c" changed_msg_accepted)" = 0 ] || { echo "NOT CONFIRMED $ID: ATLAS-$s honest/changed-message control failed"; status=1; continue; }
    frac=$(val "$c" frac); so=$(val "$c" sigs_over)
    ok=$(awk -v f="$frac" -v n="$s" -v rt="$(val "$e" rho_true)" -v ru="$(val "$e" rho_unrelated)" \
             -v rn="$(val "$n" rho_true)" -v ps="$(sed -n 's/.*projected_signatures=2^\([0-9.]*\).*/\1/p' "$e")" \
        'BEGIN { z = 1 / sqrt(n); a = (ru < 0 ? -ru : ru); b = (rn < 0 ? -rn : rn);
                 print (f >= 0.05 && rt >= 5 * z && a < 4 * z && b < 4 * z && ps + 0 < 64) ? 1 : 0 }')
    if [ "$ok" = 1 ]; then
        echo "ATTACK $ID ATLAS-$s CONFIRMED: $so of $(val "$c" sigs) verifying signatures have ||c*s1||>73; simulated estimator rho=$(val "$e" rho_true) (unrelated key $(val "$e" rho_unrelated), no selection $(val "$n" rho_true)); rounding recovery projected at 2^$(sed -n 's/.*projected_signatures=2^\([0-9.]*\).*/\1/p' "$e") signatures (median key; $(sed -n 's/.*key_range=\(2^[0-9.]*\.\.2^[0-9.]*\).*/\1/p' "$e") over 64 keys)"
    else
        echo "NOT CONFIRMED $ID: ATLAS-$s thresholds not met"; status=1
    fi
done
echo "runtime $(( $(date +%s) - start )) s"
exit $status
