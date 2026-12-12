#!/bin/sh
# sign-25-7 (source witness): every signature runs GMP's variable-time extended Euclid in the
# Hermite normal form of an intersection with the secret ideal, and inverts and takes a square
# root modulo the secret ideal norm N_sk with GMP's variable-time routines. auxiliary_path (called once per
# signing attempt) calls computing_mu on sk->secret_ideal, which runs ibz_invmod (mpz_invert) and
# ibz_sqrt_mod_p modulo lideal->norm. ibz_sqrt_mod_p branches on N_sk mod 4 and mod 8 and runs
# loops whose counts depend on the 2-adic valuation of N_sk - 1 and on the least non-residue.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-25-7
n=0
for d in sign-25/Implementations/Reference_Implementation/SQISign2Dsquare-* \
         sign-25/Implementations/Optimized_Implementation/SQISign2Dsquare-*; do
    [ -d "$d" ] || continue
    s=$d/sqisign/sign.c; i=$d/intbig.c
    for pat in 'found = auxiliary_path(&Baux0, &E_aux, &norm_mu, &eideal_norm, &flag, sk);' \
               'found = computing_mu(&mu, norm_mu, &(sk->secret_ideal));' \
               'ibz_invmod(&temp, &norm_CD, &(lideal->norm));' \
               'ibz_sqrt_mod_p(&lambda, &temp, &(lideal->norm));' \
               'quat_lattice_intersect(&lattice_hom_pk_to_chall, &lideal_chall_commit.lattice, &lat_sec);'; do
        grep -qF "$pat" "$s" || { echo "NOT CONFIRMED $ID: $s lacks: $pat"; exit 1; }
    done
    grep -qF 'ibz_mat_4x8_hnf_core(&(lat->basis), &hnf_input);' "$d/lattice.c" || { echo "NOT CONFIRMED $ID: $d/lattice.c lacks the HNF call"; exit 1; }
    grep -qF 'ibz_xgcd(&d, &u, &v, &(a[k][i]), &(a[j][i]));' "$d/dim4.c" || { echo "NOT CONFIRMED $ID: $d/dim4.c lacks ibz_xgcd"; exit 1; }
    grep -qF 'mpz_gcdext(*gcd, *u, *v, *a, *b);' "$i" || { echo "NOT CONFIRMED $ID: $i lacks mpz_gcdext"; exit 1; }
    for pat in 'return (mpz_invert(*inv, *a, *mod) ? 1 : 0);' 'if (mpz_mod_ui(tmp, *p, 4) == 3) {' \
               '} else if (mpz_mod_ui(tmp, *p, 8) == 5) {' 'while (mpz_tstbit(q, e) == 0)' \
               'while (mpz_legendre(qnr, *p) != -1)'; do
        grep -qF "$pat" "$i" || { echo "NOT CONFIRMED $ID: $i lacks: $pat"; exit 1; }
    done
    n=$((n + 1))
done
[ "$n" -eq 16 ] || { echo "NOT CONFIRMED $ID: found $n of 16 instance directories"; exit 1; }
d=sign-25/Implementations/Reference_Implementation/SQISign2Dsquare-Level1-eff
grep -nF -e 'found = auxiliary_path(&Baux0' -e 'found = computing_mu(&mu, norm_mu' \
    -e 'ibz_invmod(&temp, &norm_CD' -e 'ibz_sqrt_mod_p(&lambda, &temp' "$d/sqisign/sign.c" | sed 's/^/  sqisign\/sign.c:/'
grep -nF -e 'return (mpz_invert(*inv' -e 'mpz_mod_ui(tmp, *p, 4) == 3' -e 'mpz_mod_ui(tmp, *p, 8) == 5' \
    -e 'while (mpz_tstbit(q, e) == 0)' -e 'while (mpz_legendre(qnr, *p) != -1)' "$d/intbig.c" | sed 's/^/  intbig.c:/'
grep -nF 'quat_lattice_intersect(&lattice_hom_pk_to_chall' "$d/sqisign/sign.c" | sed 's/^/  sqisign\/sign.c:/'
grep -nF 'ibz_xgcd(&d, &u, &v, &(a[k][i]), &(a[j][i]));' "$d/dim4.c" | sed 's/^/  dim4.c:/'
echo "CONFIRMED $ID: in all 16 instances, signing runs mpz_gcdext in the Hermite normal form of an intersection with the secret ideal, and mpz_invert and a branching Tonelli-Shanks square root modulo the secret ideal norm (source witness; no timing measured)"
