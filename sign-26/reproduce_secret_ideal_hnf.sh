#!/bin/sh
# sign-26-8 (source witness): every signature intersects the challenge ideal with the static
# secret ideal sk->secret_ideal_two (sign.c) through quat_lideal_inter -> quat_lattice_intersect
# -> quat_lattice_hnf -> ibz_mat_4x8_hnf_core, whose extended Euclid is GMP's variable-time
# mpz_gcdext.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-26-8
n=0
for d in sign-26/Implementations/sqisign2d_lvl1 sign-26/Implementations/sqisign2d_lvl2 \
         sign-26/Implementations/sqisign2d_lvl3 sign-26/Implementations/sqisign2d_lvl4; do
    s=$d/src
    chk() { grep -qF "$2" "$s/$1" || { echo "NOT CONFIRMED $ID: $s/$1 lacks: $2"; exit 1; }; }
    chk sqisigndim2/ref/sqisigndim2x/sign.c 'quat_lideal_inter(&lideal_chall3_secret2, &lideal_chall_three, &(sk->secret_ideal_two), &QUATALG_PINFTY);'
    chk sqisigndim2/ref/sqisigndim2x/sign.c 'ibz_mat_2x2_eval(&vec, &(sk->mat_BAcan_to_BA0_three), &vec_can);'
    chk quaternion/ref/generic/ideal.c 'quat_lattice_intersect(&inter->lattice, &I1->lattice, &I2->lattice);'
    chk quaternion/ref/generic/lattice.c 'quat_lattice_hnf(res);'
    chk quaternion/ref/generic/lattice.c 'ibz_mat_4x8_hnf_core(&(lat->basis), &hnf_input);'
    chk quaternion/ref/generic/dim4.c 'ibz_xgcd(&d, &u, &v, &(a[k][i]), &(a[j][i]));'
    chk intbig/ref/generic/intbig.c 'mpz_gcdext(*gcd, *u, *v, *a, *b);'
    n=$((n + 1))
done
s=sign-26/Implementations/sqisign2d_lvl1/src
grep -nF -e 'ibz_mat_2x2_eval(&vec, &(sk->mat_BAcan' -e 'quat_lideal_inter(&lideal_chall3_secret2' \
    "$s/sqisigndim2/ref/sqisigndim2x/sign.c" | sed 's/^/  sign.c:/'
grep -nF 'ibz_xgcd(&d, &u, &v, &(a[k][i]), &(a[j][i]));' "$s/quaternion/ref/generic/dim4.c" | sed 's/^/  dim4.c:/'
grep -nF 'mpz_gcdext(*gcd, *u, *v, *a, *b);' "$s/intbig/ref/generic/intbig.c" | sed 's/^/  intbig.c:/'
echo "CONFIRMED $ID: at Levels 1-4 ($n trees), every signature runs GMP's variable-time extended Euclid (HNF) on lattices built from the static secret ideal (source witness; no timing measured)"
