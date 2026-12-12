#!/bin/sh
# sign-27-10 (source witness): signing, commitment and key generation translate secret ideals
# to isogenies with dim2id2iso_ideal_to_isogeny_clapotis, which inverts the secret-derived norm d1
# modulo 2^f with ibz_invmod, i.e. GMP's variable-time mpz_invert; the intersection with the
# secret-derived ideal (quat_lideal_inter) computes a Hermite normal form whose extended Euclid is
# GMP's variable-time mpz_gcdext.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-27-10
n=0
for fam in Reference Optimized; do for l in 1 2 5 6; do
    s=sign-27/Implementations/${fam}_Implementation/SQIsignTriangle_lvl$l/sqisigntriangle/src
    chk() { [ "$(grep -cF "$2" "$s/$1")" -ge "$3" ] || { echo "NOT CONFIRMED $ID: $s/$1 lacks: $2"; exit 1; }; }
    chk signature/ref/lvlx/sign.c 'quat_lideal_lideal_mul_reduced(&lideal_sk_rsp, &temp2, &sk->secret_ideal, &lideal_com_rsp, &QUATALG_PINFTY);' 1
    chk signature/ref/lvlx/sign.c 'quat_lideal_inter(&lideal_cra, &lideal_sk_rsp, &lideal_aux, &QUATALG_PINFTY);' 1
    chk signature/ref/lvlx/sign.c 'if (!dim2id2iso_arbitrary_isogeny_evaluation(&sig->B_aux, &E_aux, &lideal_cra)) {' 1
    chk signature/ref/lvlx/keygen.c 'found = found && dim2id2iso_arbitrary_isogeny_evaluation(&B_0_two, &sk->curve, &sk->secret_ideal);' 1
    chk id2iso/ref/lvlx/dim2id2iso.c 'ret = dim2id2iso_ideal_to_isogeny_clapotis(' 1
    chk id2iso/ref/lvlx/dim2id2iso.c 'UNUSED int invertible = ibz_invmod(&(tmp), d1, &two_c);' 2
    chk quaternion/ref/generic/intbig.c 'return (mpz_invert(*inv, *a, *mod) ? 1 : 0);' 1
    chk quaternion/ref/generic/ideal.c 'quat_lattice_intersect(&inter->lattice, &I1->lattice, &I2->lattice);' 1
    chk quaternion/ref/generic/lattice.c 'quat_lattice_hnf(res); // could be removed if we do not expect HNF any more' 1
    chk quaternion/ref/generic/hnf/hnf.c 'ibz_xgcd_with_u_not_0(&d, &u, &v, &(a[k][i]), &(a[j][i]));' 1
    chk quaternion/ref/generic/hnf/ibz_division.c 'mpz_gcdext(*gcd, *u, *v, *a, *b);' 1
    n=$((n + 1))
done; done
s=sign-27/Implementations/Reference_Implementation/SQIsignTriangle_lvl1/sqisigntriangle/src
grep -nF -e 'quat_lideal_inter(&lideal_cra' -e 'dim2id2iso_arbitrary_isogeny_evaluation(&sig->B_aux' "$s/signature/ref/lvlx/sign.c" | sed 's/^/  sign.c:/'
grep -nF 'ibz_invmod(&(tmp), d1, &two_c);' "$s/id2iso/ref/lvlx/dim2id2iso.c" | sed 's/^/  dim2id2iso.c:/'
if command -v pdftotext >/dev/null 2>&1 && [ -f sign-27/sign-27-spec.pdf ]; then
    pdftotext -f 60 -l 60 sign-27/sign-27-spec.pdf - | grep -F -A1 'Constant-time performance' | sed 's/^/  spec p. 60: /'
fi
grep -nF 'ibz_xgcd_with_u_not_0(&d, &u, &v, &(a[k][i]), &(a[j][i]));' "$s/quaternion/ref/generic/hnf/hnf.c" | sed 's/^/  hnf.c:/'
echo "CONFIRMED $ID: in all $n trees, signing intersects secret-derived ideals with a Hermite normal form that runs mpz_gcdext, and the ideal-to-isogeny step inverts the secret-derived norm d1 modulo 2^f with mpz_invert (source witness; no timing measured)"
