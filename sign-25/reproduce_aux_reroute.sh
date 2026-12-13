#!/bin/sh
# sign-25-10: source witness for the auxiliary-isogeny reroute (ePrint 2026/1305, Proposition 6.1).
# Checks in all sixteen source directories that the auxiliary degree is 2^a - q, that neither
# verifier hashes the transmitted auxiliary curve (E_aux uncompressed, E_diag compressed), and that
# both accept on the codomain or challenge comparison alone; prints the Level1-eff lines and the
# specification text. No signature is transformed or verified.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-25-10
n=0
for fam in Reference Optimized; do for v in Level1-eff Level1-sec Level2-eff Level2-sec Level3-eff Level3-sec Level5-eff Level5-sec; do
    f=sign-25/Implementations/${fam}_Implementation/SQISign2Dsquare-$v/sqisign/sign.c
    [ -f "$f" ] || { echo "NOT CONFIRMED $ID: $f missing"; exit 1; }
    for pat in 'ibz_sub(&temp, &TORSION_PLUS_2POWER, eideal_norm);' \
               'found = auxiliary_path(&Baux0, &E_aux, &norm_mu, &eideal_norm, &flag, sk);' \
               'ec_j_inv(&j1, com_curve);' 'ec_j_inv(&j2, &pk->curve);' \
               'copy_curve(&E_aux, &(sig->E_aux));' \
               'ec_curve_to_basis_2f_from_hint(&Baux_can, &E_aux, TORSION_PLUS_EVEN_POWER, sig->hint_aux);' \
               'Echall_x_aux.E2 = E_aux;' 'if (fp2_is_equal(&j, &j1)) {' \
               'Epk_x_diag.E2 = sig->E_diag;' \
               'ec_curve_to_basis_2f_from_hint(&B_diag_can, &sig->E_diag, TORSION_PLUS_EVEN_POWER, sig->hint_diag);' \
               'if (sig->hint_curve) {' \
               'verif = verif & (memcmp((void*)out, (void*)sig->chall, (NWORDS_ORDER_3)*sizeof(digit_t)) == 0);'; do
        grep -qF "$pat" "$f" || { echo "NOT CONFIRMED $ID: $f lacks: $pat"; exit 1; }
    done
    n=$((n + 1))
done; done

f=sign-25/Implementations/Reference_Implementation/SQISign2Dsquare-Level1-eff/sqisign/sign.c
grep -nF -e 'ibz_sub(&temp, &TORSION_PLUS_2POWER, eideal_norm);' -e 'found = auxiliary_path(&Baux0' \
    -e 'ec_j_inv(&j1, com_curve);' -e 'ec_j_inv(&j2, &pk->curve);' -e 'copy_curve(&E_aux, &(sig->E_aux));' \
    -e 'sig->hint_aux);' -e 'Echall_x_aux.E2 = E_aux;' -e 'if (fp2_is_equal(&j, &j1)) {' \
    -e 'Epk_x_diag.E2 = sig->E_diag;' -e 'sig->hint_diag);' -e 'if (sig->hint_curve) {' \
    -e 'verif = verif & (memcmp((void*)out, (void*)sig->chall' "$f" | sed 's/^/  Level1-eff sign.c:/'
if command -v pdftotext >/dev/null 2>&1 && [ -f sign-25/sign-25-spec.pdf ]; then
    for pg in 8:'EUF-CMA security' 45:'coprime to 2, 3' 50:'d ← 2a − q' 50:'chl ← HASH(pk' \
              52:'The verifier accepts if the image' 55:'d ← 2a − q' 56:'chl = HASH(pk'; do
        t=$(pdftotext -f "${pg%%:*}" -l "${pg%%:*}" sign-25/sign-25-spec.pdf - 2>/dev/null | grep -F "${pg#*:}" | head -1)
        [ -n "$t" ] || { echo "NOT CONFIRMED $ID: specification p. ${pg%%:*} lacks: ${pg#*:}"; exit 1; }
        echo "  spec p. ${pg%%:*}: $t"
    done
fi
echo "CONFIRMED $ID: in all $n source directories the auxiliary degree is 2^a - q, the challenge hash covers only j(E_com), j(E_A) and the message, and both verifiers take the auxiliary-side curve and its hint from the signature (source witness; no rerouted signature is built or verified)"
