#!/usr/bin/env sh
# kem-31-14: source audit and tested Reference NGCC-1 reaction/UB scope only.
# The outer KEM wrapper already checks decrypt(); the defect is that the void
# chain path reaches decrypt()'s unconditional return 1. Assertion-enabled
# builds can abort at assert(is_split). With -DNDEBUG, failure can leave
# hd_isog.last_step unwritten and later behavior is undefined.
#
# Runtime tests below cover ONLY Reference NGCC-1 with GCC -O2 (assertions) and
# direct -O3 -funroll-loops -DNDEBUG. Two mod-4 probes test reaction behavior;
# they do NOT recover or verify alpha/beta, an isogeny, or a full key. Optimized,
# NGCC-2/3, other compilers, exact Valgrind origins, and FO propagation are not
# established. Release return behavior is not universal because the state is UB.
set -eu
ulimit -c 0 2>/dev/null || true

HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -d "$HERE/Implementations" ]; then
    ROOT="$(cd "$HERE/.." && pwd)"
else
    ROOT="$(pwd)"
fi
ID=kem-31-14
CC="${CC:-gcc}"

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }

REF="$ROOT/kem-31/Implementations/Implementations"
OPT="$ROOT/kem-31/Implementations/Optimized_Implementation"
[ -d "$REF" ] && [ -d "$OPT" ] || bad "QIMEN-PIKE implementation trees not found under $ROOT/kem-31"

# 1. Source and build-system audit across Reference and Optimized
for rel in \
    src/pike/ref/pikex_compressed/pike_compressed.c \
    src/ngcc/common/KEM_AlgorithmInstance.c \
    src/ec/ref/ecx/biextension.c; do
    cmp -s "$REF/$rel" "$OPT/$rel" || bad "$rel differs between Reference and Optimized"
done

tr -d '\r' <"$REF/src/hd/ref/hdx/theta_isogenies.c" | sed -n '1641,1642p' |
    grep -Fq 'assert(is_split);' || bad "Reference theta_isogenies.c:1641-1642 missing assert(is_split)"
tr -d '\r' <"$OPT/src/hd/ref/hdx/theta_isogenies.c" | sed -n '1655,1656p' |
    grep -Fq 'assert(is_split);' || bad "Optimized theta_isogenies.c:1655-1656 missing assert(is_split)"
tr -d '\r' <"$REF/src/hd/ref/hdx/theta_isogenies.c" | sed -n '1392,1397p' |
    grep -Fq 'if (good)' || bad "Reference splitting_comput conditional write changed"
tr -d '\r' <"$REF/src/pike/ref/pikex_compressed/pike_compressed.c" | sed -n '836,838p' |
    grep -Fq 'theta_chain_t hd_isog;' || bad "pike_compressed.c:837 uninitialized hd_isog declaration changed"
tr -d '\r' <"$REF/src/pike/ref/pikex_compressed/pike_compressed.c" | sed -n '1028,1030p' |
    grep -Fq 'return 1;' || bad "pike_compressed.c:1029 unconditional return 1 changed"
if [ -f "$REF/README.md" ] && [ -f "$OPT/README.md" ]; then
    grep -Fq 'CMAKE_BUILD_TYPE=Release' "$REF/README.md" || bad "Reference README.md missing Release build instruction"
    grep -Fq 'CMAKE_BUILD_TYPE=Release' "$OPT/README.md" || bad "Optimized README.md missing Release build instruction"
fi
printf '[1] Source & build-system audit: Ref (:1642) & Opt (:1656) share assert(is_split) and uninitialized hd_isog; wrapper already checks decrypt(), which returns 1 unconditionally; README Release and assertion-enabled scopes are distinct\n'

WORK="$(mktemp -d "${TMPDIR:-/tmp}/kem31-split-oracle.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

cat <<'EOF' >"$WORK/probe.c"
#include <gmp.h>
int main(void) { mpz_t a; mpz_init(a); mpz_clear(a); return 0; }
EOF
"$CC" "$WORK/probe.c" -lgmp -o "$WORK/probe" >/dev/null 2>&1 || {
    printf 'SKIP %s: GMP unavailable (source checks passed)\n' "$ID"
    exit 77
}

cat <<'EOF' >"$WORK/driver.c"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "ec.h"
#include "fp2.h"
#include "intbig.h"
#include "pike_compressed.h"
#include "torsion_constants.h"

DRNG_ctx drng_algorithm;

static int run_dec_child(const unsigned char *sk, unsigned long long skl,
                         const unsigned char *ct, unsigned long long ctl,
                         int *out_rc, int *out_sig) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        close(pfd[0]);
        unsigned long long ssl = 0;
        unsigned char ss[64];
        int rc = kem_dec((unsigned char *)sk, skl, (unsigned char *)ct, ctl, ss, &ssl);
        if (write(pfd[1], &rc, sizeof(rc)) != (ssize_t)sizeof(rc)) _exit(2);
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) { close(pfd[0]); return -1; }
    if (WIFSIGNALED(status)) {
        close(pfd[0]);
        *out_sig = WTERMSIG(status);
        *out_rc = -999;
        return 0;
    }
    int rc = -998;
    if (read(pfd[0], &rc, sizeof(rc)) != (ssize_t)sizeof(rc)) { close(pfd[0]); return -1; }
    close(pfd[0]);
    *out_sig = 0;
    *out_rc = rc;
    return 0;
}

static void jac_mul_u64(jac_point_t *out, const jac_point_t *P, uint64_t k, const ec_curve_t *E) {
    jac_point_t acc, cur;
    fp2_set_zero(&acc.x); fp2_set_one(&acc.y); fp2_set_zero(&acc.z);
    copy_jac_point(&cur, P);
    while (k > 0) {
        if (k & 1ULL) ADD(&acc, &acc, &cur, E);
        k >>= 1;
        if (k > 0) DBL(&cur, &cur, E);
    }
    copy_jac_point(out, &acc);
}

/* From public ciphertext bytes alone, construct:
 *   1. ct_nonsplit: scl2_AB += 2^(a-3) mod 2^a (always violates final-step splitting),
 *   2. ct_g1, ct_g3: the two mod-4 Kani kernel ratio probes at delta = 2^(a-4) (k = 2)
 *      testing g = 1 vs g = 3 (mod 4) for +-(alpha_2 / beta_2) mod 4. */
static int build_public_probes(unsigned char *ct_nonsplit,
                               unsigned char *ct_g1, unsigned char *ct_g3,
                               const unsigned char *ct_hon) {
    pike_ct_t cto, mut;
    ct_decode(&cto, ct_hon);

    const int a = (int)TORSION_PLUS_EVEN_POWER;
    ibz_t two_a, delta_ns, delta_k2, s_ab, s_b, tmp, d_mod16, dinv16, sixteen;
    ibz_init(&two_a); ibz_init(&delta_ns); ibz_init(&delta_k2);
    ibz_init(&s_ab); ibz_init(&s_b); ibz_init(&tmp);
    ibz_init(&d_mod16); ibz_init(&dinv16); ibz_init(&sixteen);
    ibz_pow(&two_a, &ibz_const_two, a);
    ibz_pow(&delta_ns, &ibz_const_two, a - 3);
    ibz_pow(&delta_k2, &ibz_const_two, a - 4);
    ibz_set(&sixteen, 16);

    /* 1. Non-splitting scl2_AB += 2^(a-3) */
    ct_decode(&mut, ct_hon);
    ibz_copy_digits(&s_ab, mut.scl2_AB, P_COFACTOR_FOR_TWOPOW_LEN);
    ibz_add(&tmp, &s_ab, &delta_ns);
    ibz_mod(&tmp, &tmp, &two_a);
    memset(mut.scl2_AB, 0, sizeof(mut.scl2_AB));
    ibz_to_digits(mut.scl2_AB, &tmp);
    ct_encode(ct_nonsplit, &mut);

    /* 2. Reconstruct public curves EB and EAB */
    ec_curve_t EB, EAB;
    ec_curve_init(&EB); ec_curve_init(&EAB);
    fp2_copy(&EB.A, &cto.EB_cof); fp2_set_one(&EB.C); EB.is_A24_computed_and_normalized = false;
    fp2_copy(&EAB.A, &cto.EAB_cof); fp2_set_one(&EAB.C); EAB.is_A24_computed_and_normalized = false;
    ec_curve_normalize_A24(&EB);
    ec_curve_normalize_A24(&EAB);

    digit_t dD[NWORDS_ORDER], d2am4[NWORDS_ORDER], dscalar[NWORDS_ORDER];
    memset(dD, 0, sizeof(dD));
    memset(d2am4, 0, sizeof(d2am4));
    ibz_to_digits(dD, &TORSION_D);
    ibz_to_digits(d2am4, &delta_k2);

    ec_basis_t PQ2_AB, PQ2_B;
    ec_curve_to_basis_2f_from_hint(&PQ2_AB, &EAB, a, cto.hint_AB);
    memset(dscalar, 0, sizeof(dscalar));
    ibz_to_digits(dscalar, &s_ab);

    ec_point_t Ppls_AB, R_AB, Qpls_AB, V16, R16, Q16;
    fp2_copy(&Ppls_AB.x, &cto.xPpls_AB); fp2_set_one(&Ppls_AB.z);
    ec_mul(&R_AB, &EAB, dD, TORSION_D->_mp_size, &Ppls_AB);
    ec_ladder3pt_bounded(&Qpls_AB, dscalar, &PQ2_AB.P, &PQ2_AB.Q, &PQ2_AB.PmQ, &EAB, TORSION_PLUS_2POWER->_mp_size);

    ec_mul(&V16, &EAB, d2am4, TORSION_PLUS_2POWER->_mp_size, &PQ2_AB.Q);
    ec_mul(&R16, &EAB, d2am4, TORSION_PLUS_2POWER->_mp_size, &R_AB);
    ec_mul(&Q16, &EAB, d2am4, TORSION_PLUS_2POWER->_mp_size, &Qpls_AB);

    /*Note: x-only Montgomery signs of R_AB and Qpls_AB in decrypt() use their affine lifts;
     * finding (r1 mod 16, r2 mod 16) up to sign: note mod 4, +-(r1) is either 1 or 3, which
     * merges into the single lift sign sigma in {+1, -1}, so g=1 and g=3 STILL partition the
     * two mod-4 classes {+1, -1} cleanly as long as r2 mod 16 matches Qpls_AB's sign!
     * Wait: 1 + 2^(a-4)*r2 only depends on r2 mod 16, and at k=2 (4*delta = 2^(a-2)),
     * [4]([1 + 2^(a-4)*r2] T2) = [4 + 2^(a-2)*r2] T2, which ONLY depends on r2 mod 4!
     * Even simpler: check both signs of jQ so [r1]*jR + [r2]*jQ == jV in E_AB[16]! */
    jac_point_t jR, jQ, jV, tabR[16], tabQ[16], jSum;
    lift_point(&jR, &R16, &EAB);
    lift_point(&jQ, &Q16, &EAB);
    lift_point(&jV, &V16, &EAB);
    for (int i = 0; i < 16; i++) {
        jac_mul_u64(&tabR[i], &jR, (uint64_t)i, &EAB);
        jac_mul_u64(&tabQ[i], &jQ, (uint64_t)i, &EAB);
    }
    int r1_16 = -1, r2_16 = -1;
    for (int u = 0; u < 16 && r1_16 < 0; u++) {
        for (int v = 0; v < 16; v++) {
            ADD(&jSum, &tabR[u], &tabQ[v], &EAB);
            if (is_jac_equal(&jSum, &jV)) {
                r1_16 = u;
                r2_16 = v;
                break;
            }
        }
    }
    if (r1_16 < 0 || (r1_16 & 1) == 0) return 0;

    /* Reconstruct Ppls_B and Qpls_B on EB */
    ec_curve_to_basis_2f_from_hint(&PQ2_B, &EB, a, cto.hint_B);
    ibz_copy_digits(&s_b, cto.scl2_B, P_COFACTOR_FOR_TWOPOW_LEN);
    memset(dscalar, 0, sizeof(dscalar));
    ibz_to_digits(dscalar, &s_b);
    ec_point_t Ppls_B, Qpls_B, P16_B, Q_scaled_B;
    ec_ladder3pt_bounded(&Ppls_B, dscalar, &PQ2_B.Q, &PQ2_B.P, &PQ2_B.PmQ, &EB, TORSION_PLUS_2POWER->_mp_size);
    fp2_copy(&Qpls_B.x, &cto.xQpls_B); fp2_set_one(&Qpls_B.z);

    /* P16_B = [2^(a-4)] Ppls_B (has order 16 since Ppls_B in EB[2^a]) */
    ec_mul(&P16_B, &EB, d2am4, TORSION_PLUS_2POWER->_mp_size, &Ppls_B);
    /* Q_scaled_B = [1 + 2^(a-4) * (r2_16 mod 4)] Qpls_B */
    ibz_mul(&tmp, &delta_k2, &ibz_const_one);
    uint64_t r2_mod4 = (uint64_t)(r2_16 & 3);
    ibz_set(&d_mod16, (int64_t)r2_mod4);
    ibz_mul(&tmp, &delta_k2, &d_mod16);
    ibz_add(&tmp, &tmp, &ibz_const_one);
    memset(dscalar, 0, sizeof(dscalar));
    ibz_to_digits(dscalar, &tmp);
    ec_mul(&Q_scaled_B, &EB, dscalar, TORSION_PLUS_2POWER->_mp_size, &Qpls_B);

    /* D^-1 mod 16 */
    ibz_mod(&d_mod16, &TORSION_D, &sixteen);
    int d16 = (int)ibz_get(&d_mod16), dinv = 1;
    for (int z = 1; z < 16; z += 2) if (((d16 * z) & 15) == 1) dinv = z;

    jac_point_t jQsc, jP16, jShift, jOut;
    lift_point(&jQsc, &Q_scaled_B, &EB);
    lift_point(&jP16, &P16_B, &EB);

    for (int idx = 0; idx < 2; idx++) {
        int g = (idx == 0) ? 1 : 3;
        int c_mod4 = (r1_16 * g * dinv) & 3;
        /* Note: at k=2 (delta = 2^(a-4)), [4]([c * 2^(a-4)] Ppls_B) = [c * 2^(a-2)] Ppls_B = [(c mod 4)*4] ([2^(a-4)] Ppls_B) -> wait:
         * on T2.P1 = [D] Qpls_B', multiplying [c * 2^(a-4)] Ppls_B by D gives [D * c * 2^(a-4)] Ppls_B,
         * and then theta_chain_comput_strategy multiplies by 4 at final step n = a-2, giving [4 * D * c * 2^(a-4)] Ppls_B = [D * c * 2^(a-2)] Ppls_B,
         * which ONLY depends on (D * c) mod 4! Still, let's use full c_mod16 = (r1_16 * g * dinv) & 15 so even steps a-4 and a-3 stay exact isotropic! */
        int c_mod16 = (r1_16 * g * dinv) & 15;
        jac_mul_u64(&jShift, &jP16, (uint64_t)c_mod16, &EB);
        ADD(&jOut, &jQsc, &jShift, &EB);
        ec_point_t xzOut;
        jac_to_xz(&xzOut, &jOut);
        fp2_t zinv;
        fp2_copy(&zinv, &xzOut.z);
        fp2_inv(&zinv);

        ct_decode(&mut, ct_hon);
        ibz_add(&tmp, &s_ab, &delta_k2);
        ibz_mod(&tmp, &tmp, &two_a);
        memset(mut.scl2_AB, 0, sizeof(mut.scl2_AB));
        ibz_to_digits(mut.scl2_AB, &tmp);
        fp2_mul(&mut.xQpls_B, &xzOut.x, &zinv);
        ct_encode((idx == 0) ? ct_g1 : ct_g3, &mut);
    }
    return 1;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "full";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x42 + i);
    init_random_number(&drng_algorithm, seed, 48);

    unsigned long long pk_cap = kem_get_pk_len_bytes();
    unsigned long long sk_cap = kem_get_sk_len_bytes();
    unsigned long long ct_cap = kem_get_ct_len_bytes();
    unsigned long long ss_cap = kem_get_ss_len_bytes();

    unsigned char *pk = calloc(1, pk_cap);
    unsigned char *sk = calloc(1, sk_cap);
    unsigned char *ct = calloc(1, ct_cap);
    unsigned char *ct_pay = calloc(1, ct_cap);
    unsigned char *ct_ns = calloc(1, ct_cap);
    unsigned char *ct_g1 = calloc(1, ct_cap);
    unsigned char *ct_g3 = calloc(1, ct_cap);
    unsigned char *ss_e = calloc(1, ss_cap);
    unsigned char *ss_d = calloc(1, ss_cap);
    if (!pk || !sk || !ct || !ct_pay || !ct_ns || !ct_g1 || !ct_g3 || !ss_e || !ss_d) return 2;

    unsigned long long pkl = 0, skl = 0, ctl = 0, ssel = 0, ssdl = 0;
    if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 3;
    if (kem_enc(pk, pkl, ss_e, &ssel, ct, &ctl) != 0) return 4;
    if (kem_dec(sk, skl, ct, ctl, ss_d, &ssdl) != 0) return 5;
    if (ssdl != ssel || memcmp(ss_e, ss_d, ssel) != 0) return 6;

    if (strcmp(mode, "vg_honest") == 0) {
        return 0;
    }

    memcpy(ct_pay, ct, ctl);
    ct_pay[ctl - 1] ^= 0x01;
    if (!build_public_probes(ct_ns, ct_g1, ct_g3, ct)) return 7;

    if (strcmp(mode, "vg_nonsplit") == 0) {
        int rc = kem_dec(sk, skl, ct_ns, ctl, ss_d, &ssdl);
        printf("vg_nonsplit_rc=%d\n", rc);
        return 0;
    }

    int rc_pay = 0, sig_pay = 0, rc_ns = 0, sig_ns = 0, rc_g1 = 0, sig_g1 = 0, rc_g3 = 0, sig_g3 = 0;
    if (run_dec_child(sk, skl, ct_pay, ctl, &rc_pay, &sig_pay) != 0) return 8;
    if (run_dec_child(sk, skl, ct_ns, ctl, &rc_ns, &sig_ns) != 0) return 9;
    if (run_dec_child(sk, skl, ct_g1, ctl, &rc_g1, &sig_g1) != 0) return 10;
    if (run_dec_child(sk, skl, ct_g3, ctl, &rc_g3, &sig_g3) != 0) return 11;

    printf("honest=OK payload=(rc=%d,sig=%d) nonsplit=(rc=%d,sig=%d) mod4_g1=(rc=%d,sig=%d) mod4_g3=(rc=%d,sig=%d)\n",
           rc_pay, sig_pay, rc_ns, sig_ns, rc_g1, sig_g1, rc_g3, sig_g3);

    if (strcmp(mode, "assert_build") == 0) {
        /* payload flip splits -> rc=-1, sig=0; nonsplit -> sig=6 (SIGABRT);
         * among {g=1, g=3}, exactly ONE splits (rc=-1, sig=0) and ONE aborts (sig=6)! */
        if (!(rc_pay == -1 && sig_pay == 0)) return 12;
        if (sig_ns != 6) return 13;
        int splits = (rc_g1 == -1 && sig_g1 == 0) + (rc_g3 == -1 && sig_g3 == 0);
        int aborts = (sig_g1 == 6) + (sig_g3 == 6);
        if (!(splits == 1 && aborts == 1)) return 14;
    } else if (strcmp(mode, "release_ndebug") == 0) {
        if (!(rc_pay == -1 && sig_pay == 0 && rc_ns == -1 && sig_ns == 0 &&
              rc_g1 == -1 && sig_g1 == 0 && rc_g3 == -1 && sig_g3 == 0)) return 15;
    }
    return 0;
}
EOF

PIKE_SRCS="src/ngcc/common/KEM_AlgorithmInstance.c src/ngcc/common/drng.c src/ngcc/common/auxfunc.c
    src/common/generic/aes_c.c src/common/generic/fips202.c src/common/generic/pike_hash.c
    src/common/generic/tools.c src/intbig/ref/generic/intbig.c
    src/quaternion/ref/generic/algebra.c src/quaternion/ref/generic/ideal.c
    src/quaternion/ref/generic/dim4.c src/quaternion/ref/generic/dim2.c
    src/quaternion/ref/generic/integers.c src/quaternion/ref/generic/lattice.c
    src/quaternion/ref/generic/finit.c src/quaternion/ref/generic/printer.c
    src/quaternion/ref/generic/lll.c src/quaternion/ref/generic/matkermod.c
    src/klpt/ref/klptx/tools.c src/gf/ref/gfx/fp2.c src/gf/ref/gfx/mp.c
    src/ec/ref/pike_ecx/ec.c src/ec/ref/ecx/kps.c src/ec/ref/ecx/xisog.c src/ec/ref/ecx/xeval.c
    src/ec/ref/ecx/isog_chains.c src/ec/ref/pike_ecx/basis.c src/ec/ref/ecx/biextension.c
    src/hd/ref/hdx/hd.c src/hd/ref/hdx/theta_structure.c src/hd/ref/hdx/theta_isogenies.c
    src/id2iso/ref/id2isox/id2iso.c src/pike/ref/pikex_compressed/pike_compressed.c
    src/gf/ref/NGCC_1/fp_p479.c
    src/precomp/ref/NGCC_1/gf_constants.c src/precomp/ref/NGCC_1/torsion_constants.c
    src/precomp/ref/NGCC_1/endomorphism_action.c src/precomp/ref/NGCC_1/klpt_constants.c
    src/precomp/ref/NGCC_1/quaternion_data.c"

PIKE_INCS="-I$REF/src/ngcc/common -I$REF/include
    -I$REF/src/common/generic/include -I$REF/src/intbig/ref/generic/include
    -I$REF/src/quaternion/ref/generic/include -I$REF/src/precomp/ref/NGCC_1/include
    -I$REF/src/klpt/ref/include -I$REF/src/gf/ref/include -I$REF/src/ec/ref/include
    -I$REF/src/hd/ref/include -I$REF/src/id2iso/ref/include
    -I$REF/src/pike/ref/include -I$REF/src/pike/ref/pikex_compressed/include"

PIKE_DEFS="-DALGORITHM_INSTANCE=\"NGCC-1\" -DNGCC_PIKE_LEVEL=1 -DOUTPUT_BLANK_TEST_VECTORS=0 -DPIKE_XOF_BACKEND=2 -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX"

full_srcs=""
for s in $PIKE_SRCS; do full_srcs="$full_srcs $REF/$s"; done

# 2. Assertion-enabled Reference build (-O2, no -DNDEBUG)
# shellcheck disable=SC2086
"$CC" -std=gnu11 -O2 -w $PIKE_DEFS $PIKE_INCS "$WORK/driver.c" $full_srcs -lgmp -o "$WORK/pike_assert"
out_assert="$("$WORK/pike_assert" assert_build 2>&1)"
printf '[2] Assertion-enabled Reference NGCC-1 (-O2, no -DNDEBUG): %s\n' "$(printf '%s' "$out_assert" | grep 'honest=OK' || printf '%s' "$out_assert")"

# 3. Documented CMake Release build (-O3 -funroll-loops -DNDEBUG)
# shellcheck disable=SC2086
"$CC" -std=gnu99 -O3 -funroll-loops -DNDEBUG -g -w $PIKE_DEFS $PIKE_INCS "$WORK/driver.c" $full_srcs -lgmp -o "$WORK/pike_release"
out_rel="$("$WORK/pike_release" release_ndebug 2>&1)"
printf '[3] Documented CMake Release NGCC-1 (-O3 -funroll-loops -DNDEBUG): %s\n' "$out_rel"

# 4. Valgrind Memcheck on -DNDEBUG Release build (when valgrind is available)
if command -v valgrind >/dev/null 2>&1; then
    valgrind -q --error-exitcode=99 "$WORK/pike_release" vg_honest >/dev/null 2>"$WORK/vg_hon.err" ||
        bad "honest NGCC-1 Release kem_dec triggered Valgrind error"
    set +e
    valgrind -q --track-origins=yes --error-exitcode=99 "$WORK/pike_release" vg_nonsplit >/dev/null 2>"$WORK/vg_ns.err"
    vg_rc=$?
    set -e
    [ "$vg_rc" -eq 99 ] || bad "expected Valgrind uninitialised-value error on -DNDEBUG non-splitting ct (got rc=$vg_rc)"
    grep -Fq 'uninitialised' "$WORK/vg_ns.err" || bad "Valgrind output missing uninitialised diagnostic"
    printf '[4] Valgrind Memcheck (-O3 -DNDEBUG): honest control clean; non-splitting input produced an uninitialised diagnostic (exact origin/FO propagation not established)\n'
else
    printf '[4] Valgrind unavailable; skipped -DNDEBUG uninitialised-stack check\n'
fi

printf 'CONFIRMED %s (tested Reference NGCC-1 scope only): source failure-propagation defect and assertion-build reaction behavior; no ratio/full-key recovery claimed; -DNDEBUG undefined-behavior outcome is compiler/platform-dependent\n' "$ID"
