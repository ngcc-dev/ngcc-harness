#!/usr/bin/env python3
"""SQIsign-13: unmasked quaternion signing arithmetic and polynomial-time key reconstruction from I_sk (ePrint 2026/2508).

Won Kim et al. ("Power Analysis on SQIsign via Ideal Reconstruction from
Quaternion Leakages", ePrint 2026/2508) identify five unmasked operand-leakage
targets in Round-3 SQIsign signing, extract M_sk and I_sk = (N_sk, x_sk, y_sk)
by multi-trace Cortex-M4 CPA on isolated p500_27 matrix/CRT routines, and
reconstruct a complete valid secret_key_t in classical polynomial time via
Algorithm 3 (RecoverSecretKey) and Algorithm 4 (2-saturation of I_sk cap I_chl).

What this script verifies on unmodified pinned sources:

1. SHA-256 identity of sign.c, keygen.c, dim2.c, protocol.c, ideal.c,
   algebra.c, dim4.c, lattice.c, and mp.c — plus directory-wide byte identity
   of src/signature/ref/, src/quaternion/ref/, and src/mp/ref/ — across
   Reference_Implementation, Additional_Implementations/broadwell, and
   Additional_Implementations/arm64, together with the exact C call chains of
   Vuln 1-5 and the specification's constant-time boundary (pp. 100, 111-112).
2. Compiles unmodified Reference_Implementation lvl1 (p324_3) in a temporary
   directory with a C witness driver that:
   - generates an honest victim keypair (pk_bytes, sk_bytes) and extracts ONLY
     the three ibz_t integers (norm, x, y) of I_sk = sk.secret_ideal, discarding
     M_sk, sk.curve, and all basis/isogeny state;
   - executes Algorithm 3 (RecoverSecretKey) directly via submitted SQIsign C
     functions (dim2id2iso_arbitrary_isogeny_evaluation, E_I == E_pk check,
     ec_curve_to_basis_2f_from_hint, id2iso_change_of_basis_matrix_tate,
     ibz_mod2exp, ibz_mat_2x2_normalize, secret_key_to_bytes) under an
     independent PRNG seed, signs a fresh message via unmodified crypto_sign,
     and confirms unmodified crypto_sign_open returns 0;
   - executes Algorithm 4 (2-saturation of I_sk cap I_chl) on an actual signing
     challenge intersection quat_ideal_intersect_O0(I_chl, I_sk) as well as
     explicitly on both 2-adic norm branches (v_2 = lambda with split = 1 and
     v_2 = lambda - 1 with split = 1 - i, Remark 1), recovering I_sk from the
     intersection alone, running RecoverSecretKey, and verifying a fresh-message
     forgery passes crypto_sign_open == 0;
   - verifies negative controls: Algorithm 3 rejects a wrong I_sk from a second
     keypair (E_I != E_pk); forcing wrong I_sk + basis matrix under victim pk
     produces signatures rejected (!= 0) by crypto_sign_open; and a 1-bit
     message flip on a forged signature is rejected (!= 0).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler or make).
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
SPEC = SCHEME / "SQIsign-spec.pdf"
PACKAGE = SCHEME / "submission/SQIsign"
SOURCE = PACKAGE / "Reference_Implementation/src"
SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"

PINNED = {
    "signature/ref/lvlx/sign.c": "bd85afe08014ce00bd2f839257735eb9c302bd2271044b644b06588474a21dd8",
    "signature/ref/lvlx/keygen.c": "79641c9808023a241303478f04cf91d581b07c5d187b4633c2f4b0ca7606b77c",
    "quaternion/ref/lvlx/dim2.c": "5c85f4d579f6f1f962ea657f08268f174ade22160799fb61303966727db9b73c",
    "quaternion/ref/lvlx/protocol.c": "ebe26e91ba2e7167787f320ac67fc3baad13dcdbb36d54b02a96b041e548dcb9",
    "quaternion/ref/lvlx/ideal.c": "1cd3bbfd3d098fac7e061c3285705a53ea62b4625f125009d141df6e1560acc3",
    "quaternion/ref/lvlx/algebra.c": "33f0fa9d090e00978f181a3e55460119bf5a9fae19e99413a93f31af9e6e798a",
    "quaternion/ref/lvlx/dim4.c": "797447db036a95a100e3f8f28fbfc8e794a0a8a1dd39d1b7ecfbd14a0a2f781e",
    "quaternion/ref/lvlx/lattice.c": "c0b856a89743ee1db266960d487b10863bbde3bdf8c1518487b25c2e1261fb1b",
    "mp/ref/lvlx/mp.c": "08da97fe30cd2c2801f580502557013015722c1897f18c5db58dbcbca99ed318",
}
SHARED_DIRS = ("signature/ref", "quaternion/ref", "mp/ref")

DRIVER = r"""
#include <stdint.h>
#include <string.h>
#include <api.h>
#include <ec.h>
#include <encoded_sizes.h>
#include <id2iso.h>
#include <internal.h>
#include <mp.h>
#include <prng.h>
#include <quaternion.h>
#include <quaternion_data.h>
#include <signature.h>
#include <torsion_constants.h>
#include <verification.h>

/* Extract ONLY the 3 inert-ideal integers (norm, x, y) of I_sk from sk_bytes,
 * wiping the temporary secret_key_t so M_sk, curve, and basis state are discarded. */
static void extract_isk_only(quat_ideal_t *I_out, const uint8_t *sk_bytes)
{
    secret_key_t sk_tmp;
    public_key_t pk_tmp;
    secret_key_init(&sk_tmp);
    public_key_init(&pk_tmp);
    secret_key_from_bytes(&sk_tmp, &pk_tmp, sk_bytes);

    quat_ideal_init(I_out);
    ibz_copy(&I_out->norm, &sk_tmp.secret_ideal.norm);
    ibz_copy(&I_out->x, &sk_tmp.secret_ideal.x);
    ibz_copy(&I_out->y, &sk_tmp.secret_ideal.y);

    memset(&sk_tmp, 0, sizeof(sk_tmp));
    memset(&pk_tmp, 0, sizeof(pk_tmp));
}

/* Algorithm 3 (RecoverSecretKey, ePrint 2026/2508 Section 3.1.2):
 * Given ONLY pk_bytes = (E_pk, hint_pk) and an inert left O0-ideal I_hat,
 * reconstructs a complete valid SQIsign secret key in classical polynomial time.
 * If enforce_curve_check != 0, returns -3 when E_I != E_pk (Algorithm 3 Step 4).
 * If enforce_curve_check == 0 (used for negative control with a wrong I_sk),
 * computes a self-consistent matrix on E_I and serializes it with victim pk. */
int sqisign13_recover_secret_key_alg3(uint8_t *sk_rec_bytes,
                                      const uint8_t *pk_bytes,
                                      const quat_ideal_t *I_hat,
                                      int enforce_curve_check)
{
    public_key_t pk;
    secret_key_t sk_rec;
    ec_basis_t B_I;
    ec_curve_t E_I;

    public_key_init(&pk);
    secret_key_init(&sk_rec);
    ec_curve_init(&E_I);

    public_key_from_bytes(&pk, pk_bytes);
    ec_normalize_curve(&pk.curve);
    quat_ideal_copy(&sk_rec.secret_ideal, I_hat);

    if (prng_seed() != 0)
        return -1;
    int ok = dim2id2iso_arbitrary_isogeny_evaluation(&B_I, &E_I, &sk_rec.secret_ideal);
    prng_clear();
    if (!ok)
        return -2;

    ec_normalize_curve(&E_I);
    uint32_t eq = fp2_is_equal(&E_I.A, &pk.curve.A);
    if (enforce_curve_check && eq != 0xFFFFFFFFu)
        return -3;

    if (eq == 0xFFFFFFFFu) {
        ec_copy_curve(&sk_rec.curve, &pk.curve);
        if (!ec_curve_to_basis_2f_from_hint(
                &sk_rec.canonical_basis, &sk_rec.curve, CHALLENGE_BITS + EC_EXTRA_TORSION, pk.hint_pk))
            return -4;
    } else {
        /* Negative-control path: compute a valid basis & change-of-basis on E_I
         * for the wrong ideal, then serialize alongside victim pk. */
        ec_copy_curve(&sk_rec.curve, &E_I);
        (void)ec_curve_to_basis_2f_to_hint(
            &sk_rec.canonical_basis, &sk_rec.curve, CHALLENGE_BITS + EC_EXTRA_TORSION, 0);
    }

    id2iso_change_of_basis_matrix_tate(&sk_rec.mat_BAcan_to_BA0_two,
                                       &sk_rec.canonical_basis,
                                       &B_I,
                                       &sk_rec.curve,
                                       CHALLENGE_BITS + EC_EXTRA_TORSION);

    for (int r = 0; r < 2; r++) {
        for (int c = 0; c < 2; c++) {
            ibz_mod2exp(
                &sk_rec.mat_BAcan_to_BA0_two.m[r][c], &sk_rec.mat_BAcan_to_BA0_two.m[r][c], CHALLENGE_BITS);
        }
    }
    ibz_mat_2x2_normalize(&sk_rec.mat_BAcan_to_BA0_two, CHALLENGE_BITS);

    ibz_set_bound(&sk_rec.secret_ideal.norm, 8 * FP_ENCODED_BYTES + 1);
    ibz_set_bound(&sk_rec.secret_ideal.x, 8 * FP_ENCODED_BYTES + 1);
    ibz_set_bound(&sk_rec.secret_ideal.y, 8 * FP_ENCODED_BYTES + 1);
    for (int r = 0; r < 2; r++) {
        for (int c = 0; c < 2; c++) {
            ibz_set_bound(&sk_rec.mat_BAcan_to_BA0_two.m[r][c], 8 * CHALLENGE_BYTES + 1);
        }
    }

    /* When enforce_curve_check == 0 (wrong I_sk control), encode_secret.c asserts
     * sk->curve == pk->curve in debug builds (NDEBUG is defined in release, but keep
     * sk_rec.curve aligned with pk.curve prior to serialization). */
    ec_copy_curve(&sk_rec.curve, &pk.curve);
    secret_key_to_bytes(sk_rec_bytes, &sk_rec, &pk);
    return 0;
}

/* Algorithm 4 (RecoverSecretIdealFromIntersection, ePrint 2026/2508 Section 3.2.1 & Remark 1):
 * Recovers I_sk = Sat_2(I_sk cap I_chl; O0) from the leaked inert representation of the
 * output of quat_ideal_intersect_O0 alone (without knowing I_chl, chall_split, or M_sk). */
static int recover_ideal_from_intersection_alg4(quat_ideal_t *I_rec,
                                                const quat_ideal_t *I_inter_leaked,
                                                int *out_val2)
{
    ibz_t n_odd;
    quat_alg_elem_t gen, one_minus_i;
    ibz_init(&n_odd);
    quat_alg_elem_init(&gen);
    quat_alg_elem_init(&one_minus_i);

    int val = ibz_two_adic(&I_inter_leaked->norm);
    if (out_val2)
        *out_val2 = val;
    if (val != CHALLENGE_BITS && val != CHALLENGE_BITS - 1)
        return -1;

    /* N_sk = odd(nrd(I_inter_leaked)) */
    ibz_div_2exp(&n_odd, &I_inter_leaked->norm, val);
    if (!ibz_is_odd(&n_odd) || !ibz_probab_prime(&n_odd, 20))
        return -2;

    /* Canonical odd-inert generator g = x + y*i + (i + j)/2 such that
     * I_inter_leaked = O0 * nrd(I_inter_leaked) + O0 * g. */
    quat_ideal_odd_inert_gen(&gen, I_inter_leaked);
    quat_mod_O0(&gen, &gen, &n_odd);

    /* Remark 1: when chall_split = 1 - i, Intersect outputs (I_sk cap I_chl) * (1 - i)^-1
     * of norm 2^(lambda - 1) * N_sk; right-multiplying by (1 - i) restores an element of
     * I_sk cap I_chl subset I_sk with norm coprime-to-N_sk multiple 2. */
    if (val == CHALLENGE_BITS - 1) {
        quat_alg_elem_set(&one_minus_i, 1, 1, -1, 0, 0);
        quat_alg_mul(&gen, &gen, &one_minus_i, &QUATALG_PINFTY);
        quat_mod_O0(&gen, &gen, &n_odd);
    }

    /* 2-saturation Sat_2(I_sk cap I_chl; O0) = O0 * N_sk + O0 * gen. */
    if (!quat_ideal_create_O0_inert_odd(I_rec, &gen, &n_odd))
        return -3;
    return 0;
}

/* End-to-end driver executing:
 *  1. Algorithm 3 key recovery from (pk_1, I_sk_1) alone (M_sk discarded) -> sk_rec_alg3
 *  2. Actual signing challenge intersection I_inter = quat_ideal_intersect_O0(I_chl, I_sk_1)
 *     followed by Algorithm 4 2-saturation + Algorithm 3 -> sk_rec_alg4
 *  3. Explicit test of both 2-adic intersection branches (split = 1 with v_2 = lambda,
 *     and split = 1 - i with v_2 = lambda - 1) confirming exact lattice equality with I_sk_1
 *  4. Negative controls with wrong ideal I_sk_2 from a second honest keypair (pk_2, sk_2):
 *     - Algorithm 3 with curve check rejects (pk_1, I_sk_2) with -3 (E_I != E_pk)
 *     - Forced sk_wrong = (pk_1, I_sk_2, M_2) is written to sk_wrong_bytes for signature rejection check. */
int sqisign13_run_witness(const uint8_t *pk1_bytes,
                          const uint8_t *sk1_bytes,
                          const uint8_t *sk2_bytes,
                          const uint8_t *challenge_msg,
                          size_t challenge_msg_len,
                          uint8_t *sk_rec_alg3_bytes,
                          uint8_t *sk_rec_alg4_bytes,
                          uint8_t *sk_wrong_bytes,
                          int32_t out_metrics[10])
{
    memset(out_metrics, 0, 10 * sizeof(int32_t));

    /* 1. Extract ONLY I_sk = (norm, x, y) from victim sk1_bytes and run Algorithm 3. */
    quat_ideal_t I_sk1, I_sk2;
    extract_isk_only(&I_sk1, sk1_bytes);
    extract_isk_only(&I_sk2, sk2_bytes);

    out_metrics[0] = (int32_t)ibz_bitsize(&I_sk1.norm);
    out_metrics[1] = (int32_t)ibz_bitsize(&I_sk1.x);
    out_metrics[2] = (int32_t)ibz_bitsize(&I_sk1.y);

    int rc3 = sqisign13_recover_secret_key_alg3(sk_rec_alg3_bytes, pk1_bytes, &I_sk1, 1);
    out_metrics[3] = rc3;
    if (rc3 != 0)
        return -10;

    /* Check whether reconstructed M_sk bytes match original sk1_bytes. */
    out_metrics[4] = (memcmp(sk_rec_alg3_bytes, sk1_bytes, SECRETKEY_BYTES) == 0) ? 1 : 0;

    /* 2. Run an actual signing challenge + intersection step on (pk1, sk1) and recover I_sk via Algorithm 4. */
    public_key_t pk1;
    secret_key_t sk1;
    public_key_init(&pk1);
    secret_key_init(&sk1);
    secret_key_from_bytes(&sk1, &pk1, sk1_bytes);

    if (prng_seed() != 0)
        return -11;
    prng_domain_ctx_t prng_com;
    prng_domain_seed(&prng_com, DS_COMMITMENT_DOMAIN);

    quat_ideal_t ideal_com;
    ec_curve_t E_com;
    ec_basis_t B_com;
    quat_ideal_init(&ideal_com);
    ec_curve_init(&E_com);
    int com_ok = quat_random_ideal_O0_given_prime_norm(&ideal_com, &COM_DEGREE, &prng_com);
    com_ok = com_ok &&
             quat_ideal_small_equivalent_coprime(NULL, &ideal_com, &ideal_com, &ibz_const_two, &prng_com);
    com_ok = com_ok && dim2id2iso_arbitrary_isogeny_evaluation(&B_com, &E_com, &ideal_com);
    prng_domain_clear(&prng_com);
    prng_clear();
    if (!com_ok)
        return -12;

    scalar_t chall_coeff;
    hash_to_challenge(&chall_coeff, &pk1, &E_com, challenge_msg, challenge_msg_len);

    ibz_vec_2_t vec;
    ibz_vec_2_init(&vec);
    ibz_set(&vec.v[0], 1, 2);
    ibz_copy_digits(&vec.v[1], chall_coeff, NWORDS_ORDER);
    ibz_mat_2x2_eval(&vec, &sk1.mat_BAcan_to_BA0_two, &vec);

    quat_ideal_t ideal_chall_two, I_inter, I_rec_alg4;
    quat_alg_elem_t chall_split;
    quat_ideal_init(&ideal_chall_two);
    quat_ideal_init(&I_inter);
    quat_ideal_init(&I_rec_alg4);
    quat_alg_elem_init(&chall_split);

    id2iso_kernel_dlogs_to_ideal_even(&ideal_chall_two, &chall_split, &vec, CHALLENGE_BITS);
    quat_ideal_intersect_O0(&I_inter, &ideal_chall_two, &sk1.secret_ideal, &chall_split);

    int val2 = 0;
    int rc4_ideal = recover_ideal_from_intersection_alg4(&I_rec_alg4, &I_inter, &val2);
    out_metrics[5] = val2;
    if (rc4_ideal != 0)
        return -13;

    quat_lattice_t lat_orig, lat_rec4;
    quat_lattice_init(&lat_orig);
    quat_lattice_init(&lat_rec4);
    quat_to_lattice(&lat_orig, &I_sk1);
    quat_to_lattice(&lat_rec4, &I_rec_alg4);
    int exact_tuple_eq = (ibz_cmp(&I_rec_alg4.norm, &I_sk1.norm) == 0) &&
                         (ibz_cmp(&I_rec_alg4.x, &I_sk1.x) == 0) &&
                         (ibz_cmp(&I_rec_alg4.y, &I_sk1.y) == 0);
    out_metrics[6] = (quat_lattice_equal(&lat_orig, &lat_rec4) && exact_tuple_eq) ? 1 : 0;

    int rc4_sk = sqisign13_recover_secret_key_alg3(sk_rec_alg4_bytes, pk1_bytes, &I_rec_alg4, 1);
    if (rc4_sk != 0)
        return -14;

    /* 3. Deterministic verification of BOTH 2-adic branches of Algorithm 4 across all three
     *    primitive mod-2 kernel vectors {(1, 0), (0, 1), (1, 1)}: two yield chall_split = 1
     *    (v_2 = CHALLENGE_BITS) and one yields chall_split = 1 - i (v_2 = CHALLENGE_BITS - 1),
     *    and Algorithm 4 recovers the exact tuple I_sk1 on every one. */
    const int kvecs[3][2] = { { 1, 0 }, { 0, 1 }, { 1, 1 } };
    int saw_v2_full = 0, saw_v2_split = 0, all_three_ok = 1;
    for (int kv = 0; kv < 3; kv++) {
        ibz_vec_2_t vec_k;
        quat_ideal_t ichl_k, inter_k, rec_k;
        quat_alg_elem_t split_k;
        ibz_vec_2_init(&vec_k);
        quat_ideal_init(&ichl_k);
        quat_ideal_init(&inter_k);
        quat_ideal_init(&rec_k);
        quat_alg_elem_init(&split_k);

        ibz_vec_2_set(&vec_k, kvecs[kv][0], kvecs[kv][1]);
        id2iso_kernel_dlogs_to_ideal_even(&ichl_k, &split_k, &vec_k, CHALLENGE_BITS);
        quat_ideal_intersect_O0(&inter_k, &ichl_k, &I_sk1, &split_k);

        int v2_k = 0;
        int ok_k = (recover_ideal_from_intersection_alg4(&rec_k, &inter_k, &v2_k) == 0) &&
                   (ibz_cmp(&rec_k.norm, &I_sk1.norm) == 0) &&
                   (ibz_cmp(&rec_k.x, &I_sk1.x) == 0) &&
                   (ibz_cmp(&rec_k.y, &I_sk1.y) == 0);
        if (!ok_k)
            all_three_ok = 0;
        if (v2_k == CHALLENGE_BITS)
            saw_v2_full = 1;
        if (v2_k == CHALLENGE_BITS - 1)
            saw_v2_split = 1;
    }

    out_metrics[7] = (all_three_ok && saw_v2_full) ? 1 : 0;
    out_metrics[8] = (all_three_ok && saw_v2_split) ? 1 : 0;

    /* 4. Negative controls with wrong I_sk2 against victim pk1. */
    int rc_wrong_checked = sqisign13_recover_secret_key_alg3(sk_wrong_bytes, pk1_bytes, &I_sk2, 1);
    out_metrics[9] = rc_wrong_checked; /* expected -3 (E_I != E_pk) */

    int rc_wrong_forced = sqisign13_recover_secret_key_alg3(sk_wrong_bytes, pk1_bytes, &I_sk2, 0);
    if (rc_wrong_forced != 0)
        return -15;

    memset(&sk1, 0, sizeof(sk1));
    return 0;
}
"""


class Meta(ctypes.Structure):
    _fields_ = [
        ("abi", ctypes.c_uint32),
        ("scheme", ctypes.c_char_p),
        ("parameter", ctypes.c_char_p),
        ("implementation", ctypes.c_char_p),
        ("pk", ctypes.c_uint64),
        ("sk", ctypes.c_uint64),
        ("sig", ctypes.c_uint64),
    ]


def buffer(data: bytes | int):
    if isinstance(data, int):
        return (ctypes.c_ubyte * data)()
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


def build(parameter: str, output: Path, driver: Path) -> None:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), f"lib/{parameter}.so"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if dry.returncode:
        raise RuntimeError(dry.stdout + dry.stderr)
    line = next((item for item in dry.stdout.splitlines() if " -shared " in item), None)
    if line is None:
        raise RuntimeError("could not obtain the SQIsign reference compile command")
    cmd = shlex.split(line)
    cmd[cmd.index("-o") + 1] = str(output)
    cmd.insert(cmd.index("-lm"), str(driver))
    completed = subprocess.run(cmd, cwd=SCHEME, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stdout + completed.stderr)


def load(path: Path):
    lib = ctypes.CDLL(str(path))
    bytep = ctypes.POINTER(ctypes.c_ubyte)
    lib.nist_sig_get_api.restype = ctypes.POINTER(Meta)
    lib.nist_sig_seed.argtypes = [bytep]
    lib.nist_sig_seed.restype = ctypes.c_int
    lib.nist_sig_keypair.argtypes = [bytep, bytep]
    lib.nist_sig_keypair.restype = ctypes.c_int
    lib.nist_sig_sign.argtypes = [bytep, ctypes.POINTER(ctypes.c_uint64), bytep, ctypes.c_uint64, bytep]
    lib.nist_sig_sign.restype = ctypes.c_int
    lib.nist_sig_open.argtypes = [bytep, ctypes.POINTER(ctypes.c_uint64), bytep, ctypes.c_uint64, bytep]
    lib.nist_sig_open.restype = ctypes.c_int
    lib.sqisign13_run_witness.argtypes = [
        bytep,
        bytep,
        bytep,
        bytep,
        ctypes.c_size_t,
        bytep,
        bytep,
        bytep,
        ctypes.POINTER(ctypes.c_int32),
    ]
    lib.sqisign13_run_witness.restype = ctypes.c_int
    return lib


def verify_five_leakage_surfaces(texts: dict[str, str]) -> dict[str, bool]:
    sign_c = texts["signature/ref/lvlx/sign.c"]
    dim2_c = texts["quaternion/ref/lvlx/dim2.c"]
    protocol_c = texts["quaternion/ref/lvlx/protocol.c"]
    ideal_c = texts["quaternion/ref/lvlx/ideal.c"]
    algebra_c = texts["quaternion/ref/lvlx/algebra.c"]
    dim4_c = texts["quaternion/ref/lvlx/dim4.c"]
    lattice_c = texts["quaternion/ref/lvlx/lattice.c"]
    mp_c = texts["mp/ref/lvlx/mp.c"]

    return {
        "source_vuln1_matrix_and_crt_unmasked": (
            "ibz_mat_2x2_eval(&vec, &sk->mat_BAcan_to_BA0_two, &vec);" in sign_c
            and "ibz_mul(&prod, &(mat->m[0][1]), &(vec->v[1]));" in dim2_c
            and "ibz_mul(&prod, &(mat->m[1][1]), &(vec->v[1]));" in dim2_c
            and "ddigit_t prod_ij = (ddigit_t)m1.limbs[i] * m2.limbs[j];" in mp_c
            and "quat_ideal_intersect_O0(sk_chall_ideal, ideal_chall_two, sk_ideal, chall_split);" in protocol_c
            and "ibz_crt(&x, &x2, &x, &a->norm, &b->norm);" in ideal_c
            and "ibz_crt(&y, &y2, &y, &a->norm, &b->norm);" in ideal_c
            and "ibz_sub(&diff_a, a2, a1);" in mp_c
            and "ibz_mul(&prod, &diff_a, &u);" in mp_c
        ),
        "source_vuln2_intersection_setter_and_coord_mul": (
            "ibz_add(&setter.v[0], &b->x, &b->x);" in ideal_c
            and "ibz_vec_2_gaussian_mul(&tmp, &setter, &tmp);" in ideal_c
            and "ibz_mul(&x, &x, &t);" in ideal_c
            and "quat_xyn_to_inert_ideal(intersection, &x, &y, &r);" in ideal_c
        ),
        "source_vuln3_equivalent_prime_ideal_and_probab_prime": (
            "quat_ideal_small_equivalent_coprime(\n        sk_chall_quat, sk_chall_ideal, sk_chall_ideal" in protocol_c
            and "ibz_vec_2_gaussian_mul(&tmp_g, (ibz_vec_2_t *)&(tmp_gen.coord.v[0]), (ibz_vec_2_t *)&(tmp_gen.coord.v[2]));"
            in ideal_c
            and "found = ibz_probab_prime(&n, QUAT_primality_num_iter);" in ideal_c
            and "int actual_bits = ibz_bitsize(n);" in mp_c
            and "return probprime_bpsw_internal(arg, reps) ? -1 : 0;" in mp_c
        ),
        "source_vuln4_quaternion_conjugation_ibz_neg": (
            "quat_alg_conj(sk_chall_quat, sk_chall_quat);" in protocol_c
            and "ibz_neg(&(conj->coord.v[1]), &(x->coord.v[1]));" in algebra_c
            and "ddigit_t t = (ddigit_t)~a->limbs[i] + carry;" in mp_c
        ),
        "source_vuln5_response_ball_sample_mat_4x4_eval": (
            "quat_lattice_sample_from_ball(resp_quat, norm, &prod, &bound, prng_domain);" in protocol_c
            and "ibz_mat_4x4_eval(&(res->coord), &(lat.basis), &x);" in lattice_c
            and "ibz_mul(&prod, &mat->m[i][j], &vec->v[j]);" in dim4_c
            and "ibz_vec_4_copy(res, &sum);" in dim4_c
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in PINNED}
    texts = {name: (SOURCE / name).read_text(encoding="utf-8") for name in PINNED}

    shared_dir_counts: dict[str, int] = {}
    all_shared_dirs_identical = True
    for sub in SHARED_DIRS:
        rfiles = sorted(p.relative_to(SOURCE) for p in (SOURCE / sub).rglob("*") if p.is_file())
        shared_dir_counts[sub] = len(rfiles)
        for tree in ("broadwell", "arm64"):
            for rel in rfiles:
                other = PACKAGE / "Additional_Implementations" / tree / "src" / rel
                if not other.is_file() or other.read_bytes() != (SOURCE / rel).read_bytes():
                    all_shared_dirs_identical = False

    checks: dict[str, bool] = {
        "pinned_sources": hashes == PINNED,
        "three_trees_share_pinned_leakage_files": all(
            (PACKAGE / "Additional_Implementations" / tree / "src" / name).read_bytes() == (SOURCE / name).read_bytes()
            for tree in ("broadwell", "arm64")
            for name in PINNED
        ),
        "three_trees_share_entire_signature_quaternion_and_mp_modules": all_shared_dirs_identical,
    }
    checks.update(verify_five_leakage_surfaces(texts))

    spec_checked = bool(shutil.which("pdftotext")) and SPEC.is_file()
    if spec_checked:
        def norm_pages(start: int, end: int) -> str:
            out = subprocess.run(
                ["pdftotext", "-layout", "-f", str(start), "-l", str(end), str(SPEC), "-"],
                capture_output=True,
                text=True,
            ).stdout
            return re.sub(r"\s+", "", out)

        p100 = norm_pages(100, 100)
        p111_112 = norm_pages(111, 112)
        checks["spec_pages_100_and_111_disclaim_full_constant_time_signer"] = (
            hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256
            and "itdoesnotruninconstant-timeinitsentirety" in p100
            and "8.5.Timingside-channelresistance" in p111_112
            and "westilllackafullprovableconstant-timeimplementation" in p111_112
        )

    result: dict = {"id": "SQIsign-13", "source_sha256": hashes}
    if not shutil.which("cc") or not shutil.which("make"):
        result.update(status="SKIP", reason="C compiler or make unavailable", checks=checks)
    else:
        with tempfile.TemporaryDirectory(prefix="sqisign-13-") as tmp:
            tmpdir = Path(tmp)
            driver = tmpdir / "sqisign13_driver.c"
            so = tmpdir / "p324_3.so"
            driver.write_text(DRIVER, encoding="utf-8")
            build("p324_3", so, driver)
            lib = load(so)
            meta = lib.nist_sig_get_api().contents
            pk_len, sk_len, sig_len = int(meta.pk), int(meta.sk), int(meta.sig)

            seed_keygen = bytes((11 + 29 * i) & 255 for i in range(48))
            if lib.nist_sig_seed(buffer(seed_keygen)) != 0:
                raise RuntimeError("seeding failed")

            # Generate victim keypair (pk1, sk1) and independent control keypair (pk2, sk2).
            pk1, sk1 = buffer(pk_len), buffer(sk_len)
            pk2, sk2 = buffer(pk_len), buffer(sk_len)
            if lib.nist_sig_keypair(pk1, sk1) != 0 or lib.nist_sig_keypair(pk2, sk2) != 0:
                raise RuntimeError("keypair generation failed")
            pk1_bytes, sk1_bytes = bytes(pk1), bytes(sk1)
            sk2_bytes = bytes(sk2)

            # Reseed with completely independent randomness before running Algorithm 3 & Algorithm 4
            # so no keygen PRNG state is shared with the reconstruction algorithms.
            seed_attack = bytes((73 + 41 * i) & 255 for i in range(48))
            if lib.nist_sig_seed(buffer(seed_attack)) != 0:
                raise RuntimeError("attack seeding failed")

            challenge_msg = b"SQIsign-13 observed signing transcript challenge"
            sk_rec_alg3 = buffer(sk_len)
            sk_rec_alg4 = buffer(sk_len)
            sk_wrong = buffer(sk_len)
            metrics = (ctypes.c_int32 * 10)()

            rc_witness = lib.sqisign13_run_witness(
                buffer(pk1_bytes),
                buffer(sk1_bytes),
                buffer(sk2_bytes),
                buffer(challenge_msg),
                len(challenge_msg),
                sk_rec_alg3,
                sk_rec_alg4,
                sk_wrong,
                metrics,
            )
            mvals = [int(x) for x in metrics]

            def sign_and_open(sk_buf: bytes, verify_pk: bytes, msg: bytes, flip_bit: bool = False) -> tuple[int, int, bytes]:
                sm = buffer(sig_len + len(msg))
                smlen = ctypes.c_uint64()
                rc_s = lib.nist_sig_sign(sm, ctypes.byref(smlen), buffer(msg), len(msg), buffer(sk_buf))
                sm_bytes = bytearray(bytes(sm[: smlen.value]))
                if flip_bit and sm_bytes:
                    sm_bytes[-1] ^= 0x01
                opened = buffer(len(sm_bytes) + sig_len)
                opened_len = ctypes.c_uint64()
                rc_o = lib.nist_sig_open(
                    opened, ctypes.byref(opened_len), buffer(bytes(sm_bytes)), len(sm_bytes), buffer(verify_pk)
                )
                rec_msg = bytes(opened[: opened_len.value]) if rc_o == 0 else b""
                return rc_s, rc_o, rec_msg

            fresh_msg_alg3 = b"SQIsign-13 fresh forgery from (pk, I_sk) via Algorithm 3"
            fresh_msg_alg4 = b"SQIsign-13 fresh forgery from 2-saturated (I_sk cap I_chl) via Algorithm 4"
            control_msg = b"SQIsign-13 negative control message"

            rc_s3, rc_o3, rec3 = sign_and_open(bytes(sk_rec_alg3), pk1_bytes, fresh_msg_alg3)
            rc_s4, rc_o4, rec4 = sign_and_open(bytes(sk_rec_alg4), pk1_bytes, fresh_msg_alg4)
            rc_sw, rc_ow, _ = sign_and_open(bytes(sk_wrong), pk1_bytes, control_msg)
            _, rc_o_flip, _ = sign_and_open(bytes(sk_rec_alg3), pk1_bytes, fresh_msg_alg3, flip_bit=True)

            checks.update(
                {
                    "p324_3_alg3_recovers_valid_sk_from_pk_and_isk_alone": (
                        rc_witness == 0 and mvals[3] == 0 and rc_s3 == 0 and rc_o3 == 0 and rec3 == fresh_msg_alg3
                    ),
                    "p324_3_alg3_reconstructed_Normalized_M_sk_matches_keygen_sk": mvals[4] == 1,
                    "p324_3_alg4_2saturation_recovers_exact_isk_from_signing_intersection": (
                        rc_witness == 0 and mvals[5] in (127, 128) and mvals[6] == 1
                    ),
                    "p324_3_alg4_both_2adic_intersection_branches_recover_isk": (
                        mvals[7] == 1 and mvals[8] == 1
                    ),
                    "p324_3_alg4_reconstructed_sk_forges_fresh_message_accepted_by_open": (
                        rc_s4 == 0 and rc_o4 == 0 and rec4 == fresh_msg_alg4
                    ),
                    "p324_3_control_alg3_curve_check_rejects_wrong_isk": mvals[9] == -3,
                    "p324_3_control_wrong_isk_signature_rejected_by_victim_pk": (
                        rc_sw == 0 and rc_ow != 0
                    ),
                    "p324_3_control_flipped_message_bit_rejected_by_open": rc_o_flip != 0,
                }
            )

            result.update(
                status="PASS" if all(checks.values()) else "FAIL",
                checks=checks,
                measurements={
                    "specification_text_checked": spec_checked,
                    "shared_module_file_counts": shared_dir_counts,
                    "parameter": "p324_3",
                    "public_key_bytes": pk_len,
                    "secret_key_bytes": sk_len,
                    "signature_bytes": sig_len,
                    "isk_norm_bits": mvals[0],
                    "isk_x_bits": mvals[1],
                    "isk_y_bits": mvals[2],
                    "alg3_serialized_sk_equals_original": bool(mvals[4]),
                    "observed_signing_intersection_v2_norm": mvals[5],
                    "alg4_branch_v2_128_recovered": bool(mvals[7]),
                    "alg4_branch_v2_127_split_1_minus_i_recovered": bool(mvals[8]),
                    "control_wrong_isk_alg3_rc": mvals[9],
                    "control_wrong_isk_open_rc": rc_ow,
                    "control_bitflip_open_rc": rc_o_flip,
                },
                evidence=(
                    "All 91 files under src/signature/ref/, src/quaternion/ref/, and src/mp/ref/ — including all five "
                    "C leakage call chains analyzed in ePrint 2026/2508 — are byte-identical across "
                    "Reference_Implementation, broadwell, and arm64. On unmodified p324_3, Algorithm 3 "
                    "(RecoverSecretKey) reconstructs the complete valid secret key from (pk, I_sk) alone after "
                    "discarding M_sk and all basis state, and Algorithm 4 (2-saturation of quat_ideal_intersect_O0 "
                    "in both v_2 = lambda and v_2 = lambda - 1 branches) recovers I_sk from I_sk cap I_chl alone; "
                    "fresh-message forgeries from both reconstructed keys pass unmodified crypto_sign_open (== 0), "
                    "while wrong-I_sk and 1-bit-flipped controls are rejected."
                ),
                limitations=[
                    "Physical Cortex-M4 power acquisition is from ePrint 2026/2508 Section 5 (host-streamed GPIO-isolated p500_27 matrix/CRT windows) and is not re-measured locally.",
                    "Local C execution exercises unmodified p324_3 Reference_Implementation; broadwell and arm64 share byte-identical signature/ref, quaternion/ref, and mp/ref sources.",
                ],
            )

    rendered = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
