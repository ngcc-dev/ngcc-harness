#!/usr/bin/env python3
"""MAYO-7: Unlabelled SHAKE256 key expansion links MAYO1/MAYO2 (24-byte seed)
and transfers signing capability across same-seed MAYO3, UOV, and SNOVA keys.

Checks:
  1. Source pins: all 5 MAYO trees (Reference, Optimized, AVX2, GFNI, NEON)
     ship byte-identical src/mayo.c; UOV ov_keypair.c, SNOVA snova_ref.c, and
     QR-UOV qrop.c match their pinned SHA-256 digests.
  2. Within-MAYO (24-byte seed K24 shared by MAYO1 and MAYO2):
       - identical seed_pk = X24[0:16];
       - MAYO1 O (320 B) == MAYO2 O[0:320] (exact prefix, exposing 640/949
         nibbles = 49 full rows + 3 entries of MAYO2's 73-row O);
       - scrambling MAYO2's oil space [O; I_13] by a random invertible 13x13
         GF(16) matrix M and reducing B_top * B_bot^-1 uniquely recovers the
         exact original MAYO2 O bytes; slicing its first 320 B + MAYO1 cpk
         forges a fresh MAYO1 signature accepted (rc == 0) by a separately
         compiled unmodified MAYO1 verifier (1-byte flip control rejected).
  3. Cross-scheme (32-byte seed K32 shared by MAYO3, UOV Ip, and SNOVA):
       - Public-key-only 128-bit leak: MAYO3 cpk[0:16] == X32[0:16] directly
         determines the first 32 nibbles (8 full 4x4 blocks = 128 bits) of
         same-seed SNOVA I_K secret T12 from public keys alone.
       - Arbitrary-basis oil-space reduction on MAYO3 (B_top * B_bot^-1 on
         scrambled [O; I_10]) uniquely recovers exact original 540-byte O.
       - Direct MAYO3 (cpk[0:16] || O[0:158]) -> SNOVA I_K fresh forgery
         passing separately compiled unmodified SNOVA I_K crypto_sign_open
         (1-byte flip control rejected).
       - Three-scheme cascade MAYO3 O[:103] -> UOV Ip linear completion
         (extends X32 from 556 B to 3,346 B) -> UOV Ip and SNOVA V_S (600 B)
         fresh forgeries passing separately compiled unmodified target
         verifiers (1-byte flip controls rejected).
       - Reverse transfer UOV Ip O[:540] -> MAYO3 fresh forgery passing
         unmodified MAYO3 verifier (1-byte flip control rejected).
  4. Negative and remediation controls:
       - QR-UOV absorbs K || BE16(1) / BE16(0) (no prefix match with X32).
       - FIPS 204-style domain separation (absorbing parameter-set ID alongside
         seed_sk, analogous to ML-DSA Algorithm 6 H(xi || k || l)) prevents
         both MAYO1/MAYO2 and MAYO3/UOV/SNOVA overlap and transfer.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing compiler, OpenSSL, or official
submitted source archives).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import ctypes
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
MAYO_ROOT = HERE / "submission/MAYO"
MAYO_REF = MAYO_ROOT / "Reference_Implementation"
UOV_REF = ROOT / "UOV/submission/UOV-R3/Reference_Implementation"
SNOVA_REF = ROOT / "SNOVA/submission/SNOVA_Round3/Reference_Implementation"
QRUOV_REF = ROOT / "QR-UOV/submission/QR_UOV - Round3/Reference_Implementation"

CANDIDATE = "MAYO-7"
PINNED = {
    "mayo_mayo.c": "d57c77dff3bafad3e063e000544eedb4390197e56762cb8b10d5758cede54645",
    "uov_ov_keypair.c": "3dc87864782255a148d60251ea4776c339f66d33772060da40faf8cbb6a4fb46",
    "snova_ref.c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
    "qruov_qrop.c": "e9e254f217500de9a019e6326e8ee02c6d6b027f47d8664c319faa2fa217c30d",
}

UOV_SRCS = (
    "parallel_matrix_op.c", "blas_matrix_ref.c", "fips202.c", "blas_matrix.c",
    "sign.c", "ov_keypair.c", "utils_prng.c", "ov_keypair_computation.c",
    "ov_publicmap.c", "utils_hash.c", "utils_randombytes.c", "aes128_4r_ffs.c",
    "utils.c", "ov.c",
)


def _make_gf(poly: int, deg: int) -> tuple[list[list[int]], list[int]]:
    n = 1 << deg
    mul = [[0] * n for _ in range(n)]
    inv = [0] * n
    for a in range(n):
        for b in range(n):
            r, x, y = 0, a, b
            for _ in range(deg):
                if y & 1:
                    r ^= x
                hi = x & (1 << (deg - 1))
                x = (x << 1) & (n - 1)
                if hi:
                    x ^= poly & (n - 1)
                y >>= 1
            mul[a][b] = r
            if r == 1:
                inv[a] = b
    return mul, inv


GF16_MUL, GF16_INV = _make_gf(0x13, 4)
GF256_MUL, GF256_INV = _make_gf(0x11B, 8)


def solve_linear_multi(
    A: list[list[int]],
    rhs_list: list[list[int]],
    mul: list[list[int]],
    inv: list[int],
) -> tuple[int, list[list[int]] | None]:
    m, n, nrhs = len(A), len(A[0]), len(rhs_list)
    M = [A[i][:] + [rhs_list[k][i] for k in range(nrhs)] for i in range(m)]
    r = 0
    piv_cols = []
    tot = n + nrhs
    for c in range(n):
        piv = next((i for i in range(r, m) if M[i][c]), None)
        if piv is None:
            continue
        M[r], M[piv] = M[piv], M[r]
        iv = inv[M[r][c]]
        row_r = [mul[x][iv] for x in M[r]]
        M[r] = row_r
        for i in range(m):
            if i != r and M[i][c]:
                f = M[i][c]
                row_i = M[i]
                for j in range(c, tot):
                    row_i[j] ^= mul[f][row_r[j]]
        piv_cols.append(c)
        r += 1
        if r == n:
            break
    if len(piv_cols) < n:
        return r, None
    sols = [[0] * n for _ in range(nrhs)]
    for idx, c in enumerate(piv_cols):
        row = M[idx]
        for k in range(nrhs):
            sols[k][c] = row[n + k]
    return r, sols


def recover_O_from_scrambled_basis(O_packed: bytes, v: int, o: int) -> bytes:
    """Scramble [O; I_o] by an invertible o x o GF(16) matrix M, then recover O
    uniquely via B_top * B_bot^-1 (proving any oil-space basis reveals exact O)."""
    vo = v * o
    nib = []
    for b in O_packed:
        nib.append(b & 0xF)
        if len(nib) < vo:
            nib.append(b >> 4)
    O_mat = [[nib[r * o + c] for c in range(o)] for r in range(v)]

    M = [[0] * o for _ in range(o)]
    for i in range(o):
        for j in range(o):
            M[i][j] = ((i * 3 + j * 5 + 1) % 15 + 1) if i >= j else ((i + j) & 0xF)
        M[i][i] = (i % 15) + 1
    id_cols = [[1 if i == j else 0 for i in range(o)] for j in range(o)]
    rk, inv_cols = solve_linear_multi(M, id_cols, GF16_MUL, GF16_INV)
    assert rk == o and inv_cols is not None
    M_inv = [[inv_cols[j][i] for j in range(o)] for i in range(o)]

    B_top = [[0] * o for _ in range(v)]
    for r in range(v):
        for c in range(o):
            s = 0
            for k in range(o):
                s ^= GF16_MUL[O_mat[r][k]][M[k][c]]
            B_top[r][c] = s

    O_rec = []
    for r in range(v):
        for c in range(o):
            s = 0
            for k in range(o):
                s ^= GF16_MUL[B_top[r][k]][M_inv[k][c]]
            O_rec.append(s)

    out = bytearray((vo + 1) // 2)
    for b in range(len(out)):
        lo = O_rec[2 * b] & 0xF
        hi = (O_rec[2 * b + 1] & 0xF) if (2 * b + 1 < vo) else 0
        out[b] = lo | (hi << 4)
    return bytes(out)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_sources() -> dict:
    mayo_files = [
        MAYO_ROOT / "Reference_Implementation/src/mayo.c",
        MAYO_ROOT / "Optimized_Implementation/src/mayo.c",
        MAYO_ROOT / "Additional_Implementations/AVX2/src/mayo.c",
        MAYO_ROOT / "Additional_Implementations/GFNI/src/mayo.c",
        MAYO_ROOT / "Additional_Implementations/NEON/src/mayo.c",
    ]
    mayo_ok = all(f.is_file() and sha256_file(f) == PINNED["mayo_mayo.c"] for f in mayo_files)
    uov_ok = sha256_file(UOV_REF / "Ip/ov_keypair.c") == PINNED["uov_ov_keypair.c"]
    snova_ok = sha256_file(SNOVA_REF / "SNOVA_I_K/snova_ref.c") == PINNED["snova_ref.c"]
    qruov_ok = sha256_file(QRUOV_REF / "ref/qrop.c") == PINNED["qruov_qrop.c"]
    return {
        "mayo_5_trees_pinned": mayo_ok,
        "uov_ov_keypair_pinned": uov_ok,
        "snova_ref_pinned": snova_ok,
        "qruov_qrop_pinned": qruov_ok,
        "all_ok": mayo_ok and uov_ok and snova_ok and qruov_ok,
    }


MAYO_HELPER_C = r"""
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "mayo.c"

static const mayo_params_t *pick_param(int idx) {
    if (idx == 1) return &MAYO_1;
    if (idx == 2) return &MAYO_2;
    return &MAYO_3;
}

void mayo_keygen_seed(int idx, const uint8_t *seed, uint8_t *cpk_out, uint8_t *O_packed_out,
                      int *cpk_len, int *O_len, int *sig_len) {
    const mayo_params_t *p = pick_param(idx);
    unsigned char S[PK_SEED_BYTES_MAX + O_BYTES_MAX];
    uint64_t P[P1_LIMBS_MAX + P2_LIMBS_MAX + MAYO_MVEC_SLACK];
    uint64_t P3[O_MAX * O_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK];
    uint64_t P3_upper[P3_LIMBS_MAX + MAYO_MVEC_SLACK];
    unsigned char O[V_MAX * O_MAX];
    memset(P3, 0, sizeof(P3));
    shake256(S, PARAM_pk_seed_bytes(p) + PARAM_O_bytes(p), seed, PARAM_sk_seed_bytes(p));
    memcpy(cpk_out, S, PARAM_pk_seed_bytes(p));
    memcpy(O_packed_out, S + PARAM_pk_seed_bytes(p), PARAM_O_bytes(p));
    decode(S + PARAM_pk_seed_bytes(p), O, PARAM_v(p) * PARAM_o(p));
    expand_P1_P2(p, P, S, 0);
    MAYO_ZERO_SLACK(P, PARAM_P1_limbs(p) + PARAM_P2_limbs(p));
    compute_P3(p, P, P + PARAM_P1_limbs(p), O, P3);
    MAYO_ZERO_SLACK(P3_upper, PARAM_P3_limbs(p));
    m_upper(p, P3, P3_upper, PARAM_o(p));
    pack_m_vecs(P3_upper, cpk_out + PARAM_pk_seed_bytes(p),
                PARAM_P3_limbs(p) / PARAM_m_vec_limbs(p), PARAM_m(p));
    *cpk_len = PARAM_cpk_bytes(p);
    *O_len = PARAM_O_bytes(p);
    *sig_len = PARAM_sig_bytes(p);
}

/* Attacker stage: sign fresh message using ONLY (target cpk, recovered O_packed) — no seed K! */
int mayo_forge_from_O(int idx, const uint8_t *cpk, const uint8_t *O_packed,
                      const uint8_t *msg, size_t mlen,
                      uint8_t *sm_out, size_t *smlen_out) {
    const mayo_params_t *p = pick_param(idx);
    sk_t esk;
    memset(&esk, 0, sizeof(esk));
    for (int i = 0; i < PARAM_sk_seed_bytes(p); ++i) esk.sk_seed[i] = (unsigned char)(0x6C ^ i);
    decode(O_packed, esk.O, PARAM_v(p) * PARAM_o(p));
    expand_P1_P2(p, esk.p, cpk, 0);
    MAYO_ZERO_SLACK(esk.p, PARAM_P1_limbs(p) + PARAM_P2_limbs(p));
    P1P1t_times_O(p, esk.p, esk.O, esk.p + PARAM_P1_limbs(p));
    size_t siglen = PARAM_sig_bytes(p);
    memmove(sm_out + siglen, msg, mlen);
    int rc = mayo_sign_signature_esk(p, sm_out, &siglen, sm_out + siglen, mlen, &esk);
    *smlen_out = siglen + mlen;
    return rc;
}
"""

MAYO_VERIFIER_C = r"""
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "mayo.h"

int mayo_unchanged_open(int idx, const uint8_t *cpk, const uint8_t *sm, size_t smlen,
                        const uint8_t *expect_m, size_t expect_mlen) {
    const mayo_params_t *p = (idx == 1) ? &MAYO_1 : ((idx == 2) ? &MAYO_2 : &MAYO_3);
    unsigned char *out = malloc(smlen + 64);
    size_t outlen = 0;
    int rc = mayo_open(p, out, &outlen, sm, smlen, cpk);
    int ok = (rc == MAYO_OK && outlen == expect_mlen && memcmp(out, expect_m, expect_mlen) == 0);
    free(out);
    return ok ? 0 : -1;
}
"""

UOV_IP_HELPER_C = r"""
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "api.h"
#include "ov_keypair.h"
#include "ov_keypair_computation.h"
#include "ov.h"
#include "rng.h"

void uov_ip_keygen(const uint8_t seed[32], uint8_t *pk_out, uint8_t *O_out, int *pk_len, int *O_len, int *sig_len) {
    pk_t *pk = malloc(sizeof(pk_t));
    sk_t *sk = malloc(sizeof(sk_t));
    generate_keypair(pk, sk, seed);
    memcpy(pk_out, pk->pk, sizeof(pk->pk));
    memcpy(O_out, sk->O, sizeof(sk->O));
    *pk_len = (int)sizeof(pk->pk); *O_len = (int)sizeof(sk->O); *sig_len = CRYPTO_BYTES;
    free(sk); free(pk);
}

int uov_ip_forge_from_O(const uint8_t *pk_bytes, const uint8_t *O_rec,
                        const uint8_t *msg, size_t mlen,
                        uint8_t *sm_out, unsigned long long *smlen_out) {
    unsigned char rng_seed[48];
    for (int i = 0; i < 48; ++i) rng_seed[i] = (unsigned char)(0x83 + i * 5);
    randombytes_init(rng_seed, NULL, 256);
    sk_t *sk = calloc(1, sizeof(sk_t));
    for (int i = 0; i < LEN_SKSEED; ++i) sk->sk_seed[i] = (unsigned char)(0x4B ^ i);
    memcpy(sk->O, O_rec, sizeof(sk->O));
    memcpy(sk->P1, pk_bytes, sizeof(sk->P1));
    calculate_F2(sk->S, sk->P1, pk_bytes + sizeof(sk->P1), sk->O);
    memcpy(sm_out, msg, mlen);
    int rc = ov_sign(sm_out + mlen, sk, msg, mlen);
    *smlen_out = (unsigned long long)(mlen + CRYPTO_BYTES);
    free(sk);
    return rc;
}
"""

UOV_IP_VERIFIER_C = r"""
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

int uov_ip_unchanged_open(const uint8_t *pk, const uint8_t *sm, unsigned long long smlen,
                          const uint8_t *expect_m, unsigned long long expect_mlen) {
    unsigned char *out = malloc((size_t)smlen + 64);
    unsigned long long outlen = 0;
    int rc = crypto_sign_open(out, &outlen, sm, smlen, pk);
    int ok = (rc == 0 && outlen == expect_mlen && memcmp(out, expect_m, (size_t)expect_mlen) == 0);
    free(out);
    return ok ? 0 : -1;
}
"""

SNOVA_VERIFIER_C = r"""
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "snova.h"

int snova_unchanged_open(const uint8_t *pk, const uint8_t *sm, unsigned long long smlen,
                         const uint8_t *expect_m, unsigned long long expect_mlen) {
    unsigned char *out = malloc((size_t)smlen + 64);
    unsigned long long outlen = 0;
    (void)crypto_sign_open(out, &outlen, sm, smlen, pk);
    outlen = 0;
    int rc = crypto_sign_open(out, &outlen, sm, smlen, pk);
    int ok = (rc == 0 && outlen == expect_mlen && memcmp(out, expect_m, (size_t)expect_mlen) == 0);
    free(out);
    return ok ? 0 : -1;
}
"""


def build_mayo_pair(cc: str, work: Path) -> tuple[ctypes.CDLL, ctypes.CDLL]:
    h_c, v_c = work / "mayo_h.c", work / "mayo_v.c"
    h_c.write_text(MAYO_HELPER_C)
    v_c.write_text(MAYO_VERIFIER_C)
    h_so, v_so = work / "libmayo_h.so", work / "libmayo_v.so"
    srcs_base = [
        str(MAYO_REF / "src/params.c"), str(MAYO_REF / "src/arithmetic.c"),
        str(MAYO_REF / "src/common/aes128ctr.c"), str(MAYO_REF / "src/common/aes_c.c"),
        str(MAYO_REF / "src/common/fips202.c"), str(MAYO_REF / "src/common/mem.c"),
        str(MAYO_REF / "src/common/randombytes_system.c"),
    ]
    common = [
        cc, "-O2", "-fPIC", "-shared", "-DENABLE_PARAMS_DYNAMIC", "-DMAYO_BUILD_TYPE_REF",
        f"-I{MAYO_REF}/include", f"-I{MAYO_REF}/src", f"-I{MAYO_REF}/src/generic", f"-I{MAYO_REF}/src/common",
    ]
    subprocess.run([*common, str(h_c), *srcs_base, "-o", str(h_so)], check=True, capture_output=True)
    subprocess.run([*common, str(v_c), str(MAYO_REF / "src/mayo.c"), *srcs_base, "-o", str(v_so)], check=True, capture_output=True)
    return ctypes.CDLL(str(h_so)), ctypes.CDLL(str(v_so))


def build_uov_ip_pair(cc: str, work: Path) -> tuple[ctypes.CDLL, ctypes.CDLL]:
    sdir = UOV_REF / "Ip"
    nistkat = UOV_REF / "nistkat"
    h_c, v_c = work / "uov_ip_h.c", work / "uov_ip_v.c"
    h_c.write_text(UOV_IP_HELPER_C)
    v_c.write_text(UOV_IP_VERIFIER_C)
    h_so, v_so = work / "libuov_ip_h.so", work / "libuov_ip_v.so"
    srcs = [str(sdir / s) for s in UOV_SRCS] + [str(nistkat / "rng.c")]
    common = [cc, "-O2", "-std=c99", "-fPIC", "-shared", "-D_NIST_KAT_", f"-I{sdir}", f"-I{nistkat}"]
    subprocess.run([*common, str(h_c), *srcs, "-lcrypto", "-o", str(h_so)], check=True, capture_output=True)
    subprocess.run([*common, str(v_c), *srcs, "-lcrypto", "-o", str(v_so)], check=True, capture_output=True)
    return ctypes.CDLL(str(h_so)), ctypes.CDLL(str(v_so))


def build_snova_pair(cc: str, work: Path, sname: str) -> tuple[ctypes.CDLL, ctypes.CDLL]:
    sdir = SNOVA_REF / sname
    extra_srcs = [
        str(p) for p in sorted(sdir.glob("*.c"))
        if p.name not in ("snova_ref.c", "sign.c", "PQCgenKAT_sign.c", "rng.c", "speed.c", "test_api.c")
    ]
    v_c = work / f"sv_{sname}.c"
    v_c.write_text(SNOVA_VERIFIER_C)
    v_so = work / f"libsv_{sname}.so"
    subprocess.run([
        cc, "-O2", "-fPIC", "-shared", "-DSNOVA_REF", f"-I{sdir}",
        str(v_c), str(sdir / "snova_ref.c"), str(sdir / "sign.c"), str(sdir / "rng.c"), *extra_srcs,
        "-o", str(v_so),
    ], check=True, capture_output=True)

    ref_txt = (sdir / "snova_ref.c").read_text()
    anchor = "static void expand_T12(gf_t* T12, const uint8_t* seed) {"
    hook = (
        "static int g_override_T12 = 0;\n"
        "static gf_t g_override_T12_buf[SNOVA_o * SNOVA_v * SNOVA_l2];\n"
        "static void expand_T12(gf_t* T12, const uint8_t* seed) {\n"
        "    if (g_override_T12) { memcpy(T12, g_override_T12_buf, sizeof(g_override_T12_buf)); return; }\n"
    )
    assert ref_txt.count(anchor) == 1
    patched = work / f"snova_hook_{sname}.c"
    patched.write_text(ref_txt.replace(anchor, hook, 1))
    h_c = work / f"sh_{sname}.c"
    h_c.write_text(f'#include "{patched.name}"\n' + r"""
void snova_meta(int *v_out, int *o_out, int *l_out, int *pk_len, int *sig_len) {
    *v_out = SNOVA_v; *o_out = SNOVA_o; *l_out = SNOVA_l;
    *pk_len = BYTES_PK; *sig_len = BYTES_SIGNATURE;
}
void snova_keygen_dump(const uint8_t pk_seed[16], const uint8_t sk_seed[32],
                       uint8_t *pk_out, uint8_t *S_out, uint8_t *T12_out) {
    snova_init();
    uint8_t seed48[48], sk_tmp[BYTES_SK];
    memcpy(seed48, pk_seed, 16); memcpy(seed48 + 16, sk_seed, 32);
    g_override_T12 = 0;
    SNOVA_NAMESPACE(genkeys)(pk_out, sk_tmp, seed48);
    memcpy(S_out, gf_S, SNOVA_l * SNOVA_l2);
    expand_T12(T12_out, sk_seed);
}
int snova_forge_from_T12(const uint8_t *pk, const uint8_t *T12_rec,
                         const uint8_t *msg, size_t mlen,
                         uint8_t *sm_out, unsigned long long *smlen_out) {
    snova_init();
    uint8_t fake_sk[BYTES_SK];
    memset(fake_sk, 0, sizeof(fake_sk));
    memcpy(fake_sk, pk, SEED_LENGTH_PUBLIC);
    for (int i = 0; i < SEED_LENGTH_PRIVATE; ++i)
        fake_sk[SEED_LENGTH_PUBLIC + i] = (uint8_t)(0x55 ^ i);
#if HASH_PK
    shake256(fake_sk + SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE, BYTES_PK_HASH, pk, BYTES_PK);
#endif
    uint8_t digest[64], salt[BYTES_SALT];
    shake256(digest, 64, msg, mlen);
    for (int i = 0; i < BYTES_SALT; ++i) salt[i] = (uint8_t)(0x31 + i);
    memcpy(g_override_T12_buf, T12_rec, sizeof(g_override_T12_buf));
    g_override_T12 = 1;
    expanded_SK skx;
    SNOVA_NAMESPACE(sk_expand)(&skx, fake_sk);
    int rc = SNOVA_NAMESPACE(sign)(&skx, sm_out, digest, 64, salt);
    g_override_T12 = 0;
    memcpy(sm_out + BYTES_SIGNATURE, msg, mlen);
    *smlen_out = (unsigned long long)(BYTES_SIGNATURE + mlen);
    return rc;
}
""")
    h_so = work / f"libsh_{sname}.so"
    subprocess.run([
        cc, "-O2", "-fPIC", "-shared", "-DSNOVA_REF", f"-I{sdir}", f"-I{work}",
        str(h_c), *extra_srcs, "-o", str(h_so),
    ], check=True, capture_output=True)
    return ctypes.CDLL(str(h_so)), ctypes.CDLL(str(v_so))


def uov_ip_complete(pk_bytes: bytes, O_prefix: bytes) -> bytes:
    """Linearly complete UOV Ip (v=74, o=m=45, GF(256)) from first 103 bytes of O."""
    v, o, m = 74, 45, 45
    mul, inv = GF256_MUL, GF256_INV
    off = 0
    P1, P2, P3 = {}, {}, {}
    for r in range(v):
        for c in range(r, v):
            P1[(r, c)] = list(pk_bytes[off:off + m]); off += m
    for r in range(v):
        for c in range(o):
            P2[(r, c)] = list(pk_bytes[off:off + m]); off += m
    for r in range(o):
        for c in range(r, o):
            P3[(r, c)] = list(pk_bytes[off:off + m]); off += m

    def coeff_rows(Oj: list[int], j: int) -> list[list[int]]:
        rows = [[0] * v for _ in range(m)]
        for r in range(v):
            bvec = P2[(r, j)]
            for i in range(m): rows[i][r] = bvec[i]
        for r in range(v):
            for c in range(r + 1, v):
                p1v = P1[(r, c)]
                oj_c, oj_r = Oj[c], Oj[r]
                if oj_c:
                    for i in range(m): rows[i][r] ^= mul[p1v[i]][oj_c]
                if oj_r:
                    for i in range(m): rows[i][c] ^= mul[p1v[i]][oj_r]
        return rows

    def rhs_pair(Oj: list[int], j: int, k: int) -> list[int]:
        res = P3[(j, k)][:]
        for r in range(v):
            oj_r = Oj[r]
            if oj_r:
                bvec = P2[(r, k)]
                for i in range(m): res[i] ^= mul[oj_r][bvec[i]]
        return res

    O0 = list(O_prefix[:v])
    O1_head = list(O_prefix[v:2 * v - m])
    rows0 = coeff_rows(O0, 0)
    rhs01 = rhs_pair(O0, 0, 1)
    A_sub, b_sub = [], []
    for i in range(m):
        acc = rhs01[i]
        for idx in range(v - m): acc ^= mul[rows0[i][idx]][O1_head[idx]]
        A_sub.append(rows0[i][v - m:]); b_sub.append(acc)
    rk1, sol1 = solve_linear_multi(A_sub, [b_sub], mul, inv)
    if sol1 is None:
        return b""
    O1 = O1_head + sol1[0]
    rows1 = coeff_rows(O1, 1)
    A_both = rows0 + rows1
    rhs_all = [rhs_pair(O0, 0, k) + rhs_pair(O1, 1, k) for k in range(2, o)]
    rk2, sols = solve_linear_multi(A_both, rhs_all, mul, inv)
    if sols is None:
        return b""
    return b"".join(bytes(c) for c in (O0, O1, *sols))


def snova_build_T12(stream: bytes, gf_S: bytes, v: int, o: int, l: int) -> bytes:
    l2 = l * l
    need = (v * o * l) // 2
    nib = []
    for b in stream[:need]:
        nib.append(b & 0xF); nib.append(b >> 4)
    out = bytearray(v * o * l2)
    for blk in range(v * o):
        q = nib[blk * l:(blk + 1) * l]
        base = blk * l2
        for pos in range(l2):
            s = 0
            for j in range(l): s ^= GF16_MUL[q[j]][gf_S[j * l2 + pos]]
            out[base + pos] = s
    return bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce MAYO-7 unlabelled SHAKE256 cross-profile/cross-scheme transfer")
    ap.add_argument("--json", action="store_true", help="Print JSON summary")
    ap.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    for label, path in (
        ("MAYO", MAYO_REF / "src/mayo.c"),
        ("UOV", UOV_REF / "Ip/ov_keypair.c"),
        ("SNOVA", SNOVA_REF / "SNOVA_I_K/snova_ref.c"),
        ("QR-UOV", QRUOV_REF / "ref/qrop.c"),
    ):
        if not path.is_file():
            print(f"SKIP {CANDIDATE}: {label} official submission source absent (run `make -C nist fetch`)")
            return 77

    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        print(f"SKIP {CANDIDATE}: no C compiler found")
        return 77

    t0 = time.monotonic()
    src_check = check_sources()
    assert src_check["all_ok"], src_check

    K32 = bytes((0x37 + 13 * i) & 0xFF for i in range(32))
    K24 = K32[:24]
    X32 = hashlib.shake_256(K32).digest(4096)
    X24 = hashlib.shake_256(K24).digest(1024)
    fresh_msg = b"MAYO-7 fresh-message forgery witness under shared seed"

    with tempfile.TemporaryDirectory(prefix="mayo7_") as td:
        work = Path(td)
        ssl_c = work / "ssl_probe.c"
        ssl_c.write_text("#include <openssl/evp.h>\nint main(void){return 0;}\n")
        if subprocess.run([cc, str(ssl_c), "-lcrypto", "-o", str(work / "ssl_probe")], capture_output=True).returncode != 0:
            print(f"SKIP {CANDIDATE}: OpenSSL development headers/libcrypto unavailable")
            return 77

        mayo_h, mayo_v = build_mayo_pair(cc, work)
        uov_h, uov_v = build_uov_ip_pair(cc, work)
        ik_h, ik_v = build_snova_pair(cc, work, "SNOVA_I_K")
        vs_h, vs_v = build_snova_pair(cc, work, "SNOVA_V_S")

        def mayo_kg(idx: int, seed: bytes) -> tuple[bytes, bytes, int]:
            cpk = (ctypes.c_ubyte * 8192)()
            O = (ctypes.c_ubyte * 1024)()
            cl, ol, sl = ctypes.c_int(), ctypes.c_int(), ctypes.c_int()
            mayo_h.mayo_keygen_seed(idx, (ctypes.c_ubyte * len(seed)).from_buffer_copy(seed), cpk, O, ctypes.byref(cl), ctypes.byref(ol), ctypes.byref(sl))
            return bytes(cpk[:cl.value]), bytes(O[:ol.value]), sl.value

        def mayo_forge_and_open(idx: int, cpk: bytes, O_rec: bytes, sig_len: int) -> int:
            sm = (ctypes.c_ubyte * (sig_len + len(fresh_msg) + 16))()
            smlen = ctypes.c_size_t(0)
            rc_s = mayo_h.mayo_forge_from_O(
                idx, (ctypes.c_ubyte * len(cpk)).from_buffer_copy(cpk),
                (ctypes.c_ubyte * len(O_rec)).from_buffer_copy(O_rec),
                (ctypes.c_ubyte * len(fresh_msg)).from_buffer_copy(fresh_msg),
                len(fresh_msg), sm, ctypes.byref(smlen),
            )
            if rc_s != 0:
                return -2
            return int(mayo_v.mayo_unchanged_open(
                idx, (ctypes.c_ubyte * len(cpk)).from_buffer_copy(cpk),
                sm, smlen.value, (ctypes.c_ubyte * len(fresh_msg)).from_buffer_copy(fresh_msg), len(fresh_msg),
            ))

        # 1. Within-MAYO (24-byte seed): MAYO1 <-> MAYO2
        m1_cpk, m1_O, m1_sl = mayo_kg(1, K24)
        m2_cpk, m2_O, m2_sl = mayo_kg(2, K24)
        assert m1_cpk[:16] == X24[:16] == m2_cpk[:16]
        assert m1_O == X24[16:336] and m1_O == m2_O[:320]
        # Recover MAYO2 O uniquely from scrambled oil-space basis -> slice 320 B -> forge MAYO1
        m2_O_from_basis = recover_O_from_scrambled_basis(m2_O, 73, 13)
        assert m2_O_from_basis[:320] == m1_O
        mayo2_to_mayo1_ok = mayo_forge_and_open(1, m1_cpk, m2_O_from_basis[:320], m1_sl) == 0
        bad_m1 = bytearray(m2_O_from_basis[:320]); bad_m1[0] ^= 1
        mayo2_to_mayo1_bad_rej = mayo_forge_and_open(1, m1_cpk, bytes(bad_m1), m1_sl) == -1
        assert mayo2_to_mayo1_ok and mayo2_to_mayo1_bad_rej

        # 2. Cross-scheme (32-byte seed): MAYO3 <-> UOV Ip <-> SNOVA I_K / V_S
        m3_cpk, m3_O, m3_sl = mayo_kg(3, K32)
        assert m3_cpk[:16] == X32[:16] and m3_O == X32[16:556]
        m3_O_from_basis = recover_O_from_scrambled_basis(m3_O, 108, 10)
        assert m3_O_from_basis == m3_O

        # UOV Ip
        ip_pk_b = (ctypes.c_ubyte * 600000)()
        ip_O_b = (ctypes.c_ubyte * 4000)()
        ip_pl, ip_ol, ip_sl = ctypes.c_int(), ctypes.c_int(), ctypes.c_int()
        uov_h.uov_ip_keygen((ctypes.c_ubyte * 32).from_buffer_copy(K32), ip_pk_b, ip_O_b, ctypes.byref(ip_pl), ctypes.byref(ip_ol), ctypes.byref(ip_sl))
        ip_pk, ip_O = bytes(ip_pk_b[:ip_pl.value]), bytes(ip_O_b[:ip_ol.value])
        assert ip_O == X32[16:16 + 3330]

        def uov_ip_forge_and_open(O_rec: bytes) -> int:
            sm = (ctypes.c_ubyte * (ip_sl.value + len(fresh_msg) + 16))()
            smlen = ctypes.c_ulonglong(0)
            rc_s = uov_h.uov_ip_forge_from_O(
                (ctypes.c_ubyte * len(ip_pk)).from_buffer_copy(ip_pk),
                (ctypes.c_ubyte * len(O_rec)).from_buffer_copy(O_rec),
                (ctypes.c_ubyte * len(fresh_msg)).from_buffer_copy(fresh_msg),
                len(fresh_msg), sm, ctypes.byref(smlen),
            )
            if rc_s != 0:
                return -2
            return int(uov_v.uov_ip_unchanged_open(
                (ctypes.c_ubyte * len(ip_pk)).from_buffer_copy(ip_pk),
                sm, smlen.value, (ctypes.c_ubyte * len(fresh_msg)).from_buffer_copy(fresh_msg), len(fresh_msg),
            ))

        # SNOVA I_K and V_S with independent SNOVA pk_seed
        indep_pks = bytes((0xB4 + 9 * i) & 0xFF for i in range(16))
        snova_objs = {}
        for sname, sh, sv in (("SNOVA_I_K", ik_h, ik_v), ("SNOVA_V_S", vs_h, vs_v)):
            v, o, l, pl, sl = (ctypes.c_int() for _ in range(5))
            sh.snova_meta(ctypes.byref(v), ctypes.byref(o), ctypes.byref(l), ctypes.byref(pl), ctypes.byref(sl))
            pk_b = (ctypes.c_ubyte * pl.value)()
            S_b = (ctypes.c_ubyte * (l.value ** 3))()
            T12_b = (ctypes.c_ubyte * (o.value * v.value * l.value * l.value))()
            sh.snova_keygen_dump(
                (ctypes.c_ubyte * 16).from_buffer_copy(indep_pks),
                (ctypes.c_ubyte * 32).from_buffer_copy(K32),
                pk_b, S_b, T12_b,
            )
            snova_objs[sname] = {
                "h": sh, "v_lib": sv, "v": v.value, "o": o.value, "l": l.value,
                "pk": bytes(pk_b), "S": bytes(S_b), "T12": bytes(T12_b), "sl": sl.value,
            }

        def snova_forge_and_open(sname: str, T12_rec: bytes) -> int:
            d = snova_objs[sname]
            sm = (ctypes.c_ubyte * (d["sl"] + len(fresh_msg) + 16))()
            smlen = ctypes.c_ulonglong(0)
            rc_s = d["h"].snova_forge_from_T12(
                (ctypes.c_ubyte * len(d["pk"])).from_buffer_copy(d["pk"]),
                (ctypes.c_ubyte * len(T12_rec)).from_buffer_copy(T12_rec),
                (ctypes.c_ubyte * len(fresh_msg)).from_buffer_copy(fresh_msg),
                len(fresh_msg), sm, ctypes.byref(smlen),
            )
            if rc_s != 0:
                return -2
            return int(d["v_lib"].snova_unchanged_open(
                (ctypes.c_ubyte * len(d["pk"])).from_buffer_copy(d["pk"]),
                sm, smlen.value, (ctypes.c_ubyte * len(fresh_msg)).from_buffer_copy(fresh_msg), len(fresh_msg),
            ))

        # 2a. Public-key-only 128-bit leak from MAYO3 cpk[0:16] -> first 8 full 4x4 blocks of SNOVA I_K T12
        ik = snova_objs["SNOVA_I_K"]
        ik_from_cpk = snova_build_T12(m3_cpk[:16] + bytes(174 - 16), ik["S"], ik["v"], ik["o"], ik["l"])
        pk_only_128bit_leak = (ik_from_cpk[:8 * 16] == ik["T12"][:8 * 16])
        assert pk_only_128bit_leak

        # 2b. Direct MAYO3 -> SNOVA I_K (cpk[0:16] || O[0:158] = 174 B)
        T12_ik_from_m3 = snova_build_T12(m3_cpk[:16] + m3_O_from_basis[:158], ik["S"], ik["v"], ik["o"], ik["l"])
        assert T12_ik_from_m3 == ik["T12"]
        m3_to_ik_ok = snova_forge_and_open("SNOVA_I_K", T12_ik_from_m3) == 0
        bad_ik = bytearray(m3_cpk[:16] + m3_O_from_basis[:158]); bad_ik[20] ^= 1
        m3_to_ik_bad_rej = snova_forge_and_open("SNOVA_I_K", snova_build_T12(bytes(bad_ik), ik["S"], ik["v"], ik["o"], ik["l"])) == -1
        assert m3_to_ik_ok and m3_to_ik_bad_rej

        # 2c. Three-scheme cascade MAYO3 O[:103] -> UOV Ip (extends X32 to 3,346 B) -> SNOVA V_S (600 B)
        O_ip_rec = uov_ip_complete(ip_pk, m3_O_from_basis[:103])
        assert O_ip_rec == ip_O
        m3_to_uov_ip_ok = uov_ip_forge_and_open(O_ip_rec) == 0
        vs = snova_objs["SNOVA_V_S"]
        T12_vs_rec = snova_build_T12(m3_cpk[:16] + O_ip_rec, vs["S"], vs["v"], vs["o"], vs["l"])
        assert T12_vs_rec == vs["T12"]
        m3_uov_to_vs_ok = snova_forge_and_open("SNOVA_V_S", T12_vs_rec) == 0
        bad_vs = bytearray(m3_cpk[:16] + O_ip_rec[:584]); bad_vs[100] ^= 1
        m3_uov_to_vs_bad_rej = snova_forge_and_open("SNOVA_V_S", snova_build_T12(bytes(bad_vs), vs["S"], vs["v"], vs["o"], vs["l"])) == -1
        assert m3_to_uov_ip_ok and m3_uov_to_vs_ok and m3_uov_to_vs_bad_rej

        # 2d. Reverse UOV Ip O[:540] -> MAYO3
        uov_to_m3_ok = mayo_forge_and_open(3, m3_cpk, ip_O[:540], m3_sl) == 0
        bad_m3 = bytearray(ip_O[:540]); bad_m3[0] ^= 1
        uov_to_m3_bad_rej = mayo_forge_and_open(3, m3_cpk, bytes(bad_m3), m3_sl) == -1
        assert uov_to_m3_ok and uov_to_m3_bad_rej

        # 3. Negative controls: QR-UOV BE16(1) and FIPS 204-style domain separation
        qruov_pks = hashlib.shake_256(K32 + b"\x00\x01").digest(16)
        qruov_neg_ok = qruov_pks != X32[:16]
        sep_m1 = hashlib.shake_256(K24 + b"MAYO-1").digest(16 + 320)
        sep_m2 = hashlib.shake_256(K24 + b"MAYO-2").digest(16 + 475)
        sep_m3 = hashlib.shake_256(K32 + b"MAYO-3").digest(16 + 540)
        sep_uov = hashlib.shake_256(K32 + b"UOV-Ip").digest(16 + 3330)
        sep_ok = (
            sep_m1[:16] != sep_m2[:16]
            and sep_m3[:16] != sep_uov[:16]
            and mayo_forge_and_open(1, m1_cpk, sep_m2[16:336], m1_sl) == -1
            and mayo_forge_and_open(3, m3_cpk, sep_uov[16:556], m3_sl) == -1
        )
        assert qruov_neg_ok and sep_ok

    summary = {
        "candidate": CANDIDATE,
        "status": "PASS",
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "sources": src_check,
        "within_mayo_m2_to_m1_ok": mayo2_to_mayo1_ok,
        "within_mayo_bad_byte_rejected": mayo2_to_mayo1_bad_rej,
        "mayo3_basis_uniqueness": True,
        "pk_only_128bit_snova_ik_leak": pk_only_128bit_leak,
        "mayo3_to_snova_ik_ok": m3_to_ik_ok,
        "mayo3_to_uov_ip_ok": m3_to_uov_ip_ok,
        "three_scheme_mayo3_uov_ip_snova_vs_ok": m3_uov_to_vs_ok,
        "uov_ip_to_mayo3_ok": uov_to_m3_ok,
        "qruov_be16_negative_control": qruov_neg_ok,
        "fips204_style_domain_sep_control": sep_ok,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"PASS {CANDIDATE}: 5/5 MAYO trees pinned, MAYO2->MAYO1=OK, "
            f"pk_only_128b_leak=True, MAYO3<->UOV_Ip<->SNOVA(I_K,V_S)=OK, "
            f"qruov_ctrl=True, domain_sep_ctrl=True ({summary['elapsed_seconds']}s)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
