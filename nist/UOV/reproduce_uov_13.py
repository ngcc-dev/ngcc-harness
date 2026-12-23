#!/usr/bin/env python3
"""UOV-13: Expand_P and Expand_sk underspecification and broken §5.1.1
Algorithm 1 forward elimination break literal-specification interoperability.

Checks, strictly inside a temporary directory without modifying submitted files:
  1. Spec pinning: SHA-256 of UOV-spec.pdf plus pdftotext anchors on physical
     pages 2 (Round 1->2 Changelog prose naming UOV.ExpandSK and mentioning
     "both O and seed_pk"), 14 (§3.2.2 Expand_sk and Expand_P
     underspecification; §3.2.2 and Fig. 2 line 2 write (seed_pk, O) matching
     C), 30 (§5.1.1 Algorithm 1 broken forward elimination lines 12-14 and
     early return lines 7-8, noted as acceptable on p. 29 because singular
     matrices are discarded, whereas C runs all m rows), 31 (§5.1.3), and 37
     (§5.5).
  2. Source pinning across all 60 submitted C directories (Reference and
     Optimized/{amd64,avx2,gfni,neon} x 12 instances) for byte-identical
     ov_keypair.c, utils_prng.c, blas_matrix_ref.c, and aes128_4r_ffs.c, plus
     x86aesni.c (24 avx2/gfni dirs), aes_neonaes.c (12 neon dirs), and SIMD
     Gaussian-elimination sources (avx2, gfni, neon).
  3. Clean-room Python UOV matching C conventions reproduces official KAT
     count-0 hashes (sha256(pk), sha256(sk), sha256(sm)) byte-for-byte on both
     Ip and Is, verified against unmodified Reference_Implementation/{Ip,Is}
     built with -D_NIST_KAT_.
  4. Three spec-compatible alternatives (O || seed_pk, 16-byte-aligned P2 on
     Ip where |P1| = 124,875 == 11 mod 16, and RFC 3686 ctr = 1 on Ip and Is)
     pass 100% self-verification yet achieve 0% KAT hash match and 0%
     interoperability against unmodified C Reference_Implementation
     {Ip,Is,Ip_pkc,Is_pkc}; separately confirms that opt-in -D_4ROUND_AES_
     (commented out in all 60 params.h files) omits MixColumns on round 4
     following FIPS 197's final round (matching 4/4 blocks without MixColumns
     vs 0/4 blocks with MixColumns).
  5. Direct §5.1.1 Algorithm 1 test (Figure 2 line 10, the normative signing
     step, is unaffected): literal Algorithm 1 (overwriting a'_{j,i} at k = i
     before k = i+1..m) solves 0/45 invertible uov-Is and 0/49 invertible
     uov-Ip systems (out of 50 pseudorandom systems each) vs 45/45 and 49/49
     with c := a'_{j,i} cached before k, plus lines 7-8 early-return check on
     singular matrices; end-to-end UOV signing checked by unmodified C
     Reference_Implementation/{Ip,Is} verifiers yields 0/20 (Ip) and 0/20 (Is)
     valid signatures under literal Algorithm 1 vs 20/20 and 20/20 repaired.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler, OpenSSL dev files,
or pdftotext).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import json
import random
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC_PDF = HERE / "UOV-spec.pdf"
PKG = HERE / "submission/UOV-R3"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"
NISTKAT = REF_ROOT / "nistkat"

CANDIDATE = "UOV-13"

PINNED_SPEC_SHA256 = (
    "ce9044adf1b4e407467968438fa66794882bcaa6411d3509bed72ff54380181a"
)

PINNED_ALL60 = {
    "ov_keypair.c": "3dc87864782255a148d60251ea4776c339f66d33772060da40faf8cbb6a4fb46",
    "utils_prng.c": "05cbee9e7c6393a56bd5a0fe2109223d2e14844fabe746c4986cc9e9478f6e01",
    "blas_matrix_ref.c": "9c7dda6195a6b290396a9897e52821f893502e0b269e2610016ecfb560bfbcf1",
    "aes128_4r_ffs.c": "e44abb0dee66afb9c2510f4951d6c2fd08b41d40f774365df7b3b2c46f7c6a8a",
}
PINNED_X86AESNI = "fb0a43aba2205db665bc403e07a633d88324b7587e6afb908f16f8147b9fc276"
PINNED_NEONAES = "eb5ad7f34ecbe411cccd9b9fd6c1dc16e867b6c41fd175ed94e1c3486eeb0f43"
PINNED_BLAS_AVX2 = "c0b7d0dce4617d49e44c711ac23bdf43c20c4f96318fbcc8db9001ace09730ec"
PINNED_BLAS_GFNI = "fca9dd016677342bcefbebf31ead62b0fd35db753d9b5899fe184c6e50de5dc3"
PINNED_BLAS_NEON = "c44679c78e99ce9a3726438f81a13bb71d499657eb3f67f8196ab2e6f2ed93a4"

TREES = (
    REF_ROOT,
    OPT_ROOT / "amd64",
    OPT_ROOT / "avx2",
    OPT_ROOT / "gfni",
    OPT_ROOT / "neon",
)
INSTANCES = (
    "Ip", "Is", "III", "V",
    "Ip_pkc", "Is_pkc", "III_pkc", "V_pkc",
    "Ip_pkc_skc", "Is_pkc_skc", "III_pkc_skc", "V_pkc_skc",
)

REF_SOURCES = (
    "aes128_4r_ffs.c",
    "blas_matrix.c",
    "blas_matrix_ref.c",
    "fips202.c",
    "ov.c",
    "ov_keypair.c",
    "ov_keypair_computation.c",
    "ov_publicmap.c",
    "parallel_matrix_op.c",
    "sign.c",
    "utils.c",
    "utils_hash.c",
    "utils_prng.c",
    "utils_randombytes.c",
)

# Official NIST Round 3 KAT count-0 entries (PQCsignKAT_278087.rsp / PQCsignKAT_348704.rsp)
KAT_COUNT0 = {
    "seed_hex": "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7056a8c266f9ef97ed08541dbd2e1ffa1",
    "msg_hex": "d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac8",
    "Ip": {
        "q": 256, "n": 119, "m": 45, "smlen": 168,
        "sha256_pk": "4ef90c9e46fe0bb682057edf72317f3336efb630920ba78059992967dbe78285",
        "sha256_sk": "3f0a5b562be3524947e018fe5804f69d7d6c8bb5d0bde0dd1e45622a53035493",
        "sha256_sm": "6c7fd6854c39c7e8d17b2643cb7db2a09d56e0e7a884fd5bd7bb7a15d2ee3cc9",
    },
    "Is": {
        "q": 16, "n": 160, "m": 64, "smlen": 129,
        "sha256_pk": "23fd21df1a5db461a200e1987c3429e679122c5a27fe0085e0efbb2fbfaa0b71",
        "sha256_sk": "6e886fff4c53143b590b3a219b1d6f3e8b1060861c6ae1e1ffbf4a6fd1b13893",
        "sha256_sm": "06dcc8c52674d8073c09faba48058defe4ee2a0e58d016b2531834f46f4f08e7",
    },
}


# ---------------------------------------------------------------------------
# Finite fields GF(16) = F2[x]/(x^4+x+1) and GF(256) = F2[x]/(x^8+x^4+x^3+x+1)
# ---------------------------------------------------------------------------

def _gf_mul(a: int, b: int, deg: int, poly: int) -> int:
    r = 0
    hi = 1 << deg
    for _ in range(deg):
        if b & 1:
            r ^= a
        a <<= 1
        if a & hi:
            a ^= poly
        b >>= 1
    return r


GF16_MUL = [[_gf_mul(a, b, 4, 0x13) for b in range(16)] for a in range(16)]
GF16_INV = [0] + [next(b for b in range(1, 16) if GF16_MUL[a][b] == 1) for a in range(1, 16)]
GF16_BYTE_TAB = [
    bytes((GF16_MUL[x >> 4][c] << 4) | GF16_MUL[x & 0xF][c] for x in range(256))
    for c in range(16)
]

GF256_MUL = [[_gf_mul(a, b, 8, 0x11B) for b in range(256)] for a in range(256)]
GF256_INV = [0] + [next(b for b in range(1, 256) if GF256_MUL[a][b] == 1) for a in range(1, 256)]
GF256_BYTE_TAB = [
    bytes(GF256_MUL[x][c] for x in range(256))
    for c in range(256)
]


def unpack_vec(buf: bytes, n_ele: int, q: int) -> list[int]:
    if q == 256:
        return list(buf[:n_ele])
    out: list[int] = []
    for b in buf[: n_ele // 2]:
        out.append(b & 0xF)
        out.append(b >> 4)
    return out


def pack_vec(vec: list[int], q: int) -> bytes:
    if q == 256:
        return bytes(vec)
    return bytes(
        (vec[i] & 0xF) | ((vec[i + 1] & 0xF) << 4)
        for i in range(0, len(vec), 2)
    )


# ---------------------------------------------------------------------------
# Pure-Python AES-128 for 4-round MixColumns comparison (FIPS 197)
# ---------------------------------------------------------------------------

_AES_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def aes128_expand_key(key: bytes, rounds: int) -> list[list[int]]:
    w = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 4 * (rounds + 1)):
        t = w[i - 1][:]
        if i % 4 == 0:
            t = [_AES_SBOX[t[1]] ^ _AES_RCON[i // 4 - 1], _AES_SBOX[t[2]], _AES_SBOX[t[3]], _AES_SBOX[t[0]]]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [[b for word in w[4 * r : 4 * r + 4] for b in word] for r in range(rounds + 1)]


def aes128_encrypt_block(block: bytes, rks: list[list[int]], final_mixcolumns: bool) -> bytes:
    s = [block[i] ^ rks[0][i] for i in range(16)]
    rounds = len(rks) - 1
    for r in range(1, rounds + 1):
        s = [_AES_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < rounds or final_mixcolumns:
            ns = [0] * 16
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c : 4 * c + 4]
                t = a0 ^ a1 ^ a2 ^ a3
                ns[4 * c + 0] = a0 ^ t ^ _xtime(a0 ^ a1)
                ns[4 * c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                ns[4 * c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                ns[4 * c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
            s = ns
        rk = rks[r]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


# ---------------------------------------------------------------------------
# Spec §5.1.1 Algorithm 1 (literal vs repaired)
# ---------------------------------------------------------------------------

def solve_alg1(
    A: list[list[int]],
    b: list[int],
    q: int,
    *,
    literal_bug: bool,
) -> tuple[list[int] | None, int]:
    """Implement UOV-spec.pdf §5.1.1 Algorithm 1 (p. 30).

    Returns (solution_or_None, exit_column_index), where exit_column_index < m
    records the column where lines 7-8 returned early on a'_{i,i} == 0.
    """
    m = len(b)
    mul = GF256_MUL if q == 256 else GF16_MUL
    inv = GF256_INV if q == 256 else GF16_INV
    M = [A[r][:] + [b[r]] for r in range(m)]

    for i in range(m):
        for j in range(i + 1, m):
            if M[i][i] == 0:
                for k in range(i, m + 1):
                    M[i][k] ^= M[j][k]
        if M[i][i] == 0:
            return None, i
        pi = inv[M[i][i]]
        for k in range(i, m + 1):
            M[i][k] = mul[pi][M[i][k]]
        for j in range(i + 1, m):
            if literal_bug:
                # Literal lines 13-14: k = i overwrites M[j][i] with 0 in char 2
                # before k = i+1..m execute!
                for k in range(i, m + 1):
                    M[j][k] ^= mul[M[j][i]][M[i][k]]
            else:
                # Repaired: cache row multiplier c := a'_{j,i} before k loop.
                c = M[j][i]
                for k in range(i, m + 1):
                    M[j][k] ^= mul[c][M[i][k]]

    for i in range(m - 1, 0, -1):
        for j in range(i):
            M[j][m] ^= mul[M[j][i]][M[i][m]]
    return [M[r][m] for r in range(m)], m


def verify_ax_eq_b(A: list[list[int]], x: list[int] | None, b: list[int], q: int) -> bool:
    if x is None:
        return False
    mul = GF256_MUL if q == 256 else GF16_MUL
    for r, row in enumerate(A):
        acc = 0
        for a_ij, x_j in zip(row, x):
            acc ^= mul[a_ij][x_j]
        if acc != b[r]:
            return False
    return True


# ---------------------------------------------------------------------------
# Clean-room Python UOV (parameterized by spec interpretation options)
# ---------------------------------------------------------------------------

def clean_expand_p(
    aes_ctr_fn,
    pk_seed: bytes,
    p1_bytes: int,
    p2_bytes: int,
    *,
    ctr_start: int = 0,
    align_p2: bool = False,
) -> tuple[bytes, bytes]:
    if not align_p2:
        stream = aes_ctr_fn(pk_seed, p1_bytes + p2_bytes, ctr_start)
        return stream[:p1_bytes], stream[p1_bytes:]
    p1_raw = aes_ctr_fn(pk_seed, p1_bytes, ctr_start)
    p1_blocks = (p1_bytes + 15) // 16
    p2_raw = aes_ctr_fn(pk_seed, p2_bytes, ctr_start + p1_blocks)
    return p1_raw, p2_raw


def clean_keygen(
    aes_ctr_fn,
    q: int,
    n: int,
    m: int,
    sk_seed: bytes,
    *,
    o_first: bool = False,
    ctr_start: int = 0,
    align_p2: bool = False,
) -> dict:
    v = n - m
    ob = m if q == 256 else m // 2
    vb = v if q == 256 else v // 2
    tab = GF256_BYTE_TAB if q == 256 else GF16_BYTE_TAB

    o_bytes = vb * m
    xof = hashlib.shake_256(sk_seed).digest(16 + o_bytes)
    if o_first:
        O_raw = xof[:o_bytes]
        pk_seed = xof[o_bytes : o_bytes + 16]
    else:
        pk_seed = xof[:16]
        O_raw = xof[16 : 16 + o_bytes]

    O_cols = [unpack_vec(O_raw[j * vb : (j + 1) * vb], v, q) for j in range(m)]

    p1_cols_n = v * (v + 1) // 2
    p2_cols_n = v * m
    p1_bytes = p1_cols_n * ob
    p2_bytes = p2_cols_n * ob
    P1_raw, P2_raw = clean_expand_p(
        aes_ctr_fn, pk_seed, p1_bytes, p2_bytes,
        ctr_start=ctr_start, align_p2=align_p2,
    )

    P1_cols = [P1_raw[idx * ob : (idx + 1) * ob] for idx in range(p1_cols_n)]
    F1_ints = [int.from_bytes(P2_raw[idx * ob : (idx + 1) * ob], "little") for idx in range(p2_cols_n)]

    idx = 0
    for i in range(v):
        base_s = i * m
        for j in range(i, v):
            pcol = P1_cols[idx]
            idx += 1
            for k in range(m):
                c = O_cols[k][j]
                if c:
                    F1_ints[base_s + k] ^= int.from_bytes(pcol.translate(tab[c]), "little")

    F1_bytes = [x.to_bytes(ob, "little") for x in F1_ints]
    P3_chunks: list[bytes] = []
    for a in range(m):
        Oa = O_cols[a]
        for b in range(a, m):
            acc = 0
            if a == b:
                for i in range(v):
                    c = Oa[i]
                    if c:
                        acc ^= int.from_bytes(F1_bytes[i * m + a].translate(tab[c]), "little")
            else:
                Ob = O_cols[b]
                for i in range(v):
                    ca = Oa[i]
                    if ca:
                        acc ^= int.from_bytes(F1_bytes[i * m + b].translate(tab[ca]), "little")
                    cb = Ob[i]
                    if cb:
                        acc ^= int.from_bytes(F1_bytes[i * m + a].translate(tab[cb]), "little")
            P3_chunks.append(acc.to_bytes(ob, "little"))
    P3_raw = b"".join(P3_chunks)

    S_ints = list(F1_ints)
    idx = 0
    for i in range(v):
        for j in range(i, v):
            pcol = P1_cols[idx]
            idx += 1
            base_j = j * m
            for k in range(m):
                c = O_cols[k][i]
                if c:
                    S_ints[base_j + k] ^= int.from_bytes(pcol.translate(tab[c]), "little")
    S_raw = b"".join(x.to_bytes(ob, "little") for x in S_ints)

    epk = P1_raw + P2_raw + P3_raw
    cpk = pk_seed + P3_raw
    esk = sk_seed + O_raw + P1_raw + S_raw
    return {
        "q": q, "n": n, "m": m, "v": v, "ob": ob, "vb": vb,
        "sk_seed": sk_seed, "pk_seed": pk_seed,
        "O_cols": O_cols, "P1_cols": P1_cols,
        "S_bytes": [x.to_bytes(ob, "little") for x in S_ints],
        "epk": epk, "cpk": cpk, "esk": esk,
        "p1_bytes": p1_bytes, "p2_bytes": p2_bytes,
    }


def clean_sign(kp: dict, msg: bytes, salt: bytes, *, literal_alg1_bug: bool = False) -> bytes | None:
    q, m, v, ob, vb = kp["q"], kp["m"], kp["v"], kp["ob"], kp["vb"]
    tab = GF256_BYTE_TAB if q == 256 else GF16_BYTE_TAB
    mul = GF256_MUL if q == 256 else GF16_MUL
    O_cols = kp["O_cols"]
    P1_cols = kp["P1_cols"]
    S_bytes = kp["S_bytes"]
    sk_seed = kp["sk_seed"]

    t_vec = unpack_vec(hashlib.shake_256(msg + salt).digest(ob), m, q)

    for ctr in range(256):
        v_vec = unpack_vec(hashlib.shake_256(msg + salt + sk_seed + bytes([ctr])).digest(vb), v, q)
        L_cols: list[list[int]] = []
        for k in range(m):
            acc = 0
            for i in range(v):
                c = v_vec[i]
                if c:
                    acc ^= int.from_bytes(S_bytes[i * m + k].translate(tab[c]), "little")
            L_cols.append(unpack_vec(acc.to_bytes(ob, "little"), m, q))
        L_rows = [[L_cols[k][eq] for k in range(m)] for eq in range(m)]

        y_acc = 0
        idx = 0
        for i in range(v):
            vi = v_vec[i]
            if not vi:
                idx += v - i
                continue
            for j in range(i, v):
                vj = v_vec[j]
                if vj:
                    c = mul[vi][vj]
                    y_acc ^= int.from_bytes(P1_cols[idx].translate(tab[c]), "little")
                idx += 1
        y_vec = unpack_vec(y_acc.to_bytes(ob, "little"), m, q)
        rhs = [t_vec[eq] ^ y_vec[eq] for eq in range(m)]

        x, _ = solve_alg1(L_rows, rhs, q, literal_bug=literal_alg1_bug)
        if x is None:
            continue
        s_v = v_vec[:]
        for k in range(m):
            xk = x[k]
            if xk:
                Ok = O_cols[k]
                for i in range(v):
                    s_v[i] ^= mul[Ok[i]][xk]
        return pack_vec(s_v + x, q) + salt
    return None


def clean_verify_epk(q: int, n: int, m: int, epk: bytes, msg: bytes, sig: bytes) -> bool:
    v = n - m
    ob = m if q == 256 else m // 2
    nb = n if q == 256 else n // 2
    if len(sig) != nb + 16:
        return False
    tab = GF256_BYTE_TAB if q == 256 else GF16_BYTE_TAB
    mul = GF256_MUL if q == 256 else GF16_MUL
    s = unpack_vec(sig[:nb], n, q)
    salt = sig[nb:]
    expected = hashlib.shake_256(msg + salt).digest(ob)

    acc = 0
    off = 0
    # P1
    for i in range(v):
        si = s[i]
        if not si:
            off += (v - i) * ob
            continue
        for j in range(i, v):
            sj = s[j]
            if sj:
                c = mul[si][sj]
                acc ^= int.from_bytes(epk[off : off + ob].translate(tab[c]), "little")
            off += ob
    # P2
    for i in range(v):
        si = s[i]
        if not si:
            off += m * ob
            continue
        for j in range(m):
            sj = s[v + j]
            if sj:
                c = mul[si][sj]
                acc ^= int.from_bytes(epk[off : off + ob].translate(tab[c]), "little")
            off += ob
    # P3
    for i in range(m):
        si = s[v + i]
        if not si:
            off += (m - i) * ob
            continue
        for j in range(i, m):
            sj = s[v + j]
            if sj:
                c = mul[si][sj]
                acc ^= int.from_bytes(epk[off : off + ob].translate(tab[c]), "little")
            off += ob
    return acc.to_bytes(ob, "little") == expected


def clean_verify_cpk(
    aes_ctr_fn,
    q: int,
    n: int,
    m: int,
    cpk: bytes,
    msg: bytes,
    sig: bytes,
    *,
    ctr_start: int = 0,
    align_p2: bool = False,
) -> bool:
    v = n - m
    ob = m if q == 256 else m // 2
    p1_bytes = ob * (v * (v + 1) // 2)
    p2_bytes = ob * v * m
    pk_seed = cpk[:16]
    P3_raw = cpk[16:]
    P1_raw, P2_raw = clean_expand_p(
        aes_ctr_fn, pk_seed, p1_bytes, p2_bytes,
        ctr_start=ctr_start, align_p2=align_p2,
    )
    return clean_verify_epk(q, n, m, P1_raw + P2_raw + P3_raw, msg, sig)


# ---------------------------------------------------------------------------
# Helpers: C compilation, prerequisites, spec & source pinning
# ---------------------------------------------------------------------------

def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_cc() -> str | None:
    for name in ("gcc", "cc", "clang"):
        p = shutil.which(name)
        if p:
            return p
    return None


def check_prereqs(tmp: Path) -> tuple[bool, str, str]:
    cc = find_cc()
    if not cc:
        return False, "C compiler not found", ""
    if not shutil.which("pdftotext"):
        return False, "pdftotext not found", ""
    if not SPEC_PDF.is_file():
        return False, f"missing {SPEC_PDF}", ""
    if not REF_ROOT.is_dir():
        return False, f"missing {REF_ROOT}", ""
    probe_c = tmp / "probe.c"
    probe_c.write_text(
        "#include <openssl/evp.h>\n"
        "int main(void) { return (EVP_aes_128_ctr() && EVP_shake256()) ? 0 : 1; }\n"
    )
    probe_exe = tmp / "probe"
    r = subprocess.run([cc, "-O1", str(probe_c), "-lcrypto", "-o", str(probe_exe)], capture_output=True, text=True)
    if r.returncode != 0:
        return False, f"OpenSSL dev probe failed: {r.stderr.strip()}", ""
    return True, "ok", cc


def pdftotext_page(page: int) -> str:
    return subprocess.check_output(
        ["pdftotext", "-f", str(page), "-l", str(page), str(SPEC_PDF), "-"],
        text=True,
    )


def verify_spec_and_sources() -> dict:
    spec_hash = sha256(SPEC_PDF)
    p2 = pdftotext_page(2)
    p14 = pdftotext_page(14)
    p19 = pdftotext_page(19)
    p20 = pdftotext_page(20)
    p30 = pdftotext_page(30)
    p31 = pdftotext_page(31)
    p37 = pdftotext_page(37)

    p14_norm = " ".join(p14.split())
    p14_lower = p14_norm.lower()
    spec_anchors = {
        "spec_sha256_match": spec_hash == PINNED_SPEC_SHA256,
        "p2_changelog_reverses_o_and_seedpk_and_misnames_expandsk": (
            "adjusting the procedure UOV.ExpandSK" in " ".join(p2.split())
            and "output both O and seedpk" in " ".join(p2.split())
        ),
        "p14_s322_expand_sk_and_expand_p_underspecified": (
            "Expandsk : seedsk" in p14_norm
            and "ExpandP : seedpk" in p14_norm
            and "instantiated with aes128ctr using the seed as the key and a zero nonce" in p14_norm
            and "aes128ctr with 4, instead of 10, rounds" in p14_norm
            and "endian" not in p14_lower
            and "3686" not in p14_lower
            and "mixcolumns" not in p14_lower
            and "align" not in p14_lower
        ),
        "p19_p20_s33_no_expand_sk_layout": (
            "Expandsk" not in p19 and "Expandsk" not in p20
        ),
        "p30_alg1_broken_forward_elim_and_early_return": (
            "Algorithm 1 Constant-time linear equation solving using Gaussian elimination directly" in p30
            and "return ⊥" in p30
            and "for j = i + 1 upto m" in p30
            and "for k = i upto m" in p30
            and ":= a′j,k + a′j,i · a′i,k" in p30.replace("\n", " ")
        ),
        "p31_s513_cites_expand_sk_for_Si": (
            "Expandsk (·) must recompute them" in p31
        ),
        "p37_s55_cites_expand_sk_for_Si": (
            "the Expandsk (·) function, specifically the calculation of Si" in p37.replace("\n", " ")
        ),
    }

    all60_dirs = [t / inst for t in TREES for inst in INSTANCES]
    assert len(all60_dirs) == 60

    pin_counts = {name: 0 for name in PINNED_ALL60}
    for d in all60_dirs:
        for name, expected in PINNED_ALL60.items():
            if sha256(d / name) == expected:
                pin_counts[name] += 1

    x86aesni_matches = sum(
        1
        for tree in (OPT_ROOT / "avx2", OPT_ROOT / "gfni")
        for inst in INSTANCES
        if sha256(tree / inst / "x86aesni.c") == PINNED_X86AESNI
    )
    neonaes_matches = sum(
        1
        for inst in INSTANCES
        if sha256(OPT_ROOT / "neon" / inst / "aes_neonaes.c") == PINNED_NEONAES
    )
    blas_avx2_matches = sum(
        1
        for tree in (OPT_ROOT / "avx2", OPT_ROOT / "gfni")
        for inst in INSTANCES
        if sha256(tree / inst / "blas_matrix_avx2.c") == PINNED_BLAS_AVX2
    )
    blas_gfni_matches = sum(
        1
        for inst in INSTANCES
        if sha256(OPT_ROOT / "gfni" / inst / "blas_matrix_avx2_gfni.c") == PINNED_BLAS_GFNI
    )
    blas_neon_matches = sum(
        1
        for inst in INSTANCES
        if sha256(OPT_ROOT / "neon" / inst / "blas_matrix_neon.c") == PINNED_BLAS_NEON
    )

    ovkp_txt = (REF_ROOT / "Ip/ov_keypair.c").read_text()
    prng_txt = (REF_ROOT / "Ip/utils_prng.c").read_text()
    blas_ref_txt = (REF_ROOT / "Ip/blas_matrix_ref.c").read_text()
    aes4r_txt = (REF_ROOT / "Ip/aes128_4r_ffs.c").read_text()
    x86aes_txt = (OPT_ROOT / "avx2/Ip/x86aesni.c").read_text()
    neonaes_txt = (OPT_ROOT / "neon/Ip/aes_neonaes.c").read_text()
    blas_avx2_txt = (OPT_ROOT / "avx2/Ip/blas_matrix_avx2.c").read_text()
    blas_gfni_txt = (OPT_ROOT / "gfni/Ip/blas_matrix_avx2_gfni.c").read_text()
    blas_neon_txt = (OPT_ROOT / "neon/Ip/blas_matrix_neon.c").read_text()

    source_anchors = {
        "ov_keypair_pk_seed_then_O_and_contiguous_P1_P2": (
            "// pk_seed || O" in ovkp_txt
            and "prng_gen_publicinputs(&prng1, rpk->pk, sizeof(sk->P1) + sizeof(sk->S) );" in ovkp_txt
            and "prng_gen_publicinputs(&prng1, sk->P1, sizeof(sk->P1) );" in ovkp_txt
            and "prng_gen_publicinputs(&prng1, sk->S, sizeof(sk->S) );" in ovkp_txt
        ),
        "utils_prng_ctr0_be32_continuous_stream": (
            "ctx->ctr = 0;" in prng_txt
            and "uint8_t nonce[AES128CTR_NONCELEN] = {0};" in prng_txt
            and "ptext0[3] = br_swap32(c0);" in prng_txt
            and "if (ctx->used < RNG_OUTPUTLEN)" in prng_txt
        ),
        "all_ge_backends_accumulate_nonzero_and_cache_multiplier": (
            "r8 &= gf16_is_nonzero(pivot);" in blas_ref_txt
            and "gf16v_madd( aj + i_start, ai + i_start, gf16v_get_ele(aj, idx), w_byte - i_start );" in blas_ref_txt
            and "r8 &= gf256_is_nonzero(ai[idx]);" in blas_ref_txt
            and "gf256v_madd( aj + i_start, ai + i_start, aj[idx], w - i_start );" in blas_ref_txt
            and "rr8 &= gf256_is_nonzero( pivots[i] );" in blas_avx2_txt
            and "rr8 &= gf256_is_nonzero( pivots[i] );" in blas_gfni_txt
            and "gf256v_madd_avx2_gfni( mat + j * w + i_d32 * 32, mi + i_d32 * 32, pivots[j]" in blas_gfni_txt
            and "r8 &= gf16_is_nonzero( pivots[i] );" in blas_neon_txt
            and "r8 &= gf256_is_nonzero( pivots[i] );" in blas_neon_txt
        ),
        "all_4r_aes_backends_omit_round4_mixcolumns": (
            "//mixcolumns_3(state);" in aes4r_txt
            and "_mm_aesenclast_si128 (tmp, ((__m128i *)key)[j]);" in x86aes_txt
            and "aes128ctrx4_4r_enc_neonaes" in neonaes_txt
            and "for (int i = 0; i < 3; i++)" in neonaes_txt
        ),
    }

    p1_alignment = {}
    for fam, q, n, m in (("Ip", 256, 119, 45), ("Is", 16, 160, 64), ("III", 256, 193, 72), ("V", 256, 259, 96)):
        v = n - m
        ob = m if q == 256 else m // 2
        p1 = ob * (v * (v + 1) // 2)
        p2 = ob * v * m
        p1_alignment[fam] = {
            "p1_bytes": p1,
            "p1_mod_16": p1 % 16,
            "p2_bytes": p2,
            "unaligned_p1_p2_boundary": (p1 % 16) != 0,
        }

    return {
        "spec_sha256": spec_hash,
        "spec_anchors": spec_anchors,
        "all60_pin_counts": pin_counts,
        "x86aesni_24_matches": x86aesni_matches,
        "neonaes_12_matches": neonaes_matches,
        "blas_avx2_24_matches": blas_avx2_matches,
        "blas_gfni_12_matches": blas_gfni_matches,
        "blas_neon_12_matches": blas_neon_matches,
        "source_anchors": source_anchors,
        "p1_alignment": p1_alignment,
    }


C_HELPER_AES_SRC = r"""
#include <openssl/evp.h>
#include <stdint.h>
#include <string.h>
#include "rng.h"

int aes128_ctr_stream(const uint8_t key[16], uint32_t ctr_start, uint8_t *out, size_t len) {
    uint8_t iv[16] = {0};
    iv[12] = (uint8_t)((ctr_start >> 24) & 0xff);
    iv[13] = (uint8_t)((ctr_start >> 16) & 0xff);
    iv[14] = (uint8_t)((ctr_start >> 8) & 0xff);
    iv[15] = (uint8_t)(ctr_start & 0xff);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    memset(out, 0, len);
    int outl = 0;
    int ok = EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, key, iv)
          && EVP_EncryptUpdate(ctx, out, &outl, out, (int)len);
    EVP_CIPHER_CTX_free(ctx);
    return (ok && (size_t)outl == len) ? 0 : -1;
}

void kat_drbg_draw_skseed_and_salt(const uint8_t seed48[48], uint8_t sk_seed[32], uint8_t salt[16]) {
    uint8_t s[48];
    memcpy(s, seed48, 48);
    randombytes_init(s, NULL, 256);
    randombytes(sk_seed, 32);
    randombytes(salt, 16);
}
"""


C_UOV_SHIM_SRC = r"""
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "params.h"
#include "rng.h"

int shim_pk_bytes(void) { return CRYPTO_PUBLICKEYBYTES; }
int shim_sk_bytes(void) { return CRYPTO_SECRETKEYBYTES; }
int shim_sig_bytes(void) { return CRYPTO_BYTES; }

int shim_kat_run(
    const uint8_t seed48[48],
    const uint8_t *msg,
    unsigned long long mlen,
    uint8_t *pk,
    uint8_t *sk,
    uint8_t *sm,
    unsigned long long *smlen
) {
    uint8_t s[48];
    memcpy(s, seed48, 48);
    randombytes_init(s, NULL, 256);
    if (crypto_sign_keypair(pk, sk) != 0) return -1;
    if (crypto_sign(sm, smlen, msg, mlen, sk) != 0) return -2;
    return 0;
}

int shim_verify_detached(
    const uint8_t *sig,
    unsigned long long siglen,
    const uint8_t *msg,
    unsigned long long mlen,
    const uint8_t *pk
) {
    return crypto_sign_verify(sig, siglen, msg, mlen, pk);
}

int shim_open_attached(
    uint8_t *m_out,
    unsigned long long *mlen_out,
    const uint8_t *sm,
    unsigned long long smlen,
    const uint8_t *pk
) {
    return crypto_sign_open(m_out, mlen_out, sm, smlen, pk);
}
"""


C_4R_PROBE_SRC = r"""
#include <stdint.h>
#include <stdio.h>
#include "utils_prng.h"
int main(void) {
    uint8_t key[16];
    for (int i = 0; i < 16; i++) key[i] = (uint8_t)i;
    prng_publicinputs_t ctx;
    uint8_t out[64];
    prng_set_publicinputs(&ctx, key);
    prng_gen_publicinputs(&ctx, out, 64);
    for (int i = 0; i < 64; i++) printf("%02x", out[i]);
    printf("\n");
    return 0;
}
"""


def build_shared_helpers(cc: str, tmp: Path) -> dict[str, Path]:
    def _build_aes() -> tuple[str, Path]:
        src = tmp / "helper_aes.c"
        src.write_text(C_HELPER_AES_SRC)
        so = tmp / "libhelper_aes.so"
        subprocess.run(
            [
                cc, "-O2", "-shared", "-fPIC",
                f"-I{NISTKAT}", str(src), str(NISTKAT / "rng.c"),
                "-lcrypto", "-o", str(so),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        return "aes", so

    def _build_uov(inst: str) -> tuple[str, Path]:
        inst_dir = REF_ROOT / inst
        src = tmp / f"shim_{inst}.c"
        src.write_text(C_UOV_SHIM_SRC)
        so = tmp / f"libuov_{inst}.so"
        subprocess.run(
            [
                cc, "-O2", "-shared", "-fPIC", "-D_NIST_KAT_",
                f"-I{inst_dir}", f"-I{NISTKAT}",
                str(src), str(NISTKAT / "rng.c"),
                *[str(inst_dir / s) for s in REF_SOURCES],
                "-lcrypto", "-o", str(so),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        return inst, so

    def _build_4r() -> tuple[str, Path]:
        ip_dir = REF_ROOT / "Ip"
        src = tmp / "probe_4r.c"
        src.write_text(C_4R_PROBE_SRC)
        exe = tmp / "probe_4r"
        subprocess.run(
            [
                cc, "-O2", "-D_4ROUND_AES_",
                f"-I{ip_dir}", str(src),
                str(ip_dir / "utils_prng.c"), str(ip_dir / "aes128_4r_ffs.c"),
                "-o", str(exe),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        return "probe_4r", exe

    out: dict[str, Path] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [
            pool.submit(_build_aes),
            pool.submit(_build_4r),
            *[pool.submit(_build_uov, inst) for inst in ("Ip", "Is", "Ip_pkc", "Is_pkc")],
        ]
        for f in futs:
            k, p = f.result()
            out[k] = p
    return out


class UovCLib:
    def __init__(self, so_path: Path):
        self.lib = ctypes.CDLL(str(so_path))
        self.pk_bytes = self.lib.shim_pk_bytes()
        self.sk_bytes = self.lib.shim_sk_bytes()
        self.sig_bytes = self.lib.shim_sig_bytes()

    def kat_run(self, seed48: bytes, msg: bytes) -> tuple[bytes, bytes, bytes]:
        pk = (ctypes.c_uint8 * self.pk_bytes)()
        sk = (ctypes.c_uint8 * self.sk_bytes)()
        sm = (ctypes.c_uint8 * (len(msg) + self.sig_bytes))()
        smlen = ctypes.c_ulonglong(0)
        rc = self.lib.shim_kat_run(
            seed48, msg, ctypes.c_ulonglong(len(msg)),
            pk, sk, sm, ctypes.byref(smlen),
        )
        assert rc == 0, f"shim_kat_run failed: {rc}"
        return bytes(pk), bytes(sk), bytes(sm[: smlen.value])

    def verify_detached(self, sig: bytes, msg: bytes, pk: bytes) -> int:
        assert len(pk) == self.pk_bytes
        return int(
            self.lib.shim_verify_detached(
                sig, ctypes.c_ulonglong(len(sig)),
                msg, ctypes.c_ulonglong(len(msg)),
                pk,
            )
        )

    def open_attached(self, sm: bytes, pk: bytes) -> tuple[int, bytes]:
        assert len(pk) == self.pk_bytes
        m_out = (ctypes.c_uint8 * len(sm))()
        mlen_out = ctypes.c_ulonglong(0)
        rc = int(
            self.lib.shim_open_attached(
                m_out, ctypes.byref(mlen_out),
                sm, ctypes.c_ulonglong(len(sm)),
                pk,
            )
        )
        return rc, bytes(m_out[: mlen_out.value])


def run_direct_alg1_tests() -> dict:
    # 50 deterministic random linear systems each:
    # Random(20) for Is (GF(16), 64x64) -> 45 invertible, 5 singular;
    # Random(4)  for Ip (GF(256), 45x45) -> 49 invertible, 1 singular.
    out = {}
    for name, q, m, seed in (("Is", 16, 64, 20), ("Ip", 256, 45, 4)):
        rng = random.Random(seed)
        invertible = 0
        singular = 0
        literal_solved = 0
        repaired_solved = 0
        singular_exit_cols: list[int] = []

        for _ in range(50):
            A = [[rng.randrange(q) for _ in range(m)] for _ in range(m)]
            b = [rng.randrange(q) for _ in range(m)]
            x_rep, stop_rep = solve_alg1(A, b, q, literal_bug=False)
            x_lit, stop_lit = solve_alg1(A, b, q, literal_bug=True)
            if x_rep is not None:
                invertible += 1
                if verify_ax_eq_b(A, x_rep, b, q):
                    repaired_solved += 1
                if verify_ax_eq_b(A, x_lit, b, q):
                    literal_solved += 1
            else:
                singular += 1
                singular_exit_cols.append(stop_rep)

        # Crafted early-column singular check (column 0 all-zero -> lines 7-8 exit at i=0 < m-1)
        A_col0 = [[0 if c == 0 else ((r + c) % q) for c in range(m)] for r in range(m)]
        b_col0 = [1] * m
        x_z, stop_z = solve_alg1(A_col0, b_col0, q, literal_bug=False)

        out[name] = {
            "q": q,
            "m": m,
            "trials": 50,
            "seed": seed,
            "invertible": invertible,
            "singular": singular,
            "literal_solved": literal_solved,
            "repaired_solved": repaired_solved,
            "singular_early_exit_cols": singular_exit_cols,
            "zero_col0_returns_none": x_z is None,
            "zero_col0_exit_col": stop_z,
        }
    return out


def check_local_kat_tsv() -> dict:
    """Optionally cross-check embedded KAT count-0 hashes if UOV/kat/*.tsv exist locally."""
    out = {}
    for inst in ("Ip", "Is"):
        tsv = HERE / "kat" / f"{inst}.tsv"
        if not tsv.is_file():
            out[inst] = "not_present_skipped"
            continue
        for line in tsv.read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if parts[0] == "0":
                exp = KAT_COUNT0[inst]
                out[inst] = (
                    parts[1] == KAT_COUNT0["seed_hex"]
                    and parts[3] == KAT_COUNT0["msg_hex"]
                    and parts[4] == exp["sha256_pk"]
                    and parts[5] == exp["sha256_sk"]
                    and int(parts[6]) == exp["smlen"]
                    and parts[7] == exp["sha256_sm"]
                )
                break
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, help="Optional JSON output path")
    args = ap.parse_args()

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="uov13_") as td:
        tmp = Path(td)
        ok, reason, cc = check_prereqs(tmp)
        if not ok:
            print(f"SKIP {CANDIDATE}: {reason}")
            return 77

        spec_src = verify_spec_and_sources()
        built = build_shared_helpers(cc, tmp)

        libaes = ctypes.CDLL(str(built["aes"]))

        def aes128_ctr(key: bytes, length: int, ctr_start: int = 0) -> bytes:
            buf = (ctypes.c_uint8 * length)()
            rc = libaes.aes128_ctr_stream(
                key, ctypes.c_uint32(ctr_start), buf, ctypes.c_size_t(length)
            )
            assert rc == 0
            return bytes(buf)

        c_ip = UovCLib(built["Ip"])
        c_is = UovCLib(built["Is"])
        c_ip_pkc = UovCLib(built["Ip_pkc"])
        c_is_pkc = UovCLib(built["Is_pkc"])
        c_libs = {"Ip": c_ip, "Is": c_is}
        c_pkc_libs = {"Ip": c_ip_pkc, "Is": c_is_pkc}

        # Extract KAT count-0 sk_seed and salt via official nistkat/rng.c DRBG
        seed48 = bytes.fromhex(KAT_COUNT0["seed_hex"])
        kat_msg = bytes.fromhex(KAT_COUNT0["msg_hex"])
        sk_seed_buf = (ctypes.c_uint8 * 32)()
        salt_buf = (ctypes.c_uint8 * 16)()
        libaes.kat_drbg_draw_skseed_and_salt(seed48, sk_seed_buf, salt_buf)
        kat_sk_seed = bytes(sk_seed_buf)
        kat_salt = bytes(salt_buf)

        # 1. Exact KAT count-0 match: unmodified C vs clean-room Python (C conventions)
        kat_results = {}
        clean_kps = {}
        c_kps = {}
        for inst in ("Ip", "Is"):
            meta = KAT_COUNT0[inst]
            c_pk, c_sk, c_sm = c_libs[inst].kat_run(seed48, kat_msg)
            c_pkc_pk, _, c_pkc_sm = c_pkc_libs[inst].kat_run(seed48, kat_msg)
            c_kps[inst] = {"epk": c_pk, "cpk": c_pkc_pk, "esk": c_sk, "sm": c_sm, "pkc_sm": c_pkc_sm}

            kp = clean_keygen(aes128_ctr, meta["q"], meta["n"], meta["m"], kat_sk_seed)
            clean_kps[inst] = kp
            py_sig = clean_sign(kp, kat_msg, kat_salt, literal_alg1_bug=False)
            assert py_sig is not None
            py_sm = kat_msg + py_sig

            c_open_rc, c_open_msg = c_libs[inst].open_attached(py_sm, kp["epk"])
            c_ver_rc = c_libs[inst].verify_detached(py_sig, kat_msg, kp["epk"])
            py_self_ok = clean_verify_epk(meta["q"], meta["n"], meta["m"], kp["epk"], kat_msg, py_sig)

            kat_results[inst] = {
                "c_kat_pk_match": hashlib.sha256(c_pk).hexdigest() == meta["sha256_pk"],
                "c_kat_sk_match": hashlib.sha256(c_sk).hexdigest() == meta["sha256_sk"],
                "c_kat_sm_match": hashlib.sha256(c_sm).hexdigest() == meta["sha256_sm"],
                "py_kat_pk_match": hashlib.sha256(kp["epk"]).hexdigest() == meta["sha256_pk"],
                "py_kat_sk_match": hashlib.sha256(kp["esk"]).hexdigest() == meta["sha256_sk"],
                "py_kat_sm_match": hashlib.sha256(py_sm).hexdigest() == meta["sha256_sm"],
                "py_cpk_matches_c_pkc": kp["cpk"] == c_pkc_pk,
                "py_self_verify": py_self_ok,
                "c_verify_py_sig": c_ver_rc == 0,
                "c_open_py_sm": c_open_rc == 0 and c_open_msg == kat_msg,
            }

        # 2. Three spec-compatible alternatives: self-verify 100%, C/KAT interop 0%
        n_interop = 5
        test_msgs = [f"uov-13-interop-msg-{i}".encode() for i in range(n_interop)]
        test_salts = [hashlib.shake_256(f"uov-13-salt-{i}".encode()).digest(16) for i in range(n_interop)]

        # Precompute 5 canonical C-convention signatures per instance for reverse-direction interop
        canon_sigs = {}
        for inst in ("Ip", "Is"):
            sigs = []
            for msg, salt in zip(test_msgs, test_salts):
                s = clean_sign(clean_kps[inst], msg, salt, literal_alg1_bug=False)
                assert s is not None
                assert c_pkc_libs[inst].verify_detached(s, msg, c_kps[inst]["cpk"]) == 0
                sigs.append(s)
            canon_sigs[inst] = sigs

        alt_results = {}

        # Alt A: O || seed_pk (literal Changelog p. 2 order) on Ip and Is
        alt_o_first = {}
        for inst in ("Ip", "Is"):
            meta = KAT_COUNT0[inst]
            kp_alt = clean_keygen(
                aes128_ctr, meta["q"], meta["n"], meta["m"], kat_sk_seed, o_first=True
            )
            alt_kat_sig = clean_sign(kp_alt, kat_msg, kat_salt)
            assert alt_kat_sig is not None
            alt_kat_sm = kat_msg + alt_kat_sig
            kat_matches = sum([
                hashlib.sha256(kp_alt["epk"]).hexdigest() == meta["sha256_pk"],
                hashlib.sha256(kp_alt["esk"]).hexdigest() == meta["sha256_sk"],
                hashlib.sha256(alt_kat_sm).hexdigest() == meta["sha256_sm"],
            ])
            self_ok = 0
            c_accepts_alt_under_seed_pk = 0
            alt_accepts_c_under_seed_pk = 0
            for idx, (msg, salt) in enumerate(zip(test_msgs, test_salts)):
                sig_alt = clean_sign(kp_alt, msg, salt)
                assert sig_alt is not None
                if clean_verify_epk(meta["q"], meta["n"], meta["m"], kp_alt["epk"], msg, sig_alt):
                    self_ok += 1
                if c_libs[inst].verify_detached(sig_alt, msg, c_kps[inst]["epk"]) == 0:
                    c_accepts_alt_under_seed_pk += 1
                if clean_verify_epk(meta["q"], meta["n"], meta["m"], kp_alt["epk"], msg, canon_sigs[inst][idx]):
                    alt_accepts_c_under_seed_pk += 1
            alt_o_first[inst] = {
                "kat_matches_of_3": kat_matches,
                "self_verify": f"{self_ok}/{n_interop}",
                "self_verify_ok": self_ok == n_interop,
                "c_accepts_alt_same_seed": c_accepts_alt_under_seed_pk,
                "alt_accepts_c_same_seed": alt_accepts_c_under_seed_pk,
            }
        alt_results["o_then_seedpk"] = alt_o_first

        # Alt B: 16-byte-aligned P2 on Ip (|P1| = 124,875 == 11 mod 16) + Is control (|P1| == 0 mod 16)
        meta_ip = KAT_COUNT0["Ip"]
        kp_align_ip = clean_keygen(
            aes128_ctr, meta_ip["q"], meta_ip["n"], meta_ip["m"], kat_sk_seed, align_p2=True
        )
        sig_align_kat = clean_sign(kp_align_ip, kat_msg, kat_salt)
        assert sig_align_kat is not None
        align_kat_matches = sum([
            hashlib.sha256(kp_align_ip["epk"]).hexdigest() == meta_ip["sha256_pk"],
            hashlib.sha256(kp_align_ip["esk"]).hexdigest() == meta_ip["sha256_sk"],
            hashlib.sha256(kat_msg + sig_align_kat).hexdigest() == meta_ip["sha256_sm"],
        ])
        self_ok_align = 0
        c_pkc_accepts_alt_cpk = 0
        alt_cpk_accepts_c_pkc = 0
        for idx, (msg, salt) in enumerate(zip(test_msgs, test_salts)):
            sig_alt = clean_sign(kp_align_ip, msg, salt)
            assert sig_alt is not None
            if clean_verify_cpk(aes128_ctr, meta_ip["q"], meta_ip["n"], meta_ip["m"], kp_align_ip["cpk"], msg, sig_alt, align_p2=True):
                self_ok_align += 1
            # Pass Alice's OWN cpk = (seed_pk || P3_alt) to unmodified C Ip_pkc verifier!
            if c_ip_pkc.verify_detached(sig_alt, msg, kp_align_ip["cpk"]) == 0:
                c_pkc_accepts_alt_cpk += 1
            # Pass C's OWN cpk = (seed_pk || P3_c) to Alice's aligned-P2 verifier!
            if clean_verify_cpk(aes128_ctr, meta_ip["q"], meta_ip["n"], meta_ip["m"], c_kps["Ip"]["cpk"], msg, canon_sigs["Ip"][idx], align_p2=True):
                alt_cpk_accepts_c_pkc += 1

        # Control on Is (|P1| = 148,992 == 0 mod 16): aligned P2 equals contiguous P2
        meta_is = KAT_COUNT0["Is"]
        kp_align_is = clean_keygen(
            aes128_ctr, meta_is["q"], meta_is["n"], meta_is["m"], kat_sk_seed, align_p2=True
        )
        alt_results["aligned_p2"] = {
            "Ip_p1_bytes": kp_align_ip["p1_bytes"],
            "Ip_p1_mod_16": kp_align_ip["p1_bytes"] % 16,
            "Ip_kat_matches_of_3": align_kat_matches,
            "Ip_self_verify": f"{self_ok_align}/{n_interop}",
            "Ip_self_verify_ok": self_ok_align == n_interop,
            "Ip_c_pkc_accepts_alt_own_cpk": c_pkc_accepts_alt_cpk,
            "Ip_alt_accepts_c_own_cpk": alt_cpk_accepts_c_pkc,
            "Is_control_p1_mod_16": kp_align_is["p1_bytes"] % 16,
            "Is_control_epk_identical": kp_align_is["epk"] == clean_kps["Is"]["epk"],
        }

        # Alt C: RFC 3686 ctr = 1 on Ip and Is
        alt_ctr1 = {}
        for inst in ("Ip", "Is"):
            meta = KAT_COUNT0[inst]
            kp_c1 = clean_keygen(
                aes128_ctr, meta["q"], meta["n"], meta["m"], kat_sk_seed, ctr_start=1
            )
            sig_c1_kat = clean_sign(kp_c1, kat_msg, kat_salt)
            assert sig_c1_kat is not None
            kat_matches = sum([
                hashlib.sha256(kp_c1["epk"]).hexdigest() == meta["sha256_pk"],
                hashlib.sha256(kp_c1["esk"]).hexdigest() == meta["sha256_sk"],
                hashlib.sha256(kat_msg + sig_c1_kat).hexdigest() == meta["sha256_sm"],
            ])
            self_ok = 0
            c_pkc_accepts_alt_cpk = 0
            alt_cpk_accepts_c_pkc = 0
            for idx, (msg, salt) in enumerate(zip(test_msgs, test_salts)):
                sig_alt = clean_sign(kp_c1, msg, salt)
                assert sig_alt is not None
                if clean_verify_cpk(aes128_ctr, meta["q"], meta["n"], meta["m"], kp_c1["cpk"], msg, sig_alt, ctr_start=1):
                    self_ok += 1
                if c_pkc_libs[inst].verify_detached(sig_alt, msg, kp_c1["cpk"]) == 0:
                    c_pkc_accepts_alt_cpk += 1
                if clean_verify_cpk(aes128_ctr, meta["q"], meta["n"], meta["m"], c_kps[inst]["cpk"], msg, canon_sigs[inst][idx], ctr_start=1):
                    alt_cpk_accepts_c_pkc += 1
            alt_ctr1[inst] = {
                "kat_matches_of_3": kat_matches,
                "self_verify": f"{self_ok}/{n_interop}",
                "self_verify_ok": self_ok == n_interop,
                "c_pkc_accepts_alt_own_cpk": c_pkc_accepts_alt_cpk,
                "alt_accepts_c_own_cpk": alt_cpk_accepts_c_pkc,
            }
        alt_results["rfc3686_ctr_1"] = alt_ctr1

        # Alt D: Optional 4-round AES MixColumns omission (-D_4ROUND_AES_)
        c_4r_out = bytes.fromhex(subprocess.check_output([str(built["probe_4r"])], text=True).strip())
        key_4r = bytes(range(16))
        rks4 = aes128_expand_key(key_4r, 4)
        py_4r_no_mc = b"".join(
            aes128_encrypt_block(bytes(12) + ctr.to_bytes(4, "big"), rks4, False)
            for ctr in range(4)
        )
        py_4r_with_mc = b"".join(
            aes128_encrypt_block(bytes(12) + ctr.to_bytes(4, "big"), rks4, True)
            for ctr in range(4)
        )
        alt_results["aes_4round_mixcolumns"] = {
            "c_4r_matches_py_no_mixcolumns_on_r4": c_4r_out == py_4r_no_mc,
            "c_4r_blocks_matching_with_mixcolumns_on_r4": sum(
                c_4r_out[i : i + 16] == py_4r_with_mc[i : i + 16] for i in range(0, 64, 16)
            ),
            "blocks_tested": 4,
        }

        # 3. Broken §5.1.1 Algorithm 1: direct linear-system test (50 each) + 20-sig E2E C-verifier test
        alg1_direct = run_direct_alg1_tests()

        n_e2e = 20
        alg1_e2e = {}
        for inst in ("Ip", "Is"):
            kp = clean_kps[inst]
            c_lib = c_libs[inst]
            lit_ver_ok = 0
            lit_open_ok = 0
            rep_ver_ok = 0
            rep_open_ok = 0
            for i in range(n_e2e):
                msg = f"uov-13-alg1-e2e-{inst}-{i}".encode()
                salt = hashlib.shake_256(f"uov-13-alg1-salt-{inst}-{i}".encode()).digest(16)
                sig_lit = clean_sign(kp, msg, salt, literal_alg1_bug=True)
                sig_rep = clean_sign(kp, msg, salt, literal_alg1_bug=False)
                assert sig_lit is not None and sig_rep is not None
                if c_lib.verify_detached(sig_lit, msg, kp["epk"]) == 0:
                    lit_ver_ok += 1
                rc_lo, m_lo = c_lib.open_attached(msg + sig_lit, kp["epk"])
                if rc_lo == 0 and m_lo == msg:
                    lit_open_ok += 1
                if c_lib.verify_detached(sig_rep, msg, kp["epk"]) == 0:
                    rep_ver_ok += 1
                rc_ro, m_ro = c_lib.open_attached(msg + sig_rep, kp["epk"])
                if rc_ro == 0 and m_ro == msg:
                    rep_open_ok += 1
            alg1_e2e[inst] = {
                "messages": n_e2e,
                "literal_c_verify_accepted": lit_ver_ok,
                "literal_c_open_accepted": lit_open_ok,
                "repaired_c_verify_accepted": rep_ver_ok,
                "repaired_c_open_accepted": rep_open_ok,
            }

    local_tsv = check_local_kat_tsv()

    checks = {
        "spec_sha256_and_pdftotext_anchors": all(spec_src["spec_anchors"].values()),
        "all60_sources_pinned": all(v == 60 for v in spec_src["all60_pin_counts"].values()),
        "simd_aes_and_ge_sources_pinned": (
            spec_src["x86aesni_24_matches"] == 24
            and spec_src["neonaes_12_matches"] == 12
            and spec_src["blas_avx2_24_matches"] == 24
            and spec_src["blas_gfni_12_matches"] == 12
            and spec_src["blas_neon_12_matches"] == 12
        ),
        "source_anchors": all(spec_src["source_anchors"].values()),
        "clean_room_python_matches_kat_count0_Ip_and_Is": (
            all(kat_results["Ip"].values()) and all(kat_results["Is"].values())
        ),
        "local_kat_tsv_if_present": all(
            v in (True, "not_present_skipped") for v in local_tsv.values()
        ),
        "alt_o_then_seedpk_self_verifies_and_fails_interop": (
            alt_results["o_then_seedpk"]["Ip"]["self_verify_ok"]
            and alt_results["o_then_seedpk"]["Ip"]["kat_matches_of_3"] == 0
            and alt_results["o_then_seedpk"]["Ip"]["c_accepts_alt_same_seed"] == 0
            and alt_results["o_then_seedpk"]["Ip"]["alt_accepts_c_same_seed"] == 0
            and alt_results["o_then_seedpk"]["Is"]["self_verify_ok"]
            and alt_results["o_then_seedpk"]["Is"]["kat_matches_of_3"] == 0
            and alt_results["o_then_seedpk"]["Is"]["c_accepts_alt_same_seed"] == 0
            and alt_results["o_then_seedpk"]["Is"]["alt_accepts_c_same_seed"] == 0
        ),
        "alt_aligned_p2_Ip_self_verifies_and_fails_pkc_interop": (
            alt_results["aligned_p2"]["Ip_p1_bytes"] == 124875
            and alt_results["aligned_p2"]["Ip_p1_mod_16"] == 11
            and alt_results["aligned_p2"]["Ip_kat_matches_of_3"] == 0
            and alt_results["aligned_p2"]["Ip_self_verify_ok"]
            and alt_results["aligned_p2"]["Ip_c_pkc_accepts_alt_own_cpk"] == 0
            and alt_results["aligned_p2"]["Ip_alt_accepts_c_own_cpk"] == 0
            and alt_results["aligned_p2"]["Is_control_p1_mod_16"] == 0
            and alt_results["aligned_p2"]["Is_control_epk_identical"]
        ),
        "alt_rfc3686_ctr1_self_verifies_and_fails_pkc_interop": (
            alt_results["rfc3686_ctr_1"]["Ip"]["self_verify_ok"]
            and alt_results["rfc3686_ctr_1"]["Ip"]["kat_matches_of_3"] == 0
            and alt_results["rfc3686_ctr_1"]["Ip"]["c_pkc_accepts_alt_own_cpk"] == 0
            and alt_results["rfc3686_ctr_1"]["Ip"]["alt_accepts_c_own_cpk"] == 0
            and alt_results["rfc3686_ctr_1"]["Is"]["self_verify_ok"]
            and alt_results["rfc3686_ctr_1"]["Is"]["kat_matches_of_3"] == 0
            and alt_results["rfc3686_ctr_1"]["Is"]["c_pkc_accepts_alt_own_cpk"] == 0
            and alt_results["rfc3686_ctr_1"]["Is"]["alt_accepts_c_own_cpk"] == 0
        ),
        "alt_4round_aes_mixcolumns_divergence": (
            alt_results["aes_4round_mixcolumns"]["c_4r_matches_py_no_mixcolumns_on_r4"]
            and alt_results["aes_4round_mixcolumns"]["c_4r_blocks_matching_with_mixcolumns_on_r4"] == 0
        ),
        "alg1_direct_0_of_45_Is_and_0_of_49_Ip_vs_repaired": (
            alg1_direct["Is"]["invertible"] == 45
            and alg1_direct["Is"]["literal_solved"] == 0
            and alg1_direct["Is"]["repaired_solved"] == 45
            and alg1_direct["Is"]["zero_col0_returns_none"]
            and alg1_direct["Is"]["zero_col0_exit_col"] == 0
            and alg1_direct["Ip"]["invertible"] == 49
            and alg1_direct["Ip"]["literal_solved"] == 0
            and alg1_direct["Ip"]["repaired_solved"] == 49
            and alg1_direct["Ip"]["zero_col0_returns_none"]
            and alg1_direct["Ip"]["zero_col0_exit_col"] == 0
        ),
        "alg1_e2e_uov_signing_0_of_20_vs_20_of_20_against_unmodified_C": (
            alg1_e2e["Ip"]["literal_c_verify_accepted"] == 0
            and alg1_e2e["Ip"]["literal_c_open_accepted"] == 0
            and alg1_e2e["Ip"]["repaired_c_verify_accepted"] == 20
            and alg1_e2e["Ip"]["repaired_c_open_accepted"] == 20
            and alg1_e2e["Is"]["literal_c_verify_accepted"] == 0
            and alg1_e2e["Is"]["literal_c_open_accepted"] == 0
            and alg1_e2e["Is"]["repaired_c_verify_accepted"] == 20
            and alg1_e2e["Is"]["repaired_c_open_accepted"] == 20
        ),
    }

    elapsed = round(time.perf_counter() - t0, 2)
    report = {
        "finding": CANDIDATE,
        "elapsed_s": elapsed,
        "spec_and_sources": spec_src,
        "local_kat_tsv_check": local_tsv,
        "kat_count0_match": kat_results,
        "spec_compatible_alternatives": alt_results,
        "alg1_direct": alg1_direct,
        "alg1_e2e_c_verifier": alg1_e2e,
        "checks": checks,
        "status": "PASS" if all(checks.values()) else "FAIL",
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    print(
        f"PASS {CANDIDATE} ({elapsed:.2f}s)"
        if all(checks.values())
        else f"FAIL {CANDIDATE}: {[k for k, v in checks.items() if not v]}"
    )
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
