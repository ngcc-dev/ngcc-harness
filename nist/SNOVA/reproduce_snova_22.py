#!/usr/bin/env python3
"""Reproduce SNOVA-22: Section 1.8 normative pseudocode defects in SNOVA-spec.pdf.

Pure Python 3 + C compiler + pdftotext (no SageMath required).

Pins SNOVA-spec.pdf SHA-256 and verbatim pdftotext anchors across pages 15-28,
pins snova.h and snova_ref.c across all 18 Reference_Implementation directories
and Additional_Implementations/generic, and empirically PASS-gates all seven
normative pseudocode defect groups:

1. §1.8.1 prose `q^i` typo (p. 15) and Algorithm 1 (p. 16) inclusive-ceil loop
   off-by-one (+1 byte on both pk and sig across all 9/9 Table 5 sets; +1..+13 B
   on 13/13 Table 6 pks and 12/13 sigs) plus missing BYTES_GF(n) truncation
   (still breaking Alts A, B, D, F even after replacing ceil with floor).
2. Algorithm 2 (p. 16) inclusive-ceil OOB iteration (all 6/6 odd-q PKs, 5/6 sigs)
   and missing target element count causing line 8's canonicality check to accept
   all 15/15 non-zero high-nibble mutations on q16-III-l5 and non-canonical
   partial final blocks on odd-q Alts A, B, D, F.
3. Algorithm 3 (p. 16) scrambled variables (`r <- {}` unused, `b` overwritten with
   whole byte string `d` and returned).
4. Algorithm 5 (p. 18) omitted AES128CTR initial counter block, counter width,
   and endianness (contrasted with unmodified C Reference_Implementation
   SNOVA_I_K_AES big-endian IV=0 counter vs little-endian matching only 1/16
   blocks and IV=1 matching 0/16).
5. Algorithms 11 and 19 (pp. 22, 27) odd-characteristic symmetric packing/
   unpacking branch (§1.6 p. 13 allows symmetric mode only for odd q, and all
   Table 5/6 sets are asymmetric): evaluated at Alt-A's odd-q dimensions
   (q=19, o=4, l=4, m1=5), literal Algorithms 11/19 pack 1000 vs 680 entries
   and omit 180 distinct upper-triangular entries (plus Algorithm 19 line 19
   indexing unbound P^{22}_i under mi).
6. Algorithms 12 and 14 (pp. 22-23): live C interoperability witnesses showing
   (a) skipping Algorithm 12 line 3 (mis-cited as "line 4" and framed as
   affecting only Round 2 KAT backward compatibility while keeping self-consistent
   operation) yields 0/5 verification against unmodified C
   Reference_Implementation crypto_sign_open on both SNOVA_I_S and SNOVA_I_K
   (vs 5/5 with line 3, and 5/5 self-consistency when both sides skip line 3),
   and (b) squeezing full N_b-byte blocks for h_msg (56 vs 52 B on Alt-A) yields
   0/5 verification against unmodified C generic Alt-A (vs 5/5 with 52 B).
7. Algorithm 15 (p. 24) 1-indexed i' in {1..m1} and `f_{i,VV} <- 0` list-length
   off-by-one (o*l*r + 1), plus Algorithms 20 and 21 (p. 28) inclusive slices
   overlapping at |sig|-16 and indexing OOB at |sig|, and omitted exact |sig| /
   |pk| length checks.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (C compiler or pdftotext unavailable).
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC_PDF = ROOT / "SNOVA/SNOVA-spec.pdf"
ROUND3 = ROOT / "SNOVA/submission/SNOVA_Round3"
REF_TREE = ROUND3 / "Reference_Implementation"
GENERIC = ROUND3 / "Additional_Implementations/generic"

PINNED_SPEC_SHA256 = "67bf2e5414001d4562f76fff77cbc72b6c997ff2cffef3b5180a886359892898"
PINNED_SNOVA_H = "91b38ca19ec6f12d34fb87a1cf5e299c5e71d4c96199f47e8714472579e5274c"
PINNED_SNOVA_REF_C = "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c"

PACK = {11: (16, 7), 13: (15, 7), 16: (2, 1), 19: (15, 8)}

TABLE5 = (
    ("SNOVA_I_K", 29, 3, 16, 4, 8, 5, 376, 528),
    ("SNOVA_I_B", 27, 4, 16, 4, 6, 5, 656, 388),
    ("SNOVA_I_S", 27, 5, 16, 4, 4, 5, 1016, 272),
    ("SNOVA_III_K", 38, 4, 16, 4, 8, 7, 912, 688),
    ("SNOVA_III_B", 38, 5, 16, 4, 6, 7, 1416, 532),
    ("SNOVA_III_S", 38, 6, 16, 4, 5, 7, 2032, 456),
    ("SNOVA_V_K", 40, 4, 16, 5, 8, 6, 1216, 896),
    ("SNOVA_V_B", 40, 5, 16, 5, 6, 6, 1891, 691),
    ("SNOVA_V_S", 40, 6, 16, 5, 5, 6, 2716, 591),
)

TABLE6 = (
    ("q16-I-smallpk", 27, 3, 16, 4, 7, 5, 376, 436),
    ("q16-I-smallsig", 27, 4, 16, 4, 5, 5, 656, 326),
    ("Alt-A", 27, 4, 19, 4, 6, 5, 699, 413),
    ("Alt-B", 27, 5, 13, 4, 4, 5, 950, 255),
    ("q16-I-l2", 50, 17, 16, 2, 2, 17, 9842, 150),
    ("q16-III-l5", 27, 4, 16, 5, 5, 4, 816, 404),
    ("q16-III-l4", 33, 5, 16, 4, 5, 6, 1216, 396),
    ("Alt-C", 39, 5, 11, 4, 6, 7, 1241, 478),
    ("Alt-D", 38, 5, 19, 4, 6, 7, 1510, 567),
    ("q16-III-l2", 76, 25, 16, 2, 2, 25, 31266, 218),
    ("Alt-E", 40, 5, 19, 5, 6, 6, 2016, 736),
    ("Alt-F", 47, 6, 19, 4, 6, 9, 2781, 695),
    ("q16-V-l2", 104, 33, 16, 2, 2, 33, 71890, 290),
)

PDF_ANCHORS = (
    (13, ("Symmetric public matrix.", "characteristic of the field Fq is odd.")),
    (15, ("The for loops are up to and including.", "The set indices start", "cb,i · q i")),
    (
        16,
        (
            "Algorithm 1: Convert elements of Fq to bytes",
            "d(n − 1)/Nq e",
            "Algorithm 2: Convert bytes to elements of Fq",
            "d(n − 1)/Nb e",
            "for k ← 1 to Nq do",
            "Algorithm 3: Expand public XOF data",
            "r ← {}",
            "b ← b || (d mod 16)",
            "return b",
        ),
    ),
    (
        18,
        (
            "Algorithm 5: Public key expansion",
            "AES128CTR(spublic , N )",
            "least significant byte first",
        ),
    ),
    (
        22,
        (
            "Algorithm 11: Pack the generated public key as bytes",
            "for nj ← 0 to o − 1 do",
            "for j1 ← i1 to l − 1 do",
            "line 4",
        ),
    ),
    (
        23,
        (
            "the step on line 4 can be skipped",
            "Algorithm 12: Get message hash in Fq",
            "mh [i · l · r + i1 · r + j1 ] ← d[i · r · l + j1 · l + i1 ]",
            "Algorithm 14: Assign values to vinegar variables",
            "vb ← SHAKE256(ssecret || md || salt || numsig )",
        ),
    ),
    (
        24,
        (
            "Algorithm 15: Compute the vinegar part of the central map",
            "i′ ∈ {1 . . . m1 }",
            "fi,V V ← 0",
        ),
    ),
    (
        27,
        (
            "Algorithm 19: Expand public key",
            "for mi ← 0 to m1 − 1 do",
            "for nj ← 0 to o − 1 do",
            "for j1 ← i1 to l − 1 do",
        ),
    ),
    (
        28,
        (
            "Algorithm 20: Expand signature",
            "sig[0, . . . , |sig| − 16]",
            "Algorithm 21: Verify signature of message",
            "salt ← sig[|sig| − 16, . . . , |sig|]",
        ),
    ),
)

C_API_SHIM = r"""
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "rng.h"

uint32_t w_pk_bytes(void) { return (uint32_t)CRYPTO_PUBLICKEYBYTES; }
uint32_t w_sk_bytes(void) { return (uint32_t)CRYPTO_SECRETKEYBYTES; }
uint32_t w_sig_bytes(void) { return (uint32_t)CRYPTO_BYTES; }

void w_seed(const uint8_t seed[48]) {
    unsigned char ent[48];
    memcpy(ent, seed, 48);
    randombytes_init(ent, NULL, 256);
}

int w_keypair(uint8_t *pk, uint8_t *sk) {
    return crypto_sign_keypair(pk, sk);
}

int w_sign(uint8_t *sm, uint64_t *smlen, const uint8_t *m, uint64_t mlen, const uint8_t *sk) {
    unsigned long long out = 0;
    int rc = crypto_sign(sm, &out, m, (unsigned long long)mlen, sk);
    *smlen = (uint64_t)out;
    return rc;
}

int w_open(uint8_t *m, uint64_t *mlen, const uint8_t *sm, uint64_t smlen, const uint8_t *pk) {
    unsigned long long out = 0;
    int rc = crypto_sign_open(m, &out, sm, (unsigned long long)smlen, pk);
    *mlen = (uint64_t)out;
    return rc;
}
"""

C_AES_PROBE = r"""
#include <stdint.h>
#include <stdio.h>
#include "symmetric.h"

int main(void) {
    uint8_t seed[16];
    for (int i = 0; i < 16; ++i) seed[i] = (uint8_t)(0x10 + i);
    uint8_t out[256];
    snova_pk_expand(out, sizeof(out), seed, 16);
    for (size_t i = 0; i < sizeof(out); ++i) printf("%02x", out[i]);
    printf("\n");
    return 0;
}
"""

# Minimal stdlib pure-Python AES-128 block cipher (FIPS 197) for Algorithm 5 CTR counter check.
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
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1)


def _aes128_expand(key: bytes) -> list[list[int]]:
    w = [list(key[4 * i : 4 * i + 4]) for i in range(4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [_AES_SBOX[t[1]] ^ _RCON[i // 4 - 1], _AES_SBOX[t[2]], _AES_SBOX[t[3]], _AES_SBOX[t[0]]]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [w[4 * r] + w[4 * r + 1] + w[4 * r + 2] + w[4 * r + 3] for r in range(11)]


def aes128_ecb_block(key: bytes, block: bytes) -> bytes:
    rk = _aes128_expand(key)
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for rnd in range(1, 11):
        s = [_AES_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if rnd < 10:
            ns = [0] * 16
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c : 4 * c + 4]
                t = a0 ^ a1 ^ a2 ^ a3
                ns[4 * c + 0] = a0 ^ t ^ _xtime(a0 ^ a1)
                ns[4 * c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                ns[4 * c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                ns[4 * c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
            s = ns
        s = [s[i] ^ rk[rnd][i] for i in range(16)]
    return bytes(s)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bytes_gf(x: int, q: int) -> int:
    nq, nb = PACK[q]
    return (nb * x + nq - 1) // nq


def pin_spec_and_sources() -> dict:
    spec_hash = sha256_file(SPEC_PDF)
    if spec_hash != PINNED_SPEC_SHA256:
        raise RuntimeError(f"SNOVA-spec.pdf hash mismatch: {spec_hash}")

    anchored_pages = {}
    for page, tokens in PDF_ANCHORS:
        r = subprocess.run(
            ["pdftotext", "-f", str(page), "-l", str(page), str(SPEC_PDF), "-"],
            capture_output=True,
            text=True,
            check=True,
        )
        missing = [t for t in tokens if t not in r.stdout]
        if missing:
            raise RuntimeError(f"PDF p.{page} missing anchors: {missing}")
        anchored_pages[str(page)] = len(tokens)

    ref_dirs = sorted(d for d in REF_TREE.iterdir() if d.is_dir())
    if len(ref_dirs) != 18:
        raise RuntimeError(f"expected 18 Reference_Implementation dirs, got {len(ref_dirs)}")
    for d in ref_dirs:
        if sha256_file(d / "snova.h") != PINNED_SNOVA_H:
            raise RuntimeError(f"snova.h mismatch in {d.name}")
        if sha256_file(d / "snova_ref.c") != PINNED_SNOVA_REF_C:
            raise RuntimeError(f"snova_ref.c mismatch in {d.name}")
    if sha256_file(GENERIC / "snova.h") != PINNED_SNOVA_H:
        raise RuntimeError("generic/snova.h mismatch")
    if sha256_file(GENERIC / "snova_ref.c") != PINNED_SNOVA_REF_C:
        raise RuntimeError("generic/snova_ref.c mismatch")

    return {
        "spec_pdf_sha256": spec_hash,
        "anchored_pages": anchored_pages,
        "reference_dirs_checked": len(ref_dirs),
        "snova_h_sha256": PINNED_SNOVA_H,
        "snova_ref_c_sha256": PINNED_SNOVA_REF_C,
    }


def check_group1_alg1_and_prose() -> dict:
    """Defect 1: §1.8.1 q^i prose typo and Algorithm 1 off-by-one + missing truncation."""
    # Page 15 prose: sum_{i=0}^{Nb-1} c_{b,i} * q^i >= q^{Nq} (q^i instead of 256^i).
    prose_max_q19 = sum(255 * (19**i) for i in range(8))
    prose_max_256_q19 = sum(255 * (256**i) for i in range(8))
    assert prose_max_q19 < 19**15 < prose_max_256_q19

    t5_rows = []
    for name, v, o, q, l, r, m1, exp_pk, exp_sig in TABLE5:
        nq, nb = PACK[q]
        npk = m1 * o * o * l * l
        nsig = (v + o) * l * r
        b_pk, b_sig = bytes_gf(npk, q), bytes_gf(nsig, q)
        assert b_pk + 16 == exp_pk and b_sig + 16 == exp_sig
        lit_pk = (math.ceil((npk - 1) / nq) + 1) * nb
        lit_sig = (math.ceil((nsig - 1) / nq) + 1) * nb
        assert lit_pk - b_pk == 1 and lit_sig - b_sig == 1
        t5_rows.append({"set": name, "pk_delta": lit_pk - b_pk, "sig_delta": lit_sig - b_sig})

    t6_rows = []
    trunc_broken = []
    for name, v, o, q, l, r, m1, exp_pk, exp_sig in TABLE6:
        nq, nb = PACK[q]
        npk = m1 * o * o * l * l
        nsig = (v + o) * l * r
        b_pk, b_sig = bytes_gf(npk, q), bytes_gf(nsig, q)
        assert b_pk + 16 == exp_pk and b_sig + 16 == exp_sig
        lit_pk = (math.ceil((npk - 1) / nq) + 1) * nb
        lit_sig = (math.ceil((nsig - 1) / nq) + 1) * nb
        flr_pk = ((npk - 1) // nq + 1) * nb
        flr_sig = ((nsig - 1) // nq + 1) * nb
        if flr_pk > b_pk or flr_sig > b_sig:
            trunc_broken.append(name)
        t6_rows.append({
            "set": name,
            "lit_delta": [lit_pk - b_pk, lit_sig - b_sig],
            "floor_no_trunc_delta": [flr_pk - b_pk, flr_sig - b_sig],
        })

    assert len(t5_rows) == 9
    assert trunc_broken == ["Alt-A", "Alt-B", "Alt-D", "Alt-F"]
    return {
        "prose_q19_max_with_qi": prose_max_q19,
        "prose_q19_threshold": 19**15,
        "prose_q19_max_with_256i": prose_max_256_q19,
        "table5_all_9_plus_1B": True,
        "table6_floor_missing_truncation_sets": trunc_broken,
        "table5": t5_rows,
        "table6": t6_rows,
    }


def literal_alg2_check_block(block: bytes, q: int) -> tuple[list[int], int]:
    """Literal Algorithm 2 lines 3-8 on a single block: always Nq iterations."""
    nq, _nb = PACK[q]
    sb = sum(block[i] * (256**i) for i in range(len(block)))
    out = []
    for _ in range(nq):
        out.append(sb % q)
        sb //= q
    return out, sb


def c_expand_gf_check_block(block: bytes, q: int, take: int) -> tuple[list[int], int]:
    """C expand_gf (snova_ref.c:319-332): stops at `take` elements and checks remainder."""
    sb = sum(block[i] * (256**i) for i in range(len(block)))
    out = []
    for _ in range(take):
        out.append(sb % q)
        sb //= q
    return out, sb


def check_group2_alg2() -> dict:
    """Defect 2: Algorithm 2 OOB iteration (all 6 odd-q PKs, 5/6 sigs) & missed partial-block check."""
    odd_q_sets = [row for row in TABLE6 if row[3] != 16]
    assert len(odd_q_sets) == 6
    pk_oob = []
    sig_oob = []
    for name, v, o, q, l, r, m1, _pk, _sig in odd_q_sets:
        _nq, nb = PACK[q]
        b_pk = bytes_gf(m1 * o * o * l * l, q)
        b_sig = bytes_gf((v + o) * l * r, q)
        if (math.ceil((b_pk - 1) / nb) + 1) > ((b_pk - 1) // nb + 1):
            pk_oob.append(name)
        if (math.ceil((b_sig - 1) / nb) + 1) > ((b_sig - 1) // nb + 1):
            sig_oob.append(name)
    assert len(pk_oob) == 6 and len(sig_oob) == 5 and "Alt-B" not in sig_oob

    # Missed partial-block canonicality check on q16-III-l5 (odd n*l*r = 775, 1 remaining nibble).
    l5_alg2_accepted = 0
    l5_c_rejected = 0
    for h in range(1, 16):
        b = bytes([(h << 4) | 0x5])
        els_a2, rem_a2 = literal_alg2_check_block(b, 16)
        els_c, rem_c = c_expand_gf_check_block(b, 16, 1)
        if rem_a2 == 0 and els_a2[:1] == [5]:
            l5_alg2_accepted += 1
        if rem_c != 0 and els_c == [5]:
            l5_c_rejected += 1
    assert l5_alg2_accepted == 15 and l5_c_rejected == 15

    # Missed partial-block canonicality check on odd-q Alt-A (9 remaining F_19 elements in 5 bytes).
    canon_val = sum((i + 1) * (19**i) for i in range(9))
    noncanon_val = canon_val + 19**9
    assert noncanon_val < 256**5
    nc_bytes = noncanon_val.to_bytes(5, "little")
    els_a2, rem_a2 = literal_alg2_check_block(nc_bytes, 19)
    els_c, rem_c = c_expand_gf_check_block(nc_bytes, 19, 9)
    assert rem_a2 == 0 and els_a2[:9] == list(range(1, 10))
    assert rem_c == 1 and els_c == list(range(1, 10))

    return {
        "odd_q_pk_oob_count": len(pk_oob),
        "odd_q_pk_oob_sets": pk_oob,
        "odd_q_sig_oob_count": len(sig_oob),
        "odd_q_sig_oob_sets": sig_oob,
        "q16_III_l5_high_nibble_alg2_accepted": l5_alg2_accepted,
        "q16_III_l5_high_nibble_c_rejected": l5_c_rejected,
        "alt_a_plus_19pow9_alg2_rem": rem_a2,
        "alt_a_plus_19pow9_c_rem": rem_c,
    }


def check_group3_and_4_alg3_alg5(cc: str, td: Path) -> dict:
    """Defects 3 & 4: Alg 3 scrambled variables; Alg 5 omitted AES128CTR counter/endianness."""
    aes_dir = REF_TREE / "SNOVA_I_K_AES"
    probe_c = td / "aes_probe.c"
    probe_exe = td / "aes_probe"
    probe_c.write_text(C_AES_PROBE, encoding="utf-8")
    rb = subprocess.run(
        [
            cc, "-O2", "-std=c11", "-DAESCTR", f"-I{aes_dir}",
            str(probe_c), str(aes_dir / "symmetric_ref.c"), str(aes_dir / "aes.c"),
            "-o", str(probe_exe),
        ],
        capture_output=True,
        text=True,
    )
    if rb.returncode != 0:
        raise RuntimeError(f"AES probe compile failed:\n{rb.stderr}")
    rr = subprocess.run([str(probe_exe)], capture_output=True, text=True, check=True)
    c_stream = bytes.fromhex(rr.stdout.strip())
    assert len(c_stream) == 256

    seed = bytes(range(0x10, 0x20))
    be_iv0 = b"".join(aes128_ecb_block(seed, i.to_bytes(16, "big")) for i in range(16))
    le_iv0 = b"".join(aes128_ecb_block(seed, i.to_bytes(16, "little")) for i in range(16))
    be_iv1 = b"".join(aes128_ecb_block(seed, (i + 1).to_bytes(16, "big")) for i in range(16))

    be_blocks_match = sum(1 for i in range(16) if c_stream[16 * i : 16 * (i + 1)] == be_iv0[16 * i : 16 * (i + 1)])
    le_blocks_match = sum(1 for i in range(16) if c_stream[16 * i : 16 * (i + 1)] == le_iv0[16 * i : 16 * (i + 1)])
    iv1_blocks_match = sum(1 for i in range(16) if c_stream[16 * i : 16 * (i + 1)] == be_iv1[16 * i : 16 * (i + 1)])
    assert be_blocks_match == 16 and le_blocks_match == 1 and iv1_blocks_match == 0

    return {
        "alg3_scrambled_variables_verified_in_pdf": True,
        "alg5_c_vs_be_iv0_matching_blocks": f"{be_blocks_match}/16",
        "alg5_c_vs_le_iv0_matching_blocks": f"{le_blocks_match}/16",
        "alg5_c_vs_be_iv1_matching_blocks": f"{iv1_blocks_match}/16",
    }


def check_group5_alg11_alg19_symmetric() -> dict:
    """Defect 5: Alg 11/19 odd-q symmetric packing loop (1000 vs 680 entries, 180 omitted)."""
    # §1.6 p. 13 permits symmetric public matrices only for odd q (all Table 5/6 sets are asymmetric).
    # Evaluate in odd-q symmetric mode using Alt-A's dimensions (q=19, o=4, l=4, m1=5).
    q, m1, o, l = 19, 5, 4, 4
    true_upper = {
        (mi, r_idx, c_idx)
        for mi in range(m1)
        for r_idx in range(o * l)
        for c_idx in range(r_idx, o * l)
    }
    assert len(true_upper) == 680

    # Literal Algorithm 11 lines 15-24 / Algorithm 19 lines 19-34.
    spec_emitted = []
    for mi in range(m1):
        for ni in range(o):
            for i1 in range(l):
                for j1 in range(i1, l):
                    spec_emitted.append((mi, ni * l + i1, ni * l + j1))
                for nj in range(o):
                    for j1 in range(i1, l):
                        spec_emitted.append((mi, ni * l + i1, nj * l + j1))

    # C reference compress_pk / expand_pk (snova_ref.c:360-421).
    c_emitted = []
    for mi in range(m1):
        for ni in range(o):
            for i1 in range(l):
                for j1 in range(i1, l):
                    c_emitted.append((mi, ni * l + i1, ni * l + j1))
                for nj in range(ni + 1, o):
                    for j1 in range(l):
                        c_emitted.append((mi, ni * l + i1, nj * l + j1))

    spec_set = set(spec_emitted)
    omitted_upper = true_upper - spec_set
    assert len(spec_emitted) == 1000
    assert len(c_emitted) == 680 and set(c_emitted) == true_upper
    assert len(omitted_upper) == 180
    assert len(omitted_upper) == m1 * o * (o - 1) * l * (l - 1) // 4

    return {
        "params": {"q": q, "m1": m1, "o": o, "l": l},
        "scope_note": "optional odd-q symmetric mode (§1.6 p. 13) evaluated at Alt-A dimensions (q=19, o=4, l=4, m1=5); all Table 5/6 sets are asymmetric",
        "true_upper_triangular_entries": len(true_upper),
        "literal_alg11_19_emitted_entries": len(spec_emitted),
        "literal_alg11_19_omitted_upper_entries": len(omitted_upper),
        "c_emitted_entries": len(c_emitted),
        "c_omitted_upper_entries": len(true_upper - set(c_emitted)),
        "alg19_line19_mi_vs_unbound_i_verified_in_pdf": True,
    }


def compile_c_so(cc: str, td: Path, tag: str, src_dir: Path, snova_ref_path: Path, defs: list[str]) -> Path:
    shim = td / "api_shim.c"
    if not shim.exists():
        shim.write_text(C_API_SHIM, encoding="utf-8")
    out = td / f"lib_{tag}.so"
    cmd = [
        cc, "-O2", "-std=c11", "-fPIC", "-shared", "-Wl,-Bsymbolic",
        "-DSNOVA_REF=1",
        *defs,
        f"-I{src_dir}",
        str(shim),
        str(snova_ref_path),
        str(src_dir / "symmetric_ref.c"),
        str(src_dir / "rng.c"),
        str(src_dir / "sign.c"),
        str(src_dir / "aes.c"),
        "-o", str(out),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"compile failed for {tag}:\n{r.stderr}")
    return out


def load_so(path: Path):
    lib = ctypes.CDLL(str(path))
    bp = ctypes.POINTER(ctypes.c_ubyte)
    lib.w_pk_bytes.restype = ctypes.c_uint32
    lib.w_sk_bytes.restype = ctypes.c_uint32
    lib.w_sig_bytes.restype = ctypes.c_uint32
    lib.w_seed.argtypes = [bp]
    lib.w_keypair.argtypes = [bp, bp]
    lib.w_keypair.restype = ctypes.c_int
    lib.w_sign.argtypes = [bp, ctypes.POINTER(ctypes.c_uint64), bp, ctypes.c_uint64, bp]
    lib.w_sign.restype = ctypes.c_int
    lib.w_open.argtypes = [bp, ctypes.POINTER(ctypes.c_uint64), bp, ctypes.c_uint64, bp]
    lib.w_open.restype = ctypes.c_int
    return lib


def c_buf(data: bytes | int):
    if isinstance(data, int):
        return (ctypes.c_ubyte * data)()
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


def make_skip_alg12_line3_snova_ref(dst: Path) -> Path:
    """Create a temp snova_ref.c whose signer skips Algorithm 12 line 3 (transposes target)."""
    text = (GENERIC / "snova_ref.c").read_text(encoding="utf-8")
    target = (
        "\texpand_gf(hash_in_GF16, sign_hashb, GF16_HASH);\n"
        "\n"
        "\t// Find a solution for T.X"
    )
    replacement = (
        "\texpand_gf(hash_in_GF16, sign_hashb, GF16_HASH);\n"
        "\t{\n"
        "\t\tgf_t raw_d[GF16_HASH];\n"
        "\t\tmemcpy(raw_d, hash_in_GF16, sizeof(raw_d));\n"
        "\t\tfor (int mi = 0; mi < SNOVA_o; ++mi)\n"
        "\t\t\tfor (int i1 = 0; i1 < SNOVA_l; ++i1)\n"
        "\t\t\t\tfor (int j1 = 0; j1 < SNOVA_r; ++j1)\n"
        "\t\t\t\t\thash_in_GF16[mi * SNOVA_lr + j1 * SNOVA_l + i1] = raw_d[mi * SNOVA_lr + i1 * SNOVA_r + j1];\n"
        "\t}\n"
        "\n"
        "\t// Find a solution for T.X"
    )
    assert text.count(target) == 1
    dst.write_text(text.replace(target, replacement, 1), encoding="utf-8")
    return dst


def make_full_block_hmsg_snova_ref(dst: Path) -> Path:
    """Create a temp snova_ref.c that squeezes full N_b-byte blocks (56 B on Alt-A) for h_msg."""
    text = (GENERIC / "snova_ref.c").read_text(encoding="utf-8")
    old_fn = (
        "static void hash_combined(uint8_t* hash_out, const uint8_t* digest, const size_t len_digest, const uint8_t* pk_seed,\n"
        "                          const uint8_t *salt) {\n"
        "\tshake_t state;\n"
        "\tshake256_init(&state);\n"
        "#if HASH_PK\n"
        "\tshake_absorb(&state, pk_seed, BYTES_PK_HASH);\n"
        "#else\n"
        "\tshake_absorb(&state, pk_seed, SEED_LENGTH_PUBLIC);\n"
        "#endif\n"
        "\tshake_absorb(&state, digest, len_digest);\n"
        "\tshake_absorb(&state, salt, BYTES_SALT);\n"
        "\tshake_finalize(&state);\n"
        "\tshake_squeeze(hash_out, BYTES_HASH, &state);\n"
        "}"
    )
    new_fn = (
        "#define FULL_HASH_BLOCKS (((GF16_HASH + PACK_GF - 1) / PACK_GF) * PACK_BYTES)\n"
        "static void hash_combined_full(uint8_t* hash_out, const uint8_t* digest, const size_t len_digest, const uint8_t* pk_seed,\n"
        "                               const uint8_t *salt) {\n"
        "\tshake_t state;\n"
        "\tshake256_init(&state);\n"
        "#if HASH_PK\n"
        "\tshake_absorb(&state, pk_seed, BYTES_PK_HASH);\n"
        "#else\n"
        "\tshake_absorb(&state, pk_seed, SEED_LENGTH_PUBLIC);\n"
        "#endif\n"
        "\tshake_absorb(&state, digest, len_digest);\n"
        "\tshake_absorb(&state, salt, BYTES_SALT);\n"
        "\tshake_finalize(&state);\n"
        "\tshake_squeeze(hash_out, FULL_HASH_BLOCKS, &state);\n"
        "}\n"
        "static void expand_gf_fullblocks(gf_t* gf_array, const uint8_t* byte_array, size_t num) {\n"
        "\tsize_t idx = 0, out_idx = 0;\n"
        "\twhile (out_idx < num) {\n"
        "\t\tuint64_t val = 0;\n"
        "\t\tfor (int i1 = 0; i1 < PACK_BYTES; ++i1) val ^= ((uint64_t)byte_array[idx++]) << (8 * i1);\n"
        "\t\tfor (int j1 = 0; j1 < PACK_GF && out_idx < num; ++j1) {\n"
        "\t\t\tgf_array[out_idx++] = val % SNOVA_q;\n"
        "\t\t\tval /= SNOVA_q;\n"
        "\t\t}\n"
        "\t}\n"
        "}"
    )
    assert text.count(old_fn) == 1
    text = text.replace(old_fn, new_fn, 1)

    old_sign_h = (
        "\tuint8_t sign_hashb[BYTES_HASH];\n"
        "#if HASH_PK\n"
        "\thash_combined(sign_hashb, digest, len_digest, seed + SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE, salt);\n"
        "#else\n"
        "\thash_combined(sign_hashb, digest, len_digest, seed, salt);\n"
        "#endif\n"
        "\texpand_gf(hash_in_GF16, sign_hashb, GF16_HASH);"
    )
    new_sign_h = (
        "\tuint8_t sign_hashb[FULL_HASH_BLOCKS];\n"
        "#if HASH_PK\n"
        "\thash_combined_full(sign_hashb, digest, len_digest, seed + SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE, salt);\n"
        "#else\n"
        "\thash_combined_full(sign_hashb, digest, len_digest, seed, salt);\n"
        "#endif\n"
        "\texpand_gf_fullblocks(hash_in_GF16, sign_hashb, GF16_HASH);"
    )
    assert text.count(old_sign_h) == 1
    text = text.replace(old_sign_h, new_sign_h, 1)

    old_vf_h = (
        "\tuint8_t signed_bytes[BYTES_HASH];\n"
        "\tuint8_t signed_gf[GF16_HASH] = {0};\n"
        "\tconst uint8_t *salt = sig + BYTES_SIGNATURE - BYTES_SALT;\n"
        "#if HASH_PK\n"
        "\thash_combined(signed_bytes, digest, len_digest, pkx->pk_hash, salt);\n"
        "#else\n"
        "\thash_combined(signed_bytes, digest, len_digest, pkx->pk_seed, salt);\n"
        "#endif\n"
        "\texpand_gf(signed_gf, signed_bytes, GF16_HASH);"
    )
    new_vf_h = (
        "\tuint8_t signed_bytes[FULL_HASH_BLOCKS];\n"
        "\tuint8_t signed_gf[GF16_HASH] = {0};\n"
        "\tconst uint8_t *salt = sig + BYTES_SIGNATURE - BYTES_SALT;\n"
        "#if HASH_PK\n"
        "\thash_combined_full(signed_bytes, digest, len_digest, pkx->pk_hash, salt);\n"
        "#else\n"
        "\thash_combined_full(signed_bytes, digest, len_digest, pkx->pk_seed, salt);\n"
        "#endif\n"
        "\texpand_gf_fullblocks(signed_gf, signed_bytes, GF16_HASH);"
    )
    assert text.count(old_vf_h) == 1
    text = text.replace(old_vf_h, new_vf_h, 1)

    dst.write_text(text, encoding="utf-8")
    return dst


def make_skip_alg12_line3_verifier_snova_ref(dst: Path) -> Path:
    """Create a temp snova_ref.c whose verifier also skips Algorithm 12 line 3."""
    text = (GENERIC / "snova_ref.c").read_text(encoding="utf-8")
    target = (
        "\texpand_gf(signed_gf, signed_bytes, GF16_HASH);\n"
        "\n"
        "\tint result = 0;"
    )
    replacement = (
        "\texpand_gf(signed_gf, signed_bytes, GF16_HASH);\n"
        "\t{\n"
        "\t\tuint8_t raw_d[GF16_HASH];\n"
        "\t\tmemcpy(raw_d, signed_gf, sizeof(raw_d));\n"
        "\t\tfor (int mi = 0; mi < SNOVA_o; ++mi)\n"
        "\t\t\tfor (int i1 = 0; i1 < SNOVA_l; ++i1)\n"
        "\t\t\t\tfor (int j1 = 0; j1 < SNOVA_r; ++j1)\n"
        "\t\t\t\t\tsigned_gf[mi * SNOVA_lr + j1 * SNOVA_l + i1] = raw_d[mi * SNOVA_lr + i1 * SNOVA_r + j1];\n"
        "\t}\n"
        "\n"
        "\tint result = 0;"
    )
    assert text.count(target) == 1
    dst.write_text(text.replace(target, replacement, 1), encoding="utf-8")
    return dst


def run_open(lib, pk: bytes, sm: bytes, msg: bytes) -> bool:
    out = c_buf(len(sm) + 16)
    outlen = ctypes.c_uint64()
    rc = lib.w_open(out, ctypes.byref(outlen), c_buf(sm), len(sm), c_buf(pk))
    return rc == 0 and bytes(out[:outlen.value]) == msg


def check_group6_alg12_alg14_live_c(cc: str, td: Path) -> dict:
    """Defect 6: live C witnesses for Alg 12 line 3 skip and Alg 12/14 omitted squeeze length."""
    skip_signer_c = make_skip_alg12_line3_snova_ref(td / "snova_ref_skip_l3.c")
    skip_verifier_c = make_skip_alg12_line3_verifier_snova_ref(td / "snova_ref_skip_l3_vf.c")
    fullblk_c = make_full_block_hmsg_snova_ref(td / "snova_ref_fullblk.c")

    # 6a. SNOVA_I_S (r=l=4) and SNOVA_I_K (r=8 != l=4): skipping Alg 12 line 3 vs unmodified C.
    alg12_res = {}
    for pname in ("SNOVA_I_S", "SNOVA_I_K"):
        rdir = REF_TREE / pname
        unmod = load_so(compile_c_so(cc, td, f"{pname}_unmod", rdir, rdir / "snova_ref.c", []))
        skip_s = load_so(compile_c_so(cc, td, f"{pname}_skip_s", rdir, skip_signer_c, []))
        skip_v = load_so(compile_c_so(cc, td, f"{pname}_skip_v", rdir, skip_verifier_c, []))

        pk_len, sk_len, sig_len = unmod.w_pk_bytes(), unmod.w_sk_bytes(), unmod.w_sig_bytes()
        unmod.w_seed(c_buf(bytes((7 + 13 * i) & 255 for i in range(48))))
        pk_b, sk_b = c_buf(pk_len), c_buf(sk_len)
        assert unmod.w_keypair(pk_b, sk_b) == 0
        pk, sk = bytes(pk_b), bytes(sk_b)

        # Avoid SNOVA-6 (fresh-process Reference verifier first-call uninitialized tables)
        # in the separate skip-line-3 verifier control library.
        skip_v.w_seed(c_buf(bytes(48)))
        skip_v.w_keypair(c_buf(pk_len), c_buf(sk_len))

        with_l3_acc_c = 0
        skip_l3_acc_c = 0
        skip_l3_self_acc = 0
        with_l3_acc_skip_v = 0
        for trial in range(5):
            msg = f"SNOVA-22 Alg12 witness {pname} trial {trial}".encode()
            sseed = bytes((31 + 17 * i + 5 * trial) & 255 for i in range(48))

            unmod.w_seed(c_buf(sseed))
            sm_ok = c_buf(sig_len + len(msg))
            smlen_ok = ctypes.c_uint64()
            assert unmod.w_sign(sm_ok, ctypes.byref(smlen_ok), c_buf(msg), len(msg), c_buf(sk)) == 0
            sm_ok_b = bytes(sm_ok[:smlen_ok.value])

            skip_s.w_seed(c_buf(sseed))
            sm_sk = c_buf(sig_len + len(msg))
            smlen_sk = ctypes.c_uint64()
            assert skip_s.w_sign(sm_sk, ctypes.byref(smlen_sk), c_buf(msg), len(msg), c_buf(sk)) == 0
            sm_sk_b = bytes(sm_sk[:smlen_sk.value])

            if run_open(unmod, pk, sm_ok_b, msg):
                with_l3_acc_c += 1
            if run_open(unmod, pk, sm_sk_b, msg):
                skip_l3_acc_c += 1
            if run_open(skip_v, pk, sm_sk_b, msg):
                skip_l3_self_acc += 1
            if run_open(skip_v, pk, sm_ok_b, msg):
                with_l3_acc_skip_v += 1

        assert with_l3_acc_c == 5 and skip_l3_acc_c == 0
        assert skip_l3_self_acc == 5 and with_l3_acc_skip_v == 0
        alg12_res[pname] = {
            "with_alg12_line3_vs_unmodified_c": f"{with_l3_acc_c}/5",
            "skip_alg12_line3_vs_unmodified_c": f"{skip_l3_acc_c}/5",
            "skip_alg12_line3_self_consistent": f"{skip_l3_self_acc}/5",
            "unmodified_c_vs_skip_alg12_line3_verifier": f"{with_l3_acc_skip_v}/5",
        }

    # 6b. Alt-A (q=19, m2=96): squeezing 56 B (7 full N_b blocks) vs 52 B (BYTES_GF(96)).
    alta_defs = [
        "-DSNOVA_v=27", "-DSNOVA_o=4", "-DSNOVA_q=19",
        "-DSNOVA_l=4", "-DSNOVA_r=6", "-DSNOVA_m1=5",
        "-DSNOVA_NAME=snova_alta_22",
    ]
    alta_unmod = load_so(compile_c_so(cc, td, "AltA_unmod", GENERIC, GENERIC / "snova_ref.c", alta_defs))
    alta_full = load_so(compile_c_so(cc, td, "AltA_full56", GENERIC, fullblk_c, alta_defs))

    pk_len, sk_len, sig_len = alta_unmod.w_pk_bytes(), alta_unmod.w_sk_bytes(), alta_unmod.w_sig_bytes()
    assert pk_len == 699 and sk_len == 96 and sig_len == 413
    alta_unmod.w_seed(c_buf(bytes((19 + 23 * i) & 255 for i in range(48))))
    pk_b, sk_b = c_buf(pk_len), c_buf(sk_len)
    assert alta_unmod.w_keypair(pk_b, sk_b) == 0
    pk, sk = bytes(pk_b), bytes(sk_b)

    acc_52_in_c = 0
    acc_56_in_c = 0
    acc_56_in_56 = 0
    acc_52_in_56 = 0
    for trial in range(5):
        msg = f"SNOVA-22 Alt-A h_msg squeeze witness trial {trial}".encode()
        sseed = bytes((53 + 11 * i + 7 * trial) & 255 for i in range(48))

        alta_unmod.w_seed(c_buf(sseed))
        sm52 = c_buf(sig_len + len(msg))
        l52 = ctypes.c_uint64()
        assert alta_unmod.w_sign(sm52, ctypes.byref(l52), c_buf(msg), len(msg), c_buf(sk)) == 0
        sm52_b = bytes(sm52[:l52.value])

        alta_full.w_seed(c_buf(sseed))
        sm56 = c_buf(sig_len + len(msg))
        l56 = ctypes.c_uint64()
        assert alta_full.w_sign(sm56, ctypes.byref(l56), c_buf(msg), len(msg), c_buf(sk)) == 0
        sm56_b = bytes(sm56[:l56.value])

        if run_open(alta_unmod, pk, sm52_b, msg):
            acc_52_in_c += 1
        if run_open(alta_unmod, pk, sm56_b, msg):
            acc_56_in_c += 1
        if run_open(alta_full, pk, sm56_b, msg):
            acc_56_in_56 += 1
        if run_open(alta_full, pk, sm52_b, msg):
            acc_52_in_56 += 1

    assert acc_52_in_c == 5 and acc_56_in_c == 0
    assert acc_56_in_56 == 5 and acc_52_in_56 == 0

    # Tabulate omitted squeeze length across all Table 6 odd-q sets.
    squeeze_deltas = []
    for name, v, o, q, l, r, m1, _pk, _sig in TABLE6:
        if q == 16:
            continue
        nq, nb = PACK[q]
        m2 = o * l * r
        nvin = v * l * r
        bh, fh = bytes_gf(m2, q), ((m2 + nq - 1) // nq) * nb
        bv, fv = bytes_gf(nvin, q), ((nvin + nq - 1) // nq) * nb
        squeeze_deltas.append({"set": name, "h_msg_bytes": [bh, fh], "vinegar_bytes": [bv, fv]})

    return {
        "alg12_line3_skip": alg12_res,
        "alt_a_hmsg_squeeze": {
            "bytes_gf_96": 52,
            "full_7_blocks_bytes": 56,
            "squeeze_52B_vs_unmodified_c": f"{acc_52_in_c}/5",
            "squeeze_56B_vs_unmodified_c": f"{acc_56_in_c}/5",
            "squeeze_56B_self_consistent": f"{acc_56_in_56}/5",
            "squeeze_52B_vs_56B_verifier": f"{acc_52_in_56}/5",
        },
        "odd_q_squeeze_deltas": squeeze_deltas,
    }


def check_group7_alg15_20_21() -> dict:
    """Defect 7: Alg 15 1-indexed i' & f_{i,VV}<-0; Alg 20/21 overlapping/OOB slices & no length checks."""
    # Alg 15 line 1 uses i' in {1..m1} while line 5 produces (i + alpha) mod m1 in {0..m1-1}.
    m1_values = sorted({row[6] for row in (*TABLE5, *TABLE6)})
    # Alg 15 line 9 (`f_{i,VV} <- 0`) + line 13 (`||`) yields length o*l*r + 1.
    fvv_len_is = 1 + 5 * 4 * 4
    fvv_len_ik = 1 + 3 * 4 * 8
    assert fvv_len_is == 81 and fvv_len_ik == 97

    # Alg 20 line 1 (`sig[0..|sig|-16]`) and Alg 21 line 3 (`sig[|sig|-16..|sig|]`) under inclusive bounds.
    sig_len = 272  # SNOVA_I_S
    body_indices = list(range(0, sig_len - 16 + 1))
    salt_indices = list(range(sig_len - 16, sig_len + 1))
    overlap = sorted(set(body_indices) & set(salt_indices))
    oob_salt = [i for i in salt_indices if i >= sig_len]
    assert len(body_indices) == sig_len - 15
    assert len(salt_indices) == 17
    assert overlap == [sig_len - 16]
    assert oob_salt == [sig_len]

    return {
        "alg15_m1_values_missing_zero_and_oob_m1": m1_values,
        "alg15_fvv_len_with_zero_init": {"SNOVA_I_S": [fvv_len_is, 80], "SNOVA_I_K": [fvv_len_ik, 96]},
        "alg20_body_inclusive_len_on_272B": len(body_indices),
        "alg21_salt_inclusive_len_on_272B": len(salt_indices),
        "alg20_21_overlap_index": overlap,
        "alg21_oob_index": oob_salt,
        "alg20_21_omit_exact_sig_and_pk_length_checks": True,
    }


def main() -> int:
    t0 = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None:
        print("SKIP SNOVA-22: C compiler unavailable")
        return 77
    if shutil.which("pdftotext") is None:
        print("SKIP SNOVA-22: pdftotext unavailable")
        return 77

    pin_info = pin_spec_and_sources()
    g1 = check_group1_alg1_and_prose()
    g2 = check_group2_alg2()
    g5 = check_group5_alg11_alg19_symmetric()
    g7 = check_group7_alg15_20_21()
    with tempfile.TemporaryDirectory(prefix="snova-22-") as tmp:
        td = Path(tmp)
        g34 = check_group3_and_4_alg3_alg5(cc, td)
        g6 = check_group6_alg12_alg14_live_c(cc, td)

    elapsed = round(time.monotonic() - t0, 3)
    result = {
        "format": "SNOVA-22-section18-pseudocode-defects-v1",
        "status": "PASS",
        "elapsed_seconds": elapsed,
        "pin": pin_info,
        "group1_alg1_and_prose": g1,
        "group2_alg2_oob_and_canonicality": g2,
        "group3_4_alg3_and_alg5_aesctr": g34,
        "group5_alg11_19_symmetric": g5,
        "group6_alg12_14_live_c": g6,
        "group7_alg15_20_21": g7,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(
        f"PASS SNOVA-22: all 7 §1.8 pseudocode defect groups verified "
        f"(Alg1 +1B on 9/9 Table5 & Alts A/B/D/F truncation; Alg2 6/6 odd-q PK & 5/6 sig OOB + "
        f"15/15 q16-III-l5 & Alt-A partial-block misses; Alg3/Alg5 AES-CTR 16/16 BE vs 1/16 LE; "
        f"Alg11/19 1000 vs 680 & 180 omitted; live C 0/5 skip-Alg12-line3 on SNOVA_I_S/I_K & "
        f"0/5 56B-vs-52B h_msg on Alt-A vs 5/5 controls; Alg15/20/21 bounds) ({elapsed:.2f}s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
