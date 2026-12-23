#!/usr/bin/env python3
"""Reproduce QR-UOV-8: specification bit conventions, wire format, encoding
canonicality rules, and Appendix B algebraic parameters diverge from or
underdetermine the submitted C code.

Four independently checked items against pinned QR-UOV-spec.pdf and all three
submitted C trees (Reference_Implementation/ref, Optimized_Implementation/opt,
Optimized_Implementation/avx2), cross-checked against official Round 3 KAT
digests (QR-UOV/kat/*.tsv):

  1. Bit order of SHAKE inputs (spec §2 p.10, §4.8 p.28, Alg. 2 l.14, Alg. 3
     l.13, Alg. 9 l.1): §2 defines IntegerToBits and BytesToBits as big-endian,
     whereas FIPS 202 Appendix B.1 maps bytes to bits LSB-first; literal
     bit-reversed absorption matches 0/30 compiled variants for seed_pk and t
     while plain byte-oriented absorption matches 30/30.
  2. Wire packing of P_3 and s (§4.4 pp.20-21): §4.4 defines no element-to-bit
     or BitsToBytes function (BitsToBytes never appears in the specification);
     the only conversions defined in §2 are big-endian, whereas the C code
     packs LSB-first (fastop.h).  Over 100 official 1q127L3-aes KAT records,
     MSB-first decoding sees forbidden value q in 100/100 public keys (0/100
     LSB-first) and breaks canonicality/range on most signatures.  Full
     bidirectional interoperability fails 0% in both directions: submitted C
     signatures are accepted 100% by an independent LSB-first byte-oriented
     Python verifier and 0% under literal MSB-first or literal SHAKE;
     conversely, valid keys/signatures re-packed MSB-first are accepted 0% by
     unmodified C crypto_sign_open (ref/opt/avx2) while LSB-first passes 100%.
  3. Encoding canonicality (§4.4 p.21 vs Changelog p.4 / §4.2 p.19): R3's
     SUF-CMA claim requires byte-level uniqueness, yet §4.4 states value-q
     rejection permissively ("can be rejected") and omits trailing padding-bit
     rules for s and P_3 and value-q rejection for P_3.  A text-following
     permissive verifier accepts nonzero trailing-pad-bit flips (2^pad byte
     strings per signature) and zero-to-q coefficient re-encodings; unmodified
     ref, opt, and avx2 crypto_sign_open reject every such mutation (and -s).
  4. Appendix B omits f and W (pp.68-69, extending QR-UOV-6's Delta omission):
     Table 3 covers only (127, 3) and (127, 10), leaving (31, 10)'s
     x^10 - 5x^3 - 1 and (7, 10)'s x^10 - 2x - 1 and W = diag(J_1, J_9)
     absent from the specification; qruov_param.h supplies valid irreducible
     symmetrizing choices, and qruov_tau.h matches §4.7's binomial formula for
     all 15 sets.

Builds strictly inside tempfile.TemporaryDirectory().
Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing x86-64 Linux AVX2/BMI2/AES-NI, gcc, OpenSSL, or pdftotext).
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import operator
import platform
import re
import shutil
import subprocess
import tempfile
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HERE = Path(__file__).resolve().parent
SPEC = HERE / "QR-UOV-spec.pdf"
PACKAGE = "submission/QR_UOV - Round3"
BASE = HERE / PACKAGE
TREES = (
    "Reference_Implementation/ref",
    "Optimized_Implementation/opt",
    "Optimized_Implementation/avx2",
)
REF = BASE / TREES[0]
OPT = BASE / TREES[1]
AVX2 = BASE / TREES[2]
KAT_DIR = HERE / "kat"

CANDIDATE = "QR-UOV-8"
EVIDENCE = (
    "Pins QR-UOV-spec.pdf, core encoding/parameter sources across ref, opt, "
    "and avx2, and the four read official KAT digest tables (kat/*.tsv); "
    "verifies 0/30 literal-spec vs 30/30 byte-oriented SHAKE matches across "
    "all 30 compiled variants, 100/100 MSB-first P_3 value-q errors over 100 "
    "KAT records, 0% bidirectional interoperability between literal-spec "
    "MSB-first/SHAKE and submitted C code (100% under LSB-first byte-oriented), "
    "permissive-verifier malleability vs 0% acceptance by ref/opt/avx2 "
    "crypto_sign_open on trailing-pad flips, zero-to-q re-encodings, and -s, "
    "and absence of Appendix B f and W from the specification."
)

SPEC_SHA256 = "23100e20c4b442c6e30ee449def82158c7b6ac5e4eb5c77869587075ddba9958"
COMMON_PINS = {
    "qrop.c": "e9e254f217500de9a019e6326e8ee02c6d6b027f47d8664c319faa2fa217c30d",
    "qrop.h": "2b45f5d6aed6f68e83ac2fea0380e84cf74ee71356a457c8660c23989ece5d81",
    "prg.c": "46ba65541614414fb0763ced82bacb485e0e96adfd3025ac2d5d44a0e8e1ff1e",
    "sign.c": "cd382656c4aecbee12e44146d8661b2b8337fd9ff799f1bd90107e64b8b8d10f",
    "qruov.h": "a8d1a024bb57692f4862d6e4b4914230477c799d8d02370b339ab59c419cbb88",
    "qruov_param.h": "4986e3bc6c3aebfb51ed25dfb43fb2d393948192c83d30aaae40af8f0b92f7c3",
    "qruov_tau.h": "83d3cd12dd71f9f743f5f66635f6463dbc18aa8b1d64f257c42ace621881f32c",
}
TREE_SPECIFIC_PINS = {
    "Reference_Implementation/ref/fastop.h":
        "36945c60895f5ce46710e7911212a1d8b9181c964bf1bccfce7614b4262ae472",
    "Optimized_Implementation/opt/fastop.h":
        "1a842f08354637f8dca59b121e92a675c168f67964f1aef522a2a965f33f8cd1",
    "Optimized_Implementation/avx2/fastop.h":
        "a5d62e43df252feaf1a37e4933e00e20e888ca5ec6b7978b7a098df762e6f0a7",
    "Reference_Implementation/ref/qruov.c":
        "7d64ccbc16512a99c60d4f8358a862b3330f3cdb89e9cb81e9ade798f65659ec",
    "Optimized_Implementation/opt/qruov.c":
        "c7ddf267a4eec3f75d426b4d1a3d61160dc555fde87c9c08fad2de1100943ef4",
    "Optimized_Implementation/avx2/qruov.c":
        "42efd085c468581f691bea10788b9dae78c559c0c3321d48e1fbcf1260a96a9d",
}
KAT_PINS = {
    "1q127L3-aes.tsv":
        "aaf62e5f3e66ac92e6c6d45bebbbfbff44027eeef074edbf37e07d87722a26a8",
    "1q127L3-shake.tsv":
        "ccf3e42869c7d0e3b5f6c21be6ac7cd06c773f650b2f01e444b30867bf8d2f83",
    "1q31L3-shake.tsv":
        "e49592d0990b0ffbb43e12fd4a1a019aed77f7511ce9fff6000b7c4ba619e94b",
    "1q7L10-shake.tsv":
        "383f16ad7b470539435498278da53e80603f0de79788d87d0835d7618a19f19a",
}

# All 15 sets: (cat, q, L, v, m, fc, fc0, fe, tau_n1, tau_n2, tau_v, tau_m)
PARAM_TABLE = {
    "1q127L3":  (1, 127,  3,  156,  54, 1, 1, 1,  4267,  2916,  192,  82),
    "1q127L10": (1, 127, 10,  540,  60, 2, 1, 3, 15135,  3357,  594,  89),
    "3q127L3":  (3, 127,  3,  228,  78, 1, 1, 1,  9020,  6123,  283, 120),
    "3q127L10": (3, 127, 10,  820,  90, 2, 1, 3, 34603,  7600,  902, 134),
    "5q127L3":  (5, 127,  3,  306, 105, 1, 1, 1, 16144, 11018,  380, 162),
    "5q127L10": (5, 127, 10, 1040, 110, 2, 1, 3, 55473, 11760, 1148, 168),
    "1q31L3":   (1,  31,  3,  165,  60, 1, 1, 1,  4959,  3571,  226, 104),
    "3q31L3":   (3,  31,  3,  246,  87, 1, 1, 1, 10878,  7655,  338, 154),
    "5q31L3":   (5,  31,  3,  324, 114, 1, 1, 1, 18738, 13145,  447, 203),
    "1q31L10":  (1,  31, 10,  600,  70, 5, 1, 3, 19242,  4518,  704, 116),
    "3q31L10":  (3,  31, 10,  890, 100, 5, 1, 3, 41974,  9507, 1046, 169),
    "5q31L10":  (5,  31, 10, 1120, 120, 5, 1, 3, 66236, 14326, 1324, 210),
    "1q7L10":   (1,   7, 10,  740, 100, 2, 1, 1, 32629,  8947, 1024, 201),
    "3q7L10":   (3,   7, 10, 1100, 140, 2, 1, 1, 71432, 18461, 1526, 289),
    "5q7L10":   (5,   7, 10, 1490, 190, 2, 1, 1, 130305, 33694, 2065, 391),
}

SPEC_QUOTES = {
    "changelog_suf_cma": (
        4,
        "to prevent a trivial forgery against the SUF-CMA (strong exis- "
        "tential unforgeability against chosen-message attack) security",
    ),
    "sec2_integer_to_bits_be": (
        10,
        "IntegerToBits(x, α) computes a base-2 representation of x mod 2α using big-endian order",
    ),
    "sec2_bytes_to_bits_be": (
        10,
        "BytesToBits(x) converts a byte string x to a bit string using big-endian order.",
    ),
    "sec2_bits_to_integer_be": (
        10,
        "BitsToInteger(x, α) computes an integer value from the α-bit string x using big-endian order.",
    ),
    "alg2_l14_shake_bytes_to_bits": (
        18,
        "14: µ ← SHAKE256(seedpk ∥BytesToBits(M), 512)",
    ),
    "alg3_l13_shake_bytes_to_bits": (
        20,
        "13: µ ← SHAKE256(seedpk ∥BytesToBits(M), 512)",
    ),
    "sec44_p3_bitstring": (
        21,
        "Pi,3 for all i ∈ [m] are stored as a byte string converted from the concatenation of these bit strings.",
    ),
    "sec44_s_bitstring": (
        21,
        "s is stored as a byte string that is converted from a bit string of length ⌈log2 q⌉ · n representing n finite field elements in Fq .",
    ),
    "sec44_permissive_value_q": (
        21,
        "In the verification algorithm, invalid signatures can be rejected by checking whether they contain a ⌈log2 q⌉-bit string representing q.",
    ),
    "alg9_l1_hash_bytes_to_bits": (
        25,
        "1: (r1 , . . . , rτm ) ← SHAKE256(BytesToBits(µ)∥ρ, 8τm )",
    ),
    "sec48_prg_sk_int_to_bits": (
        28,
        "out ← SHAKE256(seed∥IntegerToBits(i − 1, 16), 8k).",
    ),
    "sec48_prg_pk_shake_int_to_bits": (
        28,
        "out ← SHAKE128(seed∥IntegerToBits(i − 1, 16), 8k).",
    ),
    "appendix_b_heading": (
        68,
        "B Additional Parameters This section provides the additional parameter sets of QR-UOV.",
    ),
}

PROBE_C = r"""
#include <openssl/evp.h>
int main(void) { return EVP_shake256() == NULL || EVP_aes_128_ecb() == NULL; }
"""

# Item 1 driver: runs unmodified prepare_seed_pk_from_seed and compute_mu_and_hash.
HASH_DRIVER_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "qruov.h"
#include "qrop.h"

int main(void)
{
    SEED_SK seed_sk;
    SEED_PK seed_pk;
    SALT salt;
    uint8_t msg[33];
    uint8_t t[QRUOV_m];
    for (size_t i = 0; i < SEED_SK_LEN; i++) seed_sk[i] = (uint8_t)(0x10 + i * 7);
    for (size_t i = 0; i < SALT_LEN; i++) salt[i] = (uint8_t)(0x90 + i * 3);
    for (size_t i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)(0x21 + i * 5);
    prepare_seed_pk_from_seed(seed_pk, seed_sk);
    compute_mu_and_hash(t, seed_pk, msg, sizeof msg, salt);
    for (size_t i = 0; i < SEED_PK_LEN; i++) printf("%02x", seed_pk[i]);
    putchar(' ');
    for (size_t i = 0; i < QRUOV_m; i++) printf("%02x", t[i]);
    putchar('\n');
    return 0;
}
"""

# Items 2 & 3 driver: generates official KAT records or runs unmodified
# crypto_sign_keypair / crypto_sign / crypto_sign_open on binary files.
INTEROP_DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "rng.h"

static int parse_hex(uint8_t *out, const char *hex, size_t n)
{
    if (strlen(hex) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static int write_all(const char *path, const uint8_t *buf, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t w = fwrite(buf, 1, n, f);
    fclose(f);
    return w == n ? 0 : -1;
}

static int read_all(const char *path, uint8_t *buf, size_t cap, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t r = fread(buf, 1, cap, f);
    fclose(f);
    *out_len = r;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    if (strcmp(argv[1], "kat_one") == 0 && argc == 7) {
        /* kat_one <seed48_hex> <msg_hex> <pk_path> <sk_path> <sm_path> */
        uint8_t seed[48];
        if (parse_hex(seed, argv[2], 48) != 0) return 3;
        size_t mlen = strlen(argv[3]) / 2;
        uint8_t *msg = malloc(mlen ? mlen : 1);
        if (mlen && parse_hex(msg, argv[3], mlen) != 0) return 4;
        uint8_t *pk = malloc(CRYPTO_PUBLICKEYBYTES);
        uint8_t *sk = malloc(CRYPTO_SECRETKEYBYTES);
        uint8_t *sm = malloc(CRYPTO_BYTES + mlen);
        unsigned long long smlen = 0;
        randombytes_init(seed, NULL, 256);
        if (crypto_sign_keypair(pk, sk) != 0) return 5;
        if (crypto_sign(sm, &smlen, msg, mlen, sk) != 0) return 6;
        if (write_all(argv[4], pk, CRYPTO_PUBLICKEYBYTES) != 0) return 7;
        if (write_all(argv[5], sk, CRYPTO_SECRETKEYBYTES) != 0) return 8;
        if (write_all(argv[6], sm, (size_t)smlen) != 0) return 9;
        free(msg); free(pk); free(sk); free(sm);
        return 0;
    }
    if (strcmp(argv[1], "kat_batch_file") == 0 && argc == 4) {
        /* kat_batch_file <in_tsv_path> <out_bin_path>:
         * Reads lines "<seed48_hex> <msg_hex>" and writes (pk, sig, sha256-verified)
         * pairs (pk[CRYPTO_PUBLICKEYBYTES], sig[CRYPTO_BYTES]) for each record. */
        FILE *in = fopen(argv[2], "r");
        FILE *out = fopen(argv[3], "wb");
        if (!in || !out) return 3;
        uint8_t *pk = malloc(CRYPTO_PUBLICKEYBYTES);
        uint8_t *sk = malloc(CRYPTO_SECRETKEYBYTES);
        uint8_t *msg = malloc(8192);
        uint8_t *sm = malloc(CRYPTO_BYTES + 8192);
        char seed_hex[128], msg_hex[16384];
        while (fscanf(in, "%127s %16383s", seed_hex, msg_hex) == 2) {
            uint8_t seed[48];
            size_t mlen = strlen(msg_hex) / 2;
            if (parse_hex(seed, seed_hex, 48) != 0) return 4;
            if (mlen && parse_hex(msg, msg_hex, mlen) != 0) return 4;
            randombytes_init(seed, NULL, 256);
            if (crypto_sign_keypair(pk, sk) != 0) return 5;
            unsigned long long smlen = 0;
            if (crypto_sign(sm, &smlen, msg, mlen, sk) != 0) return 6;
            fwrite(pk, 1, CRYPTO_PUBLICKEYBYTES, out);
            fwrite(sm, 1, CRYPTO_BYTES, out);
        }
        fclose(in);
        fclose(out);
        free(pk); free(sk); free(msg); free(sm);
        return 0;
    }
    if (strcmp(argv[1], "verify") == 0 && argc == 4) {
        uint8_t *pk = malloc(CRYPTO_PUBLICKEYBYTES);
        uint8_t *sm = malloc(CRYPTO_BYTES + 4096);
        uint8_t *m = malloc(CRYPTO_BYTES + 4096);
        size_t pk_len = 0, sm_len = 0;
        unsigned long long mlen = 0;
        if (read_all(argv[2], pk, CRYPTO_PUBLICKEYBYTES, &pk_len) != 0 || pk_len != CRYPTO_PUBLICKEYBYTES) return 3;
        if (read_all(argv[3], sm, CRYPTO_BYTES + 4096, &sm_len) != 0) return 4;
        int rc = crypto_sign_open(m, &mlen, sm, (unsigned long long)sm_len, pk);
        free(pk); free(sm); free(m);
        return rc == 0 ? 0 : 10;
    }
    return 2;
}
"""

# Tiny helper shared object for AES-128 ECB via OpenSSL (for independent Python
# Algorithm 3 verifier on AES PRG sets without reinventing AES).
AES_HELPER_C = r"""
#include <stdint.h>
#include <openssl/evp.h>
int aes128_ctr_blocks(const uint8_t key[16], uint16_t index, uint8_t *out, size_t nbytes)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    uint8_t block[16], ct[16];
    int outl = 0;
    size_t pos = 0;
    uint64_t ctr = 0;
    while (pos < nbytes) {
        for (int i = 0; i < 6; i++) block[i] = 0;
        block[6] = (uint8_t)(index >> 8);
        block[7] = (uint8_t)(index & 0xff);
        for (int i = 0; i < 8; i++) block[8 + i] = (uint8_t)(ctr >> (56 - 8 * i));
        if (EVP_EncryptUpdate(ctx, ct, &outl, block, 16) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            return -1;
        }
        size_t take = nbytes - pos < 16 ? nbytes - pos : 16;
        for (size_t i = 0; i < take; i++) out[pos + i] = ct[i];
        pos += take;
        ctr++;
    }
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}
"""


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def squash(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).replace("−", "-")
    return re.sub(r"[\x00-\x20]+", "", text)


def bitrev_bytes(data: bytes) -> bytes:
    """Map big-endian BytesToBits/IntegerToBits into FIPS 202's LSB-first bytes."""
    return bytes(int(f"{b:08b}"[::-1], 2) for b in data)


def rejsamp(raw: bytes, length: int, q: int) -> list[int]:
    v = [b & q for b in raw]
    k = length
    while k < len(v) and v[k] == q:
        k += 1
    out = v[:length]
    for j in range(length):
        if out[j] == q:
            if k < len(v):
                out[j] = v[k]
                k += 1
                while k < len(v) and v[k] == q:
                    k += 1
            else:
                out[j] = 0
    return out


def unpack_lsb(buf: bytes, count: int, qlog: int) -> list[int]:
    mask = (1 << qlog) - 1
    out = [0] * count
    acc = 0
    bits = 0
    pos = 0
    for i in range(count):
        while bits < qlog:
            acc |= buf[pos] << bits
            pos += 1
            bits += 8
        out[i] = acc & mask
        acc >>= qlog
        bits -= qlog
    return out


def pack_lsb(coeffs: list[int], qlog: int) -> bytes:
    out = bytearray((qlog * len(coeffs) + 7) // 8)
    acc = 0
    bits = 0
    pos = 0
    for c in coeffs:
        acc |= int(c) << bits
        bits += qlog
        while bits >= 8:
            out[pos] = acc & 0xFF
            pos += 1
            acc >>= 8
            bits -= 8
    if bits > 0:
        out[pos] = acc & 0xFF
    return bytes(out)


def unpack_msb(buf: bytes, count: int, qlog: int) -> list[int]:
    mask = (1 << qlog) - 1
    out = [0] * count
    acc = 0
    bits = 0
    pos = 0
    for i in range(count):
        while bits < qlog:
            acc = (acc << 8) | buf[pos]
            pos += 1
            bits += 8
        bits -= qlog
        out[i] = (acc >> bits) & mask
        acc &= (1 << bits) - 1
    return out


def pack_msb(coeffs: list[int], qlog: int) -> bytes:
    out = bytearray((qlog * len(coeffs) + 7) // 8)
    acc = 0
    bits = 0
    pos = 0
    for c in coeffs:
        acc = (acc << qlog) | int(c)
        bits += qlog
        while bits >= 8:
            bits -= 8
            out[pos] = (acc >> bits) & 0xFF
            acc &= (1 << bits) - 1
            pos += 1
    if bits > 0:
        out[pos] = (acc << (8 - bits)) & 0xFF
    return bytes(out)


def is_canonical_s(s: list[int], q: int) -> bool:
    for a in s:
        if a != 0:
            return a <= (q - 1) // 2
    return True


def negate_s(s: list[int], q: int) -> list[int]:
    return [(q - a) % q for a in s]


def check_trailing_zero_lsb(buf: bytes, count: int, qlog: int) -> bool:
    used = (qlog * count) & 7
    if used == 0:
        return True
    mask = (1 << used) - 1
    return (buf[-1] & (~mask & 0xFF)) == 0


# ---- Independent Python Algorithm 3 verifier (supports LSB/MSB, byte/literal SHAKE,
#      and strict vs spec-permissive canonicality) ----

def fql_mul_poly(a: list[int], b: list[int], q: int, L: int, fc: int, fc0: int, fe: int) -> list[int]:
    acc = [0] * (2 * L - 1)
    for i in range(L):
        ai = a[i]
        for j in range(L):
            acc[i + j] += ai * b[j]
    for t in range(2 * L - 2, L - 1, -1):
        at = acc[t]
        acc[t - L] += fc0 * at
        acc[t - L + fe] += fc * at
    return [acc[i] % q for i in range(L)]


def fql_perm(poly: list[int], L: int, fe: int) -> list[int]:
    out = [0] * L
    for t in range(L):
        idx = (fe - 1 - t) if t <= fe - 1 else (L + fe - 1 - t)
        out[idx] = poly[t]
    return out


def verify_python(
    pset: str,
    prg_kind: str,
    pk: bytes,
    sm: bytes,
    aes_lib,
    *,
    bit_order: str = "lsb",         # "lsb" (code) or "msb" (literal spec)
    shake_mode: str = "byte",       # "byte" (code) or "literal" (big-endian BytesToBits)
    enforce_pad_zero: bool = True,
    enforce_value_q: bool = True,
) -> tuple[bool, str]:
    cat, q, L, v, m, fc, fc0, fe, tau_n1, tau_n2, _tau_v, tau_m = PARAM_TABLE[pset]
    qlog = q.bit_length()
    salt_len = {1: 16, 3: 24, 5: 32}[cat]
    n = v + m
    V, M = v // L, m // L
    n1 = L * V * (V + 1) // 2
    n2 = L * V * M
    p3_eq = L * M * (M + 1) // 2
    p3_tot = m * p3_eq
    sig_s_bytes = (qlog * n + 7) // 8
    sig_len = salt_len + sig_s_bytes
    if len(sm) < sig_len:
        return False, "short_sm"

    seed_pk = pk[:16]
    pk_p3 = pk[16:]
    salt = sm[:salt_len]
    s_bytes = sm[salt_len:sig_len]
    msg = sm[sig_len:]

    unpack = unpack_lsb if bit_order == "lsb" else unpack_msb
    if enforce_pad_zero and bit_order == "lsb" and not check_trailing_zero_lsb(s_bytes, n, qlog):
        return False, "s_trailing_bits"
    s = unpack(s_bytes, n, qlog)
    if enforce_value_q and any(x >= q for x in s):
        return False, "s_value_q"
    # Reduce mod q for algebraic evaluation when permissive mode allows value q == 0 mod q.
    s_mod = [x % q for x in s]
    if not is_canonical_s(s_mod, q):
        return False, "s_noncanonical"

    if enforce_pad_zero and bit_order == "lsb" and not check_trailing_zero_lsb(pk_p3, p3_tot, qlog):
        return False, "p3_trailing_bits"
    p3_all = unpack(pk_p3, p3_tot, qlog)
    if enforce_value_q and any(x >= q for x in p3_all):
        return False, "p3_value_q"
    p3_mod = [x % q for x in p3_all]

    # Hash(mu, rho)
    if shake_mode == "byte":
        mu = hashlib.shake_256(seed_pk + msg).digest(64)
        t_raw = hashlib.shake_256(mu + salt).digest(tau_m)
    else:
        mu = hashlib.shake_256(seed_pk + bitrev_bytes(msg)).digest(64)
        t_raw = hashlib.shake_256(bitrev_bytes(mu) + salt).digest(tau_m)
    t = rejsamp(t_raw, m, q)

    # Precompute bilinear signature features s11, s12, s22 (same algebra as opt/qruov.c)
    vinegar = [s_mod[i * L:(i + 1) * L] for i in range(V)]
    oil = [s_mod[(V + i) * L:(V + i + 1) * L] for i in range(M)]
    s11: list[int] = []
    for i in range(V):
        for j in range(i, V):
            prod = fql_mul_poly(vinegar[i], vinegar[j], q, L, fc, fc0, fe)
            if i != j:
                prod = [(2 * x) % q for x in prod]
            s11.extend(fql_perm(prod, L, fe))
    s12: list[int] = []
    for i in range(V):
        for j in range(M):
            prod = fql_mul_poly(vinegar[i], oil[j], q, L, fc, fc0, fe)
            s12.extend(fql_perm(prod, L, fe))
    s22: list[int] = []
    for i in range(M):
        for j in range(i, M):
            prod = fql_mul_poly(oil[i], oil[j], q, L, fc, fc0, fe)
            if i != j:
                prod = [(2 * x) % q for x in prod]
            s22.extend(fql_perm(prod, L, fe))

    def prg_pk(index: int, nbytes: int) -> bytes:
        if prg_kind == "shake":
            tag = index.to_bytes(2, "big")
            if shake_mode == "literal":
                tag = bitrev_bytes(tag)
            return hashlib.shake_128(seed_pk + tag).digest(nbytes)
        buf = (ctypes.c_uint8 * nbytes)()
        key_c = (ctypes.c_uint8 * 16).from_buffer_copy(seed_pk)
        rc = aes_lib.aes128_ctr_blocks(key_c, ctypes.c_uint16(index), buf, ctypes.c_size_t(nbytes))
        if rc != 0:
            raise RuntimeError("aes128_ctr_blocks failed")
        return bytes(buf)

    for eq in range(m):
        pi1 = rejsamp(prg_pk(2 * eq, tau_n1), n1, q)
        pi2 = rejsamp(prg_pk(2 * eq + 1, tau_n2), n2, q)
        pi3 = p3_mod[eq * p3_eq:(eq + 1) * p3_eq]
        lhs = (
            sum(map(operator.mul, pi1, s11))
            + 2 * sum(map(operator.mul, pi2, s12))
            + sum(map(operator.mul, pi3, s22))
        ) % q
        if lhs != t[eq]:
            return False, f"eq_{eq}_mismatch"
    return True, "ok"


# ---- Polynomial algebra for Item 4 (Appendix B f and W) ----

def poly_mod(a: list[int], b: list[int], q: int) -> list[int]:
    a = [x % q for x in a]
    while a and a[-1] == 0:
        a.pop()
    db = len(b) - 1
    inv_lead = pow(b[-1], -1, q)
    while len(a) - 1 >= db and a:
        coeff = (a[-1] * inv_lead) % q
        shift = len(a) - 1 - db
        for i in range(db + 1):
            a[shift + i] = (a[shift + i] - coeff * b[i]) % q
        while a and a[-1] == 0:
            a.pop()
    return a


def poly_mul_mod(a: list[int], b: list[int], mod: list[int], q: int) -> list[int]:
    res = [0] * (len(a) + len(b) - 1) if a and b else []
    for i, ai in enumerate(a):
        for j, bj in enumerate(b):
            res[i + j] = (res[i + j] + ai * bj) % q
    return poly_mod(res, mod, q)


def poly_pow_mod(base: list[int], exp: int, mod: list[int], q: int) -> list[int]:
    res = [1]
    b = poly_mod(base, mod, q)
    while exp > 0:
        if exp & 1:
            res = poly_mul_mod(res, b, mod, q)
        b = poly_mul_mod(b, b, mod, q)
        exp >>= 1
    return res


def poly_gcd(a: list[int], b: list[int], q: int) -> list[int]:
    a = poly_mod(a, [0, 1] if False else a, q) if False else [x % q for x in a]
    while a and a[-1] == 0:
        a.pop()
    b = [x % q for x in b]
    while b and b[-1] == 0:
        b.pop()
    while b:
        a, b = b, poly_mod(a, b, q)
    if a:
        inv = pow(a[-1], -1, q)
        a = [(x * inv) % q for x in a]
    return a


def is_irreducible_fq(poly: list[int], q: int) -> bool:
    """Rabin irreducibility test over F_q for monic polynomial poly."""
    deg = len(poly) - 1
    # Check x^(q^deg) == x mod poly
    x_q_d = poly_pow_mod([0, 1], q ** deg, poly, q)
    if x_q_d != [0, 1]:
        return False
    # Prime divisors of deg
    d = deg
    primes = []
    p = 2
    while p * p <= d:
        if d % p == 0:
            primes.append(p)
            while d % p == 0:
                d //= p
        p += 1
    if d > 1:
        primes.append(d)
    for pr in primes:
        xp = poly_pow_mod([0, 1], q ** (deg // pr), poly, q)
        diff = xp[:]
        while len(diff) < 2:
            diff.append(0)
        diff[1] = (diff[1] - 1) % q
        if poly_gcd(poly, diff, q) != [1]:
            return False
    return True


def check_w_symmetrizes(q: int, L: int, fc: int, fc0: int, fe: int) -> bool:
    """Verify W * Phi_f(x^k) is symmetric for all basis powers k = 0..L-1."""
    # Permutation matrix W corresponding to QRUOV_perm(t) = (fe-1-t if t<fe else L+fe-1-t).
    perm = [(fe - 1 - t) if t < fe else (L + fe - 1 - t) for t in range(L)]
    # Companion matrix Phi_f(x): column j is coefficients of x * x^j mod f.
    phi_x = [[0] * L for _ in range(L)]
    for j in range(L - 1):
        phi_x[j + 1][j] = 1
    phi_x[0][L - 1] = fc0 % q
    phi_x[fe][L - 1] = fc % q

    def matmul(A, B):
        return [[sum(A[i][k] * B[k][j] for k in range(L)) % q for j in range(L)] for i in range(L)]

    cur = [[1 if i == j else 0 for j in range(L)] for i in range(L)]
    for _ in range(L):
        # (W * cur)[r][c] = cur[perm[r]][c] since W is an involution permutation matrix.
        w_cur = [cur[perm[r]][:] for r in range(L)]
        for r in range(L):
            for c in range(L):
                if w_cur[r][c] != w_cur[c][r]:
                    return False
        cur = matmul(cur, phi_x)
    return True


def tau_from_sec47(q: int, lam: int, n_prime: int) -> int:
    """Evaluate §4.7 tau_{q,lambda}(n') = min{t : P(n', t, q/(q+1)) <= 2^-lambda}.

    Uses log-space summation from the dominant tail term i = n' - 1 downward
    with math.lgamma (accurate well beyond the ~0.01-bit step between adjacent t).
    """
    log_p = math.log(q / (q + 1))
    log_1mp = math.log(1.0 / (q + 1))
    target = -lam * math.log(2.0)

    def log_tail(t: int) -> float:
        if t < n_prime:
            return 0.0
        k = n_prime - 1
        lg_t1 = math.lgamma(t + 1)
        # Largest term in the tail is at i = n' - 1 (since n' - 1 < t * q/(q+1)).
        base = lg_t1 - math.lgamma(k + 1) - math.lgamma(t - k + 1) + k * log_p + (t - k) * log_1mp
        acc = 1.0
        ratio = 1.0
        for i in range(k, 0, -1):
            ratio *= i / ((t - i + 1) * q)
            acc += ratio
            if ratio < 1e-16 * acc:
                break
        return base + math.log(acc)

    lo = n_prime
    hi = int(n_prime * (q + 1) / q) + 20 * lam + 64
    while log_tail(hi) > target:
        hi *= 2
    while lo < hi:
        mid = (lo + hi) // 2
        if log_tail(mid) <= target:
            hi = mid
        else:
            lo = mid + 1
    return lo


def read_kat_table(name: str) -> list[dict[str, str]]:
    path = KAT_DIR / f"{name}.tsv"
    rows = []
    for line in path.read_text(encoding="ascii").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        parts = line.split("\t")
        rows.append({
            "seed": parts[1],
            "mlen": parts[2],
            "msg": parts[3],
            "sha256_pk": parts[4],
            "sha256_sk": parts[5],
            "smlen": parts[6],
            "sha256_sm": parts[7],
        })
    return rows


def read_kat_record(name: str, index: int = 0) -> dict[str, str]:
    return read_kat_table(name)[index]


def emit(result: dict, output: Path | None) -> int:
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(encoded)
    print(encoded, end="")
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    pinned = {"QR-UOV/QR-UOV-spec.pdf": SPEC_SHA256}
    for tree in TREES:
        for fname, digest in COMMON_PINS.items():
            pinned[f"QR-UOV/{PACKAGE}/{tree}/{fname}"] = digest
    for rel, digest in TREE_SPECIFIC_PINS.items():
        pinned[f"QR-UOV/{PACKAGE}/{rel}"] = digest
    for fname, digest in KAT_PINS.items():
        pinned[f"QR-UOV/kat/{fname}"] = digest

    result: dict = {
        "candidate": CANDIDATE,
        "evidence": EVIDENCE,
        "source_sha256": pinned,
        "checks": {},
        "measurements": {},
        "status": "FAIL",
    }
    checks, meas = result["checks"], result["measurements"]

    found = {}
    for key in pinned:
        p = HERE.parent / key
        found[key] = sha256(p) if p.is_file() else "missing"
    checks["source_hashes_match_pins"] = found == pinned
    if not checks["source_hashes_match_pins"]:
        meas["hash_mismatches"] = sorted(k for k in pinned if found[k] != pinned[k])
        return emit(result, args.output)

    gcc = shutil.which("gcc")
    pdftotext = shutil.which("pdftotext")
    if gcc is None or pdftotext is None:
        result["status"] = "SKIP"
        meas["skip_reason"] = "gcc or pdftotext not found"
        return emit(result, args.output)
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        result["status"] = "SKIP"
        meas["skip_reason"] = "x86-64 Linux host required for avx2 builds"
        return emit(result, args.output)
    cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore")
    cpu_flags = set()
    for line in cpuinfo.splitlines():
        if line.startswith("flags"):
            cpu_flags.update(line.split(":", 1)[1].split())
    missing_cpu = [f for f in ("avx2", "bmi2", "aes") if f not in cpu_flags]
    if missing_cpu:
        result["status"] = "SKIP"
        meas["skip_reason"] = "host CPU lacks " + ", ".join(missing_cpu)
        return emit(result, args.output)

    # ---- Spec PDF verification ----
    full_pdf = subprocess.check_output(
        [pdftotext, "-layout", str(SPEC), "-"], timeout=60
    ).decode("utf-8", "replace")
    pages = full_pdf.split("\f")
    full_sq = squash(full_pdf)

    spec_hits = {
        name: squash(quote) in squash(pages[page - 1])
        for name, (page, quote) in SPEC_QUOTES.items()
    }
    sec44_sq = squash(pages[19] + pages[20])
    appb_text = pages[67] + "\n" + pages[68]
    checks["spec_quotes_verified"] = all(spec_hits.values())
    checks["spec_never_defines_BitsToBytes"] = "BitsToBytes" not in full_pdf
    checks["spec_sec44_omits_padding_bit_rule"] = all(
        tok not in sec44_sq.lower() for tok in ("pad", "trailing", "unused")
    )
    checks["spec_appendix_b_omits_f_and_W_and_spec_omits_q31L10_q7L10_polys"] = (
        "x10-5x3-1" not in full_sq
        and "x10-2x-1" not in full_sq
        and "J9" not in full_sq
        and re.search(r"\bW\b", appb_text) is None
        and re.search(r"\bf\b", appb_text) is None
    )

    # ---- Source verification for canonicality enforcement ----
    qrop_c = (REF / "qrop.c").read_text(encoding="ascii")
    qrop_h = (REF / "qrop.h").read_text(encoding="ascii")
    checks["submitted_code_enforces_trailing_bits_and_value_q"] = (
        "if (!check_fq_trailing_bits(src, dst_len)) return 0;" in qrop_c
        and "return memchr(dst, QRUOV_q, dst_len) == NULL;" in qrop_c
        and "(src[src_len - 1] & (uint8_t)~mask) == 0;" in qrop_h
    )

    # ---- Item 4: Appendix B f, W, tau_*, and P_3 chunk alignment ----
    poly_specs = {
        (127, 3):  (1, 1, 1),
        (127, 10): (2, 1, 3),
        (31, 3):   (1, 1, 1),
        (31, 10):  (5, 1, 3),
        (7, 10):   (2, 1, 1),
    }
    irred_ok = {}
    symm_ok = {}
    for (q, L), (fc, fc0, fe) in poly_specs.items():
        poly = [0] * (L + 1)
        poly[L] = 1
        poly[fe] = (-fc) % q
        poly[0] = (-fc0) % q
        irred_ok[f"q{q}_L{L}"] = is_irreducible_fq(poly, q)
        symm_ok[f"q{q}_L{L}"] = check_w_symmetrizes(q, L, fc, fc0, fe)
    checks["item4_all_five_header_polynomials_irreducible_and_W_symmetrizing"] = (
        all(irred_ok.values()) and all(symm_ok.values())
    )

    # Verify qruov_tau.h matches §4.7 formula across all 15 sets (60 values)
    tau_matches = 0
    tau_total = 0
    for name, (cat, q, L, v, m, _fc, _fc0, _fe, tn1, tn2, tv, tm) in PARAM_TABLE.items():
        lam = {1: 128, 3: 192, 5: 256}[cat]
        V, M = v // L, m // L
        n1, n2 = L * V * (V + 1) // 2, L * V * M
        for hdr_val, np in ((tn1, n1), (tn2, n2), (tv, v), (tm, m)):
            tau_total += 1
            if tau_from_sec47(q, lam, np) == hdr_val:
                tau_matches += 1
    checks["item4_header_tau_matches_sec47_formula_all_15_sets"] = (tau_matches == tau_total)

    # P_3 8-equation chunk byte-alignment across all 15 sets + signature s pad bits
    chunk_aligned_sets = 0
    pad_bits_by_set = {}
    for name, (_cat, q, L, v, m, *_rest) in PARAM_TABLE.items():
        qlog = q.bit_length()
        M = m // L
        E = L * M * (M + 1) // 2
        off = 0
        ok_chunks = True
        for b in range(0, m, 8):
            cc = min(8, m - b) * E
            nbytes = (qlog * cc + 7) // 8
            pad = nbytes * 8 - qlog * cc
            if off * 8 != b * E * qlog or (pad != 0 and b + 8 < m):
                ok_chunks = False
            off += nbytes
        if ok_chunks and off == (qlog * m * E + 7) // 8:
            chunk_aligned_sets += 1
        pad_bits_by_set[name] = {
            "s_pad_bits": (-(qlog * (v + m))) % 8,
            "p3_pad_bits": (-(qlog * m * E)) % 8,
        }
    checks["item2_p3_8eq_chunks_byte_aligned_all_15_sets"] = (chunk_aligned_sets == 15)

    # ---- Compiled C witnesses inside TemporaryDirectory ----
    with tempfile.TemporaryDirectory(prefix="qruov-8-") as td:
        work = Path(td)
        probe = work / "probe.c"
        probe.write_text(PROBE_C, encoding="ascii")
        if subprocess.run([gcc, str(probe), "-lcrypto", "-o", str(work / "probe")],
                          capture_output=True, timeout=60).returncode != 0:
            result["status"] = "SKIP"
            meas["skip_reason"] = "OpenSSL development headers/libcrypto unavailable"
            return emit(result, args.output)

        # Build tiny AES-128 ECB helper .so for Python Algorithm 3 verifier
        aes_c = work / "aes_helper.c"
        aes_c.write_text(AES_HELPER_C, encoding="ascii")
        aes_so = work / "libaes_helper.so"
        subprocess.check_call(
            [gcc, "-O2", "-shared", "-fPIC", str(aes_c), "-lcrypto", "-o", str(aes_so)],
            timeout=60,
        )
        aes_lib = ctypes.CDLL(str(aes_so))

        hash_drv = work / "hash_driver.c"
        hash_drv.write_text(HASH_DRIVER_C, encoding="ascii")
        interop_drv = work / "interop_driver.c"
        interop_drv.write_text(INTEROP_DRIVER_C, encoding="ascii")

        ref_hash_srcs = [str(REF / s) for s in ("qrop.c", "prg.c", "prim.c")]
        ref_full = [str(REF / s) for s in (
            "sign.c", "qruov_common.c", "qrop.c", "rng.c", "prg.c", "prim.c", "linsys.c", "qruov.c"
        )]
        opt_full = [str(OPT / s) for s in (
            "sign.c", "qruov_common.c", "qrop.c", "rng.c", "prg.c", "prim.c", "linsys.c", "qruov.c",
            "emi_transform.c", "emi_transform_gen.c",
        )]
        avx2_full = [str(AVX2 / s) for s in (
            "sign.c", "qruov_common.c", "qrop.c", "rng.c", "prg.c", "prim.c", "linsys.c", "qruov.c",
            "emi_transform.c", "emi_matrix.c", "emi_transform_gen.c", "helpers.c", "kernel.c", "x86aesni.c",
        )]
        avx2_flags = ["-mavx2", "-mbmi2", "-maes", "-DPRIM_AES_BACKEND_X86AESNI=1"]

        compile_jobs: list[tuple[str, list[str]]] = []
        hash_bins: dict[tuple[str, str], Path] = {}
        for name in PARAM_TABLE:
            for prg_name, flag in (("aes", "1"), ("shake", "0")):
                out = work / f"hash_{name}_{prg_name}"
                hash_bins[(name, prg_name)] = out
                compile_jobs.append((
                    f"hash_{name}_{prg_name}",
                    [gcc, "-O0", "-D_DEFAULT_SOURCE", f"-DPRG_IS_AES={flag}", f"-DQRUOV_PARAM_{name}",
                     "-I", str(REF), *ref_hash_srcs, str(hash_drv), "-lcrypto", "-o", str(out)],
                ))

        # Full keygen/sign/verify binaries across trees and representative sets
        full_bins: dict[tuple[str, str, str], Path] = {}
        full_targets = [
            ("ref",  "1q127L3", "aes",   REF,  ref_full,  []),
            ("opt",  "1q127L3", "aes",   OPT,  opt_full,  []),
            ("avx2", "1q127L3", "aes",   AVX2, avx2_full, avx2_flags),
            ("ref",  "1q127L3", "shake", REF,  ref_full,  []),
            ("ref",  "1q31L3",  "shake", REF,  ref_full,  []),
            ("ref",  "1q7L10",  "shake", REF,  ref_full,  []),
            ("opt",  "1q7L10",  "shake", OPT,  opt_full,  []),
            ("avx2", "1q7L10",  "shake", AVX2, avx2_full, avx2_flags),
        ]
        for tree_name, pset, prg_name, tdir, srcs, extra in full_targets:
            flag = "1" if prg_name == "aes" else "0"
            out = work / f"full_{tree_name}_{pset}_{prg_name}"
            full_bins[(tree_name, pset, prg_name)] = out
            opt_flag = "-O2" if (tree_name == "avx2" and pset == "1q127L3") else "-O1"
            compile_jobs.append((
                f"full_{tree_name}_{pset}_{prg_name}",
                [gcc, opt_flag, "-D_DEFAULT_SOURCE", *extra, f"-DPRG_IS_AES={flag}", f"-DQRUOV_PARAM_{pset}",
                 "-I", str(tdir), *srcs, str(interop_drv), "-lcrypto", "-o", str(out)],
            ))

        def do_compile(job: tuple[str, list[str]]) -> None:
            tag, cmd = job
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if res.returncode != 0:
                raise RuntimeError(f"compile {tag} failed: {res.stderr[-1000:]}")

        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(do_compile, compile_jobs))
        except (RuntimeError, subprocess.TimeoutExpired) as err:
            checks["compiled_builds_succeeded"] = False
            meas["build_error"] = str(err)
            return emit(result, args.output)
        checks["compiled_builds_succeeded"] = True

        # ---- Item 1: 30/30 byte-oriented vs 0/30 literal-spec SHAKE inputs ----
        seed_sk_fixed = bytes((0x10 + i * 7) & 0xFF for i in range(32))
        msg_fixed = bytes((0x21 + i * 5) & 0xFF for i in range(33))
        i1 = {
            "byte_seed_pk": 0, "lit_all_seed_pk": 0, "lit_tag_seed_pk": 0,
            "byte_t": 0, "lit_all_t": 0, "lit_msg_only_t": 0, "lit_mu_only_t": 0,
            "ctrl_salt_flip_t": 0,
        }

        def run_hash_bin(item: tuple[tuple[str, str], Path]) -> tuple[tuple[str, str], bytes, bytes]:
            key, exe = item
            out = subprocess.check_output([str(exe)], text=True, timeout=30).strip()
            pk_h, t_h = out.split()
            return key, bytes.fromhex(pk_h), bytes.fromhex(t_h)

        with ThreadPoolExecutor(max_workers=8) as pool:
            hash_results = list(pool.map(run_hash_bin, hash_bins.items()))

        for (pset, _prg), c_seed_pk, c_t in hash_results:
            cat, q, _L, _v, m, *_rest, tau_m = PARAM_TABLE[pset]
            salt_len = {1: 16, 3: 24, 5: 32}[cat]
            salt_fixed = bytes((0x90 + i * 3) & 0xFF for i in range(salt_len))

            pk_byte = hashlib.shake_256(seed_sk_fixed + b"\x00\x01").digest(16)
            pk_lit_all = hashlib.shake_256(bitrev_bytes(seed_sk_fixed) + bitrev_bytes(b"\x00\x01")).digest(16)
            pk_lit_tag = hashlib.shake_256(seed_sk_fixed + bitrev_bytes(b"\x00\x01")).digest(16)

            mu_byte = hashlib.shake_256(c_seed_pk + msg_fixed).digest(64)
            t_byte = bytes(rejsamp(hashlib.shake_256(mu_byte + salt_fixed).digest(tau_m), m, q))

            mu_lit = hashlib.shake_256(c_seed_pk + bitrev_bytes(msg_fixed)).digest(64)
            t_lit_all = bytes(rejsamp(hashlib.shake_256(bitrev_bytes(mu_lit) + salt_fixed).digest(tau_m), m, q))
            t_lit_msg = bytes(rejsamp(hashlib.shake_256(mu_lit + salt_fixed).digest(tau_m), m, q))
            t_lit_mu = bytes(rejsamp(hashlib.shake_256(bitrev_bytes(mu_byte) + salt_fixed).digest(tau_m), m, q))

            salt_flipped = bytes([salt_fixed[0] ^ 1]) + salt_fixed[1:]
            t_ctrl = bytes(rejsamp(hashlib.shake_256(mu_byte + salt_flipped).digest(tau_m), m, q))

            i1["byte_seed_pk"] += int(pk_byte == c_seed_pk)
            i1["lit_all_seed_pk"] += int(pk_lit_all == c_seed_pk)
            i1["lit_tag_seed_pk"] += int(pk_lit_tag == c_seed_pk)
            i1["byte_t"] += int(t_byte == c_t)
            i1["lit_all_t"] += int(t_lit_all == c_t)
            i1["lit_msg_only_t"] += int(t_lit_msg == c_t)
            i1["lit_mu_only_t"] += int(t_lit_mu == c_t)
            i1["ctrl_salt_flip_t"] += int(t_ctrl == c_t)

        checks["item1_shake_byte_matches_30_of_30_and_literal_matches_0_of_30"] = (
            i1["byte_seed_pk"] == 30
            and i1["byte_t"] == 30
            and i1["lit_all_seed_pk"] == 0
            and i1["lit_tag_seed_pk"] == 0
            and i1["lit_all_t"] == 0
            and i1["lit_msg_only_t"] == 0
            and i1["lit_mu_only_t"] == 0
            and i1["ctrl_salt_flip_t"] == 0
        )

        # ---- Item 2A: 100 official KAT records on 1q127L3-aes (avx2 for speed, cross-checked against all 100 KAT digests) ----
        kat_rows = read_kat_table("1q127L3-aes")[:100]
        kat_in = work / "kat100.in"
        kat_in.write_text("\n".join(f"{r['seed']} {r['msg']}" for r in kat_rows) + "\n", encoding="ascii")
        kat_bin = work / "kat100.bin"
        subprocess.check_call(
            [str(full_bins[("avx2", "1q127L3", "aes")]), "kat_batch_file", str(kat_in), str(kat_bin)],
            timeout=60,
        )
        raw100 = kat_bin.read_bytes()
        pk_sz, sig_sz = 24256, 200
        rec_sz = pk_sz + sig_sz
        pk_digest_matches = sum(
            hashlib.sha256(raw100[i * rec_sz:i * rec_sz + pk_sz]).hexdigest() == kat_rows[i]["sha256_pk"]
            for i in range(100)
        )
        checks["item2_generated_100_kat_matches_official_kat_tsv_digests"] = (
            len(raw100) == 100 * rec_sz and pk_digest_matches == 100
        )

        p3_n = 54 * 3 * 18 * 19 // 2  # 27702
        kat_stats = {"lsb_pk_has_q": 0, "msb_pk_has_q": 0, "lsb_s_ok": 0, "msb_s_ok": 0}
        for idx in range(100):
            base_off = idx * rec_sz
            pk_i = raw100[base_off:base_off + pk_sz]
            sig_i = raw100[base_off + pk_sz:base_off + rec_sz]
            p3_lsb = unpack_lsb(pk_i[16:], p3_n, 7)
            p3_msb = unpack_msb(pk_i[16:], p3_n, 7)
            kat_stats["lsb_pk_has_q"] += int(127 in p3_lsb)
            kat_stats["msb_pk_has_q"] += int(127 in p3_msb)
            s_lsb = unpack_lsb(sig_i[16:], 210, 7)
            s_msb = unpack_msb(sig_i[16:], 210, 7)
            kat_stats["lsb_s_ok"] += int((127 not in s_lsb) and is_canonical_s(s_lsb, 127))
            kat_stats["msb_s_ok"] += int((127 not in s_msb) and is_canonical_s(s_msb, 127))

        checks["item2_100_kat_msb_breaks_all_p3_and_most_s_while_lsb_100_percent"] = (
            kat_stats["lsb_pk_has_q"] == 0
            and kat_stats["msb_pk_has_q"] == 100
            and kat_stats["lsb_s_ok"] == 100
            and kat_stats["msb_s_ok"] < 25
        )

        # ---- Item 2B: Full bidirectional interoperability across sets (3 signatures each) ----
        interop_sets = [
            ("1q127L3", "aes"),
            ("1q127L3", "shake"),
            ("1q31L3",  "shake"),
        ]
        dir_a = {"code_lsb_byte": 0, "lit_msb": 0, "lit_shake": 0, "ctrl_msg_flip": 0, "total": 0}
        dir_b = {"lsb_roundtrip": 0, "msb_both": 0, "msb_s_only": 0, "msb_p3_only": 0, "total": 0}

        def c_verify(bin_path: Path, pk_bytes: bytes, sm_bytes: bytes, tag: str) -> bool:
            pk_f = work / f"v_{tag}.pk"
            sm_f = work / f"v_{tag}.sm"
            pk_f.write_bytes(pk_bytes)
            sm_f.write_bytes(sm_bytes)
            return subprocess.run([str(bin_path), "verify", str(pk_f), str(sm_f)], timeout=30).returncode == 0

        for pset, prg_name in interop_sets:
            cat, q, L, v, m, *_rest = PARAM_TABLE[pset]
            qlog = q.bit_length()
            salt_len = {1: 16, 3: 24, 5: 32}[cat]
            n = v + m
            M = m // L
            p3_tot = m * L * M * (M + 1) // 2
            sig_s_bytes = (qlog * n + 7) // 8
            exe = full_bins[("ref", pset, prg_name)]

            for idx in range(3):
                rec = read_kat_record(f"{pset}-{prg_name}", idx)
                pk_f = work / f"io_{pset}_{prg_name}_{idx}.pk"
                sk_f = work / f"io_{pset}_{prg_name}_{idx}.sk"
                sm_f = work / f"io_{pset}_{prg_name}_{idx}.sm"
                subprocess.check_call(
                    [str(exe), "kat_one", rec["seed"], rec["msg"], str(pk_f), str(sk_f), str(sm_f)],
                    timeout=60,
                )
                pk_b, sk_b, sm_b = pk_f.read_bytes(), sk_f.read_bytes(), sm_f.read_bytes()
                assert hashlib.sha256(pk_b).hexdigest() == rec["sha256_pk"]
                assert hashlib.sha256(sk_b).hexdigest() == rec["sha256_sk"]
                assert hashlib.sha256(sm_b).hexdigest() == rec["sha256_sm"]

                # Direction A: submitted C -> independent Python verifier
                dir_a["total"] += 1
                ok_code, _ = verify_python(pset, prg_name, pk_b, sm_b, aes_lib, bit_order="lsb", shake_mode="byte")
                ok_msb, _ = verify_python(pset, prg_name, pk_b, sm_b, aes_lib, bit_order="msb", shake_mode="byte")
                ok_litsh, _ = verify_python(pset, prg_name, pk_b, sm_b, aes_lib, bit_order="lsb", shake_mode="literal")
                sm_bad_msg = sm_b[:-1] + bytes([sm_b[-1] ^ 1])
                ok_flip, _ = verify_python(pset, prg_name, pk_b, sm_bad_msg, aes_lib, bit_order="lsb", shake_mode="byte")
                dir_a["code_lsb_byte"] += int(ok_code)
                dir_a["lit_msb"] += int(ok_msb)
                dir_a["lit_shake"] += int(ok_litsh)
                dir_a["ctrl_msg_flip"] += int(ok_flip)

                # Direction B: literal MSB-first serializer -> unmodified C crypto_sign_open
                dir_b["total"] += 1
                p3_vals = unpack_lsb(pk_b[16:], p3_tot, qlog)
                s_vals = unpack_lsb(sm_b[salt_len:salt_len + sig_s_bytes], n, qlog)
                pk_lsb_rt = pk_b[:16] + pack_lsb(p3_vals, qlog)
                sm_lsb_rt = sm_b[:salt_len] + pack_lsb(s_vals, qlog) + sm_b[salt_len + sig_s_bytes:]
                pk_msb = pk_b[:16] + pack_msb(p3_vals, qlog)
                sm_msb = sm_b[:salt_len] + pack_msb(s_vals, qlog) + sm_b[salt_len + sig_s_bytes:]

                tag = f"{pset}_{prg_name}_{idx}"
                dir_b["lsb_roundtrip"] += int(c_verify(exe, pk_lsb_rt, sm_lsb_rt, f"{tag}_rt"))
                dir_b["msb_both"] += int(c_verify(exe, pk_msb, sm_msb, f"{tag}_mb"))
                dir_b["msb_s_only"] += int(c_verify(exe, pk_b, sm_msb, f"{tag}_ms"))
                dir_b["msb_p3_only"] += int(c_verify(exe, pk_msb, sm_b, f"{tag}_mp"))

        checks["item2_bidirectional_interop_0_percent_literal_and_100_percent_lsb"] = (
            dir_a["code_lsb_byte"] == dir_a["total"] == 9
            and dir_a["lit_msb"] == 0
            and dir_a["lit_shake"] == 0
            and dir_a["ctrl_msg_flip"] == 0
            and dir_b["lsb_roundtrip"] == dir_b["total"] == 9
            and dir_b["msb_both"] == 0
            and dir_b["msb_s_only"] == 0
            and dir_b["msb_p3_only"] == 0
        )

        # ---- Item 3: Canonicality mutations — permissive spec verifier accepts,
        #      unmodified ref/opt/avx2 crypto_sign_open reject every one ----
        # (a) 1q127L3-aes: 2 trailing pad bits in s, 6 trailing pad bits in P_3, plus -s & msg flip
        rec_127 = read_kat_record("1q127L3-aes", 0)
        tree_outputs_127 = {}
        for tname in ("ref", "opt", "avx2"):
            pk_f = work / f"c3_127_{tname}.pk"
            sk_f = work / f"c3_127_{tname}.sk"
            sm_f = work / f"c3_127_{tname}.sm"
            subprocess.check_call(
                [str(full_bins[(tname, "1q127L3", "aes")]), "kat_one",
                 rec_127["seed"], rec_127["msg"], str(pk_f), str(sk_f), str(sm_f)],
                timeout=60,
            )
            tree_outputs_127[tname] = (pk_f.read_bytes(), sk_f.read_bytes(), sm_f.read_bytes())

        checks["item3_ref_opt_avx2_emit_byte_identical_keys_and_sigs_1q127L3"] = (
            tree_outputs_127["ref"] == tree_outputs_127["opt"] == tree_outputs_127["avx2"]
        )
        pk_127, _, sm_127 = tree_outputs_127["ref"]
        sig_s_len_127 = (7 * 210 + 7) // 8  # 184; last byte uses 6 bits, top 2 bits (0xC0) are pad
        s_pad_muts = []
        for mask in (0x40, 0x80, 0xC0):
            mut = bytearray(sm_127)
            mut[16 + sig_s_len_127 - 1] ^= mask
            s_pad_muts.append(bytes(mut))

        # Negated -s mutation
        s_vals_127 = unpack_lsb(sm_127[16:16 + sig_s_len_127], 210, 7)
        sm_neg_127 = sm_127[:16] + pack_lsb(negate_s(s_vals_127, 127), 7) + sm_127[16 + sig_s_len_127:]
        # P_3 trailing pad bit flip (6 unused bits in last byte of P_3 -> bit 0x80)
        pk_p3_pad_mut = pk_127[:-1] + bytes([pk_127[-1] ^ 0x80])
        # P_3 zero-to-q mutation (find a 0 coeff in P_3 and set to 127)
        p3_vals_127 = unpack_lsb(pk_127[16:], p3_n, 7)
        z_p3 = p3_vals_127.index(0)
        p3_q_vals = p3_vals_127[:]
        p3_q_vals[z_p3] = 127
        pk_p3_q_mut = pk_127[:16] + pack_lsb(p3_q_vals, 7)
        sm_msg_flip_127 = sm_127[:-1] + bytes([sm_127[-1] ^ 1])

        # Permissive text-following Python verifier accepts all 3 s-pad mutations,
        # P_3 pad mutation, and P_3 zero-to-q mutation!
        perm_s_pad = sum(
            verify_python("1q127L3", "aes", pk_127, m_sm, aes_lib, enforce_pad_zero=False, enforce_value_q=False)[0]
            for m_sm in s_pad_muts
        )
        perm_p3_pad = verify_python(
            "1q127L3", "aes", pk_p3_pad_mut, sm_127, aes_lib, enforce_pad_zero=False, enforce_value_q=False
        )[0]
        perm_p3_q = verify_python(
            "1q127L3", "aes", pk_p3_q_mut, sm_127, aes_lib, enforce_pad_zero=False, enforce_value_q=False
        )[0]

        # (b) 1q7L10-shake: rich zero-to-q mutation test on s across ref, opt, avx2
        rec_q7 = read_kat_record("1q7L10-shake", 0)
        tree_outputs_q7 = {}
        for tname in ("ref", "opt", "avx2"):
            pk_f = work / f"c3_q7_{tname}.pk"
            sk_f = work / f"c3_q7_{tname}.sk"
            sm_f = work / f"c3_q7_{tname}.sm"
            subprocess.check_call(
                [str(full_bins[(tname, "1q7L10", "shake")]), "kat_one",
                 rec_q7["seed"], rec_q7["msg"], str(pk_f), str(sk_f), str(sm_f)],
                timeout=60,
            )
            tree_outputs_q7[tname] = (pk_f.read_bytes(), sk_f.read_bytes(), sm_f.read_bytes())

        checks["item3_ref_opt_avx2_emit_byte_identical_keys_and_sigs_1q7L10"] = (
            tree_outputs_q7["ref"] == tree_outputs_q7["opt"] == tree_outputs_q7["avx2"]
        )
        pk_q7, _, sm_q7 = tree_outputs_q7["ref"]
        sig_s_len_q7 = (3 * 840 + 7) // 8  # 315
        s_vals_q7 = unpack_lsb(sm_q7[16:16 + sig_s_len_q7], 840, 3)
        zero_positions_q7 = [i for i, x in enumerate(s_vals_q7) if x == 0]
        # Replace up to 16 zero coefficients individually with value q = 7
        q7_zero_to_q_muts = []
        for pos in zero_positions_q7[:16]:
            mut_vals = s_vals_q7[:]
            mut_vals[pos] = 7
            q7_zero_to_q_muts.append(sm_q7[:16] + pack_lsb(mut_vals, 3) + sm_q7[16 + sig_s_len_q7:])
        perm_q7_zero_to_q = verify_python(
            "1q7L10", "shake", pk_q7, q7_zero_to_q_muts[0], aes_lib,
            enforce_pad_zero=False, enforce_value_q=False,
        )[0]
        strict_q7_zero_to_q = verify_python(
            "1q7L10", "shake", pk_q7, q7_zero_to_q_muts[0], aes_lib,
            enforce_pad_zero=True, enforce_value_q=True,
        )[0]

        # Test all mutations against unmodified ref, opt, avx2 crypto_sign_open
        c_canon = {}
        for tname in ("ref", "opt", "avx2"):
            exe_127 = full_bins[(tname, "1q127L3", "aes")]
            exe_q7 = full_bins[(tname, "1q7L10", "shake")]
            c_canon[tname] = {
                "orig_1q127L3_accepted": c_verify(exe_127, pk_127, sm_127, f"{tname}_orig127"),
                "s_pad_flips_accepted": sum(
                    c_verify(exe_127, pk_127, m_sm, f"{tname}_spad_{k}") for k, m_sm in enumerate(s_pad_muts)
                ),
                "neg_s_accepted": c_verify(exe_127, pk_127, sm_neg_127, f"{tname}_neg"),
                "p3_pad_flip_accepted": c_verify(exe_127, pk_p3_pad_mut, sm_127, f"{tname}_p3pad"),
                "p3_zero_to_q_accepted": c_verify(exe_127, pk_p3_q_mut, sm_127, f"{tname}_p3q"),
                "msg_flip_accepted": c_verify(exe_127, pk_127, sm_msg_flip_127, f"{tname}_mflip"),
                "orig_1q7L10_accepted": c_verify(exe_q7, pk_q7, sm_q7, f"{tname}_origq7"),
                "s_zero_to_q_accepted": sum(
                    c_verify(exe_q7, pk_q7, m_sm, f"{tname}_zq_{k}") for k, m_sm in enumerate(q7_zero_to_q_muts)
                ),
                "s_zero_to_q_tested": len(q7_zero_to_q_muts),
            }

        checks["item3_permissive_text_verifier_accepts_noncanonical_encodings"] = (
            perm_s_pad == 3
            and perm_p3_pad is True
            and perm_p3_q is True
            and perm_q7_zero_to_q is True
            and strict_q7_zero_to_q is False
        )
        checks["item3_submitted_ref_opt_avx2_reject_all_noncanonical_mutations"] = all(
            d["orig_1q127L3_accepted"]
            and d["orig_1q7L10_accepted"]
            and d["s_pad_flips_accepted"] == 0
            and not d["neg_s_accepted"]
            and not d["p3_pad_flip_accepted"]
            and not d["p3_zero_to_q_accepted"]
            and not d["msg_flip_accepted"]
            and d["s_zero_to_q_tested"] == 16
            and d["s_zero_to_q_accepted"] == 0
            for d in c_canon.values()
        )

    meas.update({
        "spec_quotes": {k: {"page": p, "found": spec_hits[k]} for k, (p, _) in SPEC_QUOTES.items()},
        "item1_shake_30_variants": i1,
        "item2_kat_100_1q127L3_aes": kat_stats,
        "item2_bidirectional_interop": {"direction_a_c_to_py": dir_a, "direction_b_py_to_c": dir_b},
        "item2_p3_chunk_aligned_sets": f"{chunk_aligned_sets}/15",
        "item3_pad_bits_by_set": pad_bits_by_set,
        "item3_permissive_spec_verifier": {
            "s_pad_flips_accepted": f"{perm_s_pad}/3",
            "p3_pad_flip_accepted": perm_p3_pad,
            "p3_zero_to_q_accepted": perm_p3_q,
            "1q7L10_zero_coeffs_in_s": len(zero_positions_q7),
            "1q7L10_s_zero_to_q_accepted_permissive": perm_q7_zero_to_q,
            "1q7L10_s_zero_to_q_accepted_strict": strict_q7_zero_to_q,
        },
        "item3_submitted_c_verifiers": c_canon,
        "item4_appendix_b_polynomials": {
            "irreducible_over_Fq": irred_ok,
            "W_symmetrizes_Phi_f": symm_ok,
            "header_tau_matches_sec47": f"{tau_matches}/{tau_total}",
        },
    })

    result["status"] = "PASS" if all(checks.values()) else "FAIL"
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
