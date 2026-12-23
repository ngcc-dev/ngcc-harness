#!/usr/bin/env python3
"""Reproduce SNOVA-7: omitted public-key hashing and AVX2/GFNI l=2 divergences.

1. Across all three Table 6 l=2 alternatives (q16-I-l2, q16-III-l2, q16-V-l2) in
   Additional_Implementations/generic, HASH_PK defaults to (SNOVA_l > 2) == 0,
   reducing BYTES_SK from 96 to 48 and hashing only the 16-byte pk_seed.  A
   signature is accepted under a distinct substituted public key with the same
   evaluation at that signed input (violating the claimed BUFF property), while
   a HASH_PK=1 control writes 96-byte secret keys and rejects the substituted key.

2. Across all 36 Additional_Implementations/{AVX2,GFNI} directories (byte-identical
   src/api.h, src/snova_params.h, src/snova_core/snova_rect*.h), building the same
   three l=2 sets from a representative AVX2 directory (SNOVA_I_K, compiled with
   portable ARCH=ref, requiring no AVX2 CPU; the other 17 AVX2 and all 18 GFNI
   directories are covered by byte-identical source pins) exhibits three
   compounding defects:
   - CRYPTO_SECRETKEYBYTES / BYTES_SK are hardcoded to 96 while HASH_PK == 0 skips
     writing sk[48..95] in rct_genkeys, leaving all 48/48 caller prefill bytes
     (0xAA) verbatim after crypto_sign_keypair returns 0 (vs 0/48 and exact
     SHAKE256(pk, 48) under a HASH_PK=1 control).
   - rct_init follows Algorithm 7 line 1 verbatim (gen_fixed_ABQ("SNOVA_ABQ")),
     producing zero Q1/Q2 matrices on all three l=2 sets (z1=1,z2=0 on q16-I-l2;
     z1=0,z2=1 on q16-III-l2; z1=2,z2=2 on q16-V-l2 — an l=2 specification gap,
     since spec p. 19 confirms non-zero Q only for recommended sets), whereas
     generic deviates from Algorithm 7 by substituting undocumented "SNOVA_ABQ_{2,3,4}".
   - Because of the divergent ABQ seed, AVX2/GFNI and generic produce byte-identical
     public keys from the same seed (3/3) yet disagree on signatures (0/3) and
     reject each other's valid signatures in both directions (0/3).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler).
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import resource
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ROUND3 = ROOT / "SNOVA/submission/SNOVA_Round3"
SOURCE = ROUND3 / "Additional_Implementations/generic"
AVX2_TREE = ROUND3 / "Additional_Implementations/AVX2"
GFNI_TREE = ROUND3 / "Additional_Implementations/GFNI"
AVX2_REP = AVX2_TREE / "SNOVA_I_K"

MESSAGE = b"SNOVA l=2 public-key binding witness"
PARAMETERS = (
    ("q16-I-l2", "cat1", 50, 17, 17, 9842, 150, "SNOVA_ABQ_2", (1, 0)),
    ("q16-III-l2", "cat3", 76, 25, 25, 31266, 218, "SNOVA_ABQ_3", (0, 1)),
    ("q16-V-l2", "cat5", 104, 33, 33, 71890, 290, "SNOVA_ABQ_4", (2, 2)),
)
PINNED_GENERIC = {
    "snova_ref.c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
    "snova.h": "91b38ca19ec6f12d34fb87a1cf5e299c5e71d4c96199f47e8714472579e5274c",
    "sign.c": "d79c85f77529a7f9d3787ca909c931c76dce14ba09ccf75e6b956bb1b7be8ddc",
}
PINNED_AVX2_GFNI = {
    "src/api.h": "0a27272f08ee1bd2857b8088416277ba2a20fe86c8b07dec3b06cc6f08f91c4c",
    "src/snova_params.h": "2126242fe40922eaca0606b932858d7766b8075e2b2bf543631e22a4f1183e35",
    "src/snova_core/snova_rect.h": "c4aadde75c026b58973b83f5aae3059f4335b62705083ab44ac65d557f4a71d4",
    "src/snova_core/snova_rect_keygen.h": "bf222a5e1992f1fcc435434c7b3f603cdbabcc88224078aabdfa1ce1c4c6ed1c",
    "src/snova_core/snova_rect_sign.h": "0d21025a4e105b9b54639d9cc93889182e9817efd876cc1e916f1652b61dfdac",
    "src/snova_core/snova_rect_verify.h": "d0dc7d0066da3f953b517cc48b682fc82f7cc6a1077c4bde970e102ef247b9d8",
    "src/snova_core/snova_rect_api.h": "21f577aa22e50ddf88a7fcdab67200198ac167753c7423e5891fff2f8055dacc",
}
AVX2_REF_OTHER_SRCS = (
    "src/snova_core/drbg.c",
    "src/primitives/snova_aes.c",
    "src/gf16_core/gf16.c",
    "src/gf16_core/gf16m.c",
    "src/gf16_core/gf16m_mul.c",
    "src/platforms/ref/xgf16_ref.c",
    "src/platforms/ref/aes_ref.c",
    "src/third_party/shake_xkcp/KeccakHash.c",
    "src/third_party/shake_xkcp/SimpleFIPS202.c",
    "src/third_party/shake_xkcp/KeccakP-1600-opt64.c",
    "src/third_party/shake_xkcp/KeccakSponge.c",
    "src/third_party/shake_xkcp/snova_shake_ref.c",
    "src/third_party/keccak_legacy/keccak.c",
)

AVX2_SHIM_C = r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "snova_core/snova.c"
#include "api.h"

uint32_t avx2_pk_bytes(void) { return (uint32_t)CRYPTO_PUBLICKEYBYTES; }
uint32_t avx2_sk_bytes(void) { return (uint32_t)CRYPTO_SECRETKEYBYTES; }
uint32_t avx2_sig_bytes(void) { return (uint32_t)CRYPTO_BYTES; }
int avx2_hash_pk_macro(void) { return (int)(HASH_PK); }

int avx2_seed(const uint8_t seed[48]) {
    uint8_t entropy[48];
    memcpy(entropy, seed, 48);
    randombytes_init(entropy, NULL, 256);
    return 0;
}

int avx2_keypair(uint8_t *pk, uint8_t *sk) {
    return crypto_sign_keypair(pk, sk);
}

int avx2_sign(uint8_t *sm, uint64_t *smlen, const uint8_t *m, uint64_t mlen, const uint8_t *sk) {
    unsigned long long outlen = 0;
    int rc = crypto_sign(sm, &outlen, m, (unsigned long long)mlen, sk);
    *smlen = (uint64_t)outlen;
    return rc;
}

int avx2_open(uint8_t *m, uint64_t *mlen, const uint8_t *sm, uint64_t smlen, const uint8_t *pk) {
    unsigned long long outlen = 0;
    int rc = crypto_sign_open(m, &outlen, sm, (unsigned long long)smlen, pk);
    *mlen = (uint64_t)outlen;
    return rc;
}

void avx2_count_zero_q(int *total_out, int *z1_out, int *z2_out) {
    rct_init();
    int total = SNOVA_o * SNOVA_alpha;
    int z1 = 0, z2 = 0;
    for (int idx = 0; idx < total; ++idx) {
        int nz1 = 0, nz2 = 0;
        for (int j = 0; j < SNOVA_l2; ++j) {
            nz1 |= rct_fixed_Q1[idx * SNOVA_l2 + j];
            nz2 |= rct_fixed_Q2[idx * SNOVA_l2 + j];
        }
        if (!nz1) z1++;
        if (!nz2) z2++;
    }
    *total_out = total;
    *z1_out = z1;
    *z2_out = z2;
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


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def buffer(data: bytes | bytearray | int):
    if isinstance(data, int):
        return (ctypes.c_ubyte * data)()
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


def load_generic(path: Path):
    lib = ctypes.CDLL(str(path))
    bytep = ctypes.POINTER(ctypes.c_ubyte)
    lib.nist_sig_get_api.restype = ctypes.POINTER(Meta)
    lib.nist_sig_seed.argtypes = [bytep]
    lib.nist_sig_seed.restype = ctypes.c_int
    lib.nist_sig_keypair.argtypes = [bytep, bytep]
    lib.nist_sig_keypair.restype = ctypes.c_int
    lib.nist_sig_sign.argtypes = [
        bytep, ctypes.POINTER(ctypes.c_uint64), bytep, ctypes.c_uint64, bytep
    ]
    lib.nist_sig_sign.restype = ctypes.c_int
    lib.nist_sig_open.argtypes = [
        bytep, ctypes.POINTER(ctypes.c_uint64), bytep, ctypes.c_uint64, bytep
    ]
    lib.nist_sig_open.restype = ctypes.c_int
    return lib


def load_avx2(path: Path):
    lib = ctypes.CDLL(str(path))
    bytep = ctypes.POINTER(ctypes.c_ubyte)
    lib.avx2_pk_bytes.restype = ctypes.c_uint32
    lib.avx2_sk_bytes.restype = ctypes.c_uint32
    lib.avx2_sig_bytes.restype = ctypes.c_uint32
    lib.avx2_hash_pk_macro.restype = ctypes.c_int
    lib.avx2_seed.argtypes = [bytep]
    lib.avx2_seed.restype = ctypes.c_int
    lib.avx2_keypair.argtypes = [bytep, bytep]
    lib.avx2_keypair.restype = ctypes.c_int
    lib.avx2_sign.argtypes = [
        bytep, ctypes.POINTER(ctypes.c_uint64), bytep, ctypes.c_uint64, bytep
    ]
    lib.avx2_sign.restype = ctypes.c_int
    lib.avx2_open.argtypes = [
        bytep, ctypes.POINTER(ctypes.c_uint64), bytep, ctypes.c_uint64, bytep
    ]
    lib.avx2_open.restype = ctypes.c_int
    lib.avx2_count_zero_q.argtypes = [
        ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)
    ]
    lib.avx2_count_zero_q.restype = None
    return lib


def compile_generic_library(cc: str, output: Path, parameter: tuple, hash_pk: bool) -> None:
    _label, cat, v, o, m1, _pk, _sig, _abq, _zexp = parameter
    definitions = [
        "-DSNOVA_REF=1", f"-DSNOVA_v={v}", f"-DSNOVA_o={o}",
        "-DSNOVA_q=16", "-DSNOVA_l=2", "-DSNOVA_r=2",
        f"-DSNOVA_m1={m1}", "-DSNOVA_NAME=snova_alt_l2",
        '-DNIST_SIG_SCHEME="SNOVA"',
        f'-DNIST_SIG_PARAMETER="alt-l2-{cat}"',
    ]
    if hash_pk:
        definitions.append("-DHASH_PK=1")
    instrumented = output.with_suffix(".c")
    source_text = (SOURCE / "snova_ref.c").read_text(encoding="utf-8")
    marker = "\n\t/**\n\t * Check hashes\n\t */"
    if source_text.count(marker) != 1:
        raise RuntimeError("could not locate SNOVA verification result")
    source_text = source_text.replace(
        marker,
        "\n\tmemcpy(snova_witness_hash, hash_in_GF, GF16_HASH);" + marker,
    )
    source_text = source_text.replace(
        '#include "symmetric.h"',
        '#include "symmetric.h"\nuint8_t snova_witness_hash[GF16_HASH];',
        1,
    )
    source_text += (
        "\nvoid snova_witness_get_hash(uint8_t *out) { "
        "memcpy(out, snova_witness_hash, GF16_HASH); }\n"
    )
    instrumented.write_text(source_text, encoding="utf-8")
    sources = ["symmetric_ref.c", "rng.c", "sign.c", "aes.c"]
    command = [
        cc, "-O2", "-std=c11", "-fPIC", "-shared", "-Wl,-Bsymbolic",
        *definitions, f"-I{SOURCE}", f"-I{ROOT / 'api'}",
        str(instrumented), *(str(SOURCE / source) for source in sources),
        str(ROOT / "api/nist_sig_shim.c"), "-o", str(output),
    ]
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stdout + completed.stderr)


def compile_avx2_ref_library(cc: str, output: Path, parameter: tuple, hash_pk: bool) -> None:
    _label, _cat, v, o, m1, _pk, _sig, _abq, _zexp = parameter
    shim = output.with_suffix(".c")
    shim.write_text(AVX2_SHIM_C, encoding="utf-8")
    definitions = [
        "-DSNOVA_ARCH_REF=1",
        f"-DSNOVA_V={v}",
        f"-DSNOVA_O={o}",
        "-DSNOVA_Q=16",
        "-DSNOVA_L=2",
        "-DSNOVA_R=2",
        f"-DSNOVA_M1={m1}",
        "-DSNOVA_PK_EXPAND_SHAKE=1",
        "-DSNOVA_WRAPPER_STACK=1",
    ]
    if hash_pk:
        definitions.append("-DHASH_PK=1")
    command = [
        cc, "-O2", "-std=c11", "-fPIC", "-shared", "-Wl,-Bsymbolic",
        *definitions,
        f"-I{AVX2_REP / 'src'}",
        f"-I{AVX2_REP / 'src/third_party/shake_xkcp'}",
        str(shim),
        *(str(AVX2_REP / src) for src in AVX2_REF_OTHER_SRCS),
        "-o", str(output),
    ]
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stdout + completed.stderr)


def verify_generic(lib, signed: bytes, public_key: bytes, message: bytes) -> tuple[int, bool]:
    out = buffer(len(signed))
    outlen = ctypes.c_uint64()
    rc = lib.nist_sig_open(
        out, ctypes.byref(outlen), buffer(signed), len(signed), buffer(public_key)
    )
    return rc, rc == 0 and bytes(out[:outlen.value]) == message


def verify_avx2(lib, signed: bytes, public_key: bytes, message: bytes) -> tuple[int, bool]:
    out = buffer(len(signed))
    outlen = ctypes.c_uint64()
    rc = lib.avx2_open(
        out, ctypes.byref(outlen), buffer(signed), len(signed), buffer(public_key)
    )
    return rc, rc == 0 and bytes(out[:outlen.value]) == message


def gf16_mul(a: int, b: int) -> int:
    product = 0
    for _ in range(4):
        if b & 1:
            product ^= a
        b >>= 1
        a <<= 1
        if a & 0x10:
            a ^= 0x13
    return product


def gf16_inv(a: int) -> int:
    if not a:
        raise ZeroDivisionError
    for candidate in range(1, 16):
        if gf16_mul(a, candidate) == 1:
            return candidate
    raise AssertionError("GF(16) inverse missing")


def null_vector(columns: list[bytes]) -> list[int]:
    rows = [[column[row] for column in columns] for row in range(len(columns[0]))]
    pivots = []
    pivot_row = 0
    for column in range(len(columns)):
        selected = next((r for r in range(pivot_row, len(rows)) if rows[r][column]), None)
        if selected is None:
            continue
        rows[pivot_row], rows[selected] = rows[selected], rows[pivot_row]
        inverse = gf16_inv(rows[pivot_row][column])
        rows[pivot_row] = [gf16_mul(value, inverse) for value in rows[pivot_row]]
        for row in range(len(rows)):
            if row == pivot_row or not rows[row][column]:
                continue
            factor = rows[row][column]
            rows[row] = [
                value ^ gf16_mul(factor, pivot)
                for value, pivot in zip(rows[row], rows[pivot_row])
            ]
        pivots.append(column)
        pivot_row += 1
        if pivot_row == len(rows):
            break
    free = next(column for column in range(len(columns)) if column not in pivots)
    solution = [0] * len(columns)
    solution[free] = 1
    for row, pivot in reversed(list(enumerate(pivots))):
        solution[pivot] = rows[row][free]
    for row in range(len(rows)):
        total = 0
        for coefficient, value in zip(solution, rows[row]):
            total ^= gf16_mul(coefficient, value)
        if total:
            raise AssertionError("computed vector is not in the kernel")
    return solution


def map_hash(lib, signed: bytes, public_key: bytes, output_elements: int) -> bytes:
    verify_generic(lib, signed, public_key, MESSAGE)
    out = buffer(output_elements)
    lib.snova_witness_get_hash(out)
    return bytes(out)


def substitute_key(lib, signed: bytes, public_key: bytes, o: int) -> bytes:
    """Find a nonzero public-key delta that fixes this signature's map value."""
    output_elements = 4 * o
    baseline = map_hash(lib, signed, public_key, output_elements)
    indexes = list(range(output_elements + 1))
    columns = []
    for index in indexes:
        changed = bytearray(public_key)
        changed[16 + index // 2] ^= 1 << (4 * (index & 1))
        value = map_hash(lib, signed, bytes(changed), output_elements)
        columns.append(bytes(a ^ b for a, b in zip(value, baseline)))
    coefficients = null_vector(columns)
    changed = bytearray(public_key)
    for index, coefficient in zip(indexes, coefficients):
        if not coefficient:
            continue
        byte_index = 16 + index // 2
        changed[byte_index] ^= coefficient << (4 * (index & 1))
    if bytes(changed) == public_key:
        raise AssertionError("public-key substitution made no change")
    if map_hash(lib, signed, bytes(changed), output_elements) != baseline:
        raise AssertionError("substitution changed the evaluated public map")
    return bytes(changed)


def python_zero_q_counts(o: int, seed_str: str) -> tuple[int, int, int]:
    """Independent SHAKE256 count of zero Q1/Q2 matrices for l=2, r=2."""
    l, r = 2, 2
    alpha = l * r + 2 * r
    total = o * alpha
    raw_n = total * (r * r + l * r + 2 * l)
    raw = hashlib.shake_256(seed_str.encode("ascii")).digest(raw_n)
    gf = []
    for b in raw:
        gf.append(b & 0xF)
        gf.append(b >> 4)
    gf = gf[:raw_n]
    off_q1 = total * (r * r + l * r)
    off_q2 = off_q1 + total * l
    z1 = sum(1 for idx in range(total) if gf[off_q1 + idx * l] == 0 and gf[off_q1 + idx * l + 1] == 0)
    z2 = sum(1 for idx in range(total) if gf[off_q2 + idx * l] == 0 and gf[off_q2 + idx * l + 1] == 0)
    return total, z1, z2


def pin_sources() -> dict:
    generic_hashes = {name: sha256_file(SOURCE / name) for name in PINNED_GENERIC}
    if generic_hashes != PINNED_GENERIC:
        raise RuntimeError(f"generic source hashes changed: {generic_hashes}")

    avx2_dirs = sorted(d for d in AVX2_TREE.iterdir() if d.is_dir())
    gfni_dirs = sorted(d for d in GFNI_TREE.iterdir() if d.is_dir())
    all_36 = avx2_dirs + gfni_dirs
    if len(avx2_dirs) != 18 or len(gfni_dirs) != 18:
        raise RuntimeError(f"expected 18+18 AVX2/GFNI dirs, got {len(avx2_dirs)}+{len(gfni_dirs)}")

    for rel, expected in PINNED_AVX2_GFNI.items():
        for d in all_36:
            actual = sha256_file(d / rel)
            if actual != expected:
                raise RuntimeError(f"hash mismatch for {d.relative_to(ROUND3)}/{rel}: {actual}")

    # Anchor exact defect lines in the pinned 36-dir AVX2/GFNI headers.
    api_h = (AVX2_REP / "src/api.h").read_text(encoding="utf-8")
    params_h = (AVX2_REP / "src/snova_params.h").read_text(encoding="utf-8")
    rect_h = (AVX2_REP / "src/snova_core/snova_rect.h").read_text(encoding="utf-8")
    kg_h = (AVX2_REP / "src/snova_core/snova_rect_keygen.h").read_text(encoding="utf-8")
    assert "#define CRYPTO_SECRETKEYBYTES (SNOVA_SEED_LEN + SNOVA_BYTES_PK_HASH)" in api_h
    assert "#define HASH_PK (SNOVA_l > 2)" in params_h
    assert "#define BYTES_SK        (SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE + BYTES_PK_HASH)" in rect_h
    assert 'gen_fixed_ABQ("SNOVA_ABQ");' in rect_h
    assert "#if HASH_PK\n    shake256(sk + SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE, BYTES_PK_HASH, pk, BYTES_PK);\n#endif" in kg_h

    return {
        "generic": generic_hashes,
        "avx2_gfni_dirs_checked": len(all_36),
        "avx2_gfni": PINNED_AVX2_GFNI,
    }


def run_case(
    default_generic_path: Path,
    hashed_generic_path: Path,
    default_avx2_path: Path,
    hashed_avx2_path: Path,
    parameter: tuple,
) -> dict:
    label, cat, _v, o, _m1, expected_pk, expected_sig, generic_abq_seed, expected_z = parameter
    keygen_seed = bytes((17 + 29 * i) & 255 for i in range(48))
    signing_seed = bytes((31 + 43 * i) & 255 for i in range(48))

    # 1. Generic tree: original BUFF public-key-substitution witness + HASH_PK=1 control.
    generic_obs = {}
    generic_submitted_pk = b""
    generic_submitted_sm = b""
    gen_sub_lib = None
    for mode, path, expected_sk in (
        ("submitted", default_generic_path, 48),
        ("hash_pk_control", hashed_generic_path, 96),
    ):
        lib = load_generic(path)
        meta = lib.nist_sig_get_api().contents
        sizes = [meta.pk, meta.sk, meta.sig]
        if sizes != [expected_pk, expected_sk, expected_sig]:
            raise RuntimeError(f"{label}/{mode}: unexpected generic API sizes {sizes}")
        if lib.nist_sig_seed(buffer(keygen_seed)) != 0:
            raise RuntimeError(f"{label}/{mode}: generic seeding failed")
        pk, sk = buffer(meta.pk), buffer(meta.sk)
        if lib.nist_sig_keypair(pk, sk) != 0:
            raise RuntimeError(f"{label}/{mode}: generic key generation failed")
        if lib.nist_sig_seed(buffer(signing_seed)) != 0:
            raise RuntimeError(f"{label}/{mode}: generic signing seed failed")
        signed = buffer(meta.sig + len(MESSAGE))
        signed_len = ctypes.c_uint64()
        if lib.nist_sig_sign(
            signed, ctypes.byref(signed_len), buffer(MESSAGE), len(MESSAGE), sk
        ) != 0:
            raise RuntimeError(f"{label}/{mode}: generic signing failed")
        public_key = bytes(pk)
        signed_bytes = bytes(signed[:signed_len.value])
        if mode == "submitted":
            generic_submitted_pk = public_key
            generic_submitted_sm = signed_bytes
            gen_sub_lib = lib
        lib.snova_witness_get_hash.argtypes = [ctypes.POINTER(ctypes.c_ubyte)]
        lib.snova_witness_get_hash.restype = None
        substituted = substitute_key(lib, signed_bytes, public_key, o)
        original_rc, original_matches = verify_generic(lib, signed_bytes, public_key, MESSAGE)
        substitute_rc, substitute_matches = verify_generic(lib, signed_bytes, substituted, MESSAGE)
        changed_message = signed_bytes[:meta.sig] + b"X" + signed_bytes[meta.sig + 1:]
        message_rc, _ = verify_generic(lib, changed_message, public_key, MESSAGE)
        generic_obs[mode] = {
            "pk_bytes": meta.pk,
            "sk_bytes": meta.sk,
            "signature_bytes": meta.sig,
            "original_rc": original_rc,
            "original_message_matches": original_matches,
            "substituted_key_rc": substitute_rc,
            "substituted_key_message_matches": substitute_matches,
            "changed_message_rc": message_rc,
            "public_key_changed_bytes": sum(a != b for a, b in zip(public_key, substituted)),
        }

    submitted = generic_obs["submitted"]
    control = generic_obs["hash_pk_control"]
    if not (
        submitted["original_rc"] == 0
        and submitted["original_message_matches"]
        and submitted["substituted_key_rc"] == 0
        and submitted["substituted_key_message_matches"]
        and submitted["changed_message_rc"] != 0
        and control["original_rc"] == 0
        and control["original_message_matches"]
        and control["substituted_key_rc"] != 0
        and control["changed_message_rc"] != 0
        and submitted["public_key_changed_bytes"] > 0
    ):
        raise RuntimeError(f"{label}: generic witness or control failed: {generic_obs}")

    # 2. AVX2/GFNI tree (portable ARCH=ref): 48-byte unwritten sk[48..95], zero Q1/Q2, cross-tree failure.
    avx2_sub = load_avx2(default_avx2_path)
    avx2_ctl = load_avx2(hashed_avx2_path)

    assert avx2_sub.avx2_pk_bytes() == expected_pk
    assert avx2_sub.avx2_sk_bytes() == 96
    assert avx2_sub.avx2_sig_bytes() == expected_sig
    assert avx2_sub.avx2_hash_pk_macro() == 0
    assert avx2_ctl.avx2_sk_bytes() == 96
    assert avx2_ctl.avx2_hash_pk_macro() == 1

    # 2a. Zero Q1/Q2 count from runtime rct_fixed_Q1/rct_fixed_Q2 + Python cross-check.
    c_total, c_z1, c_z2 = ctypes.c_int(), ctypes.c_int(), ctypes.c_int()
    avx2_sub.avx2_count_zero_q(ctypes.byref(c_total), ctypes.byref(c_z1), ctypes.byref(c_z2))
    py_total, py_z1, py_z2 = python_zero_q_counts(o, "SNOVA_ABQ")
    gen_total, gen_z1, gen_z2 = python_zero_q_counts(o, generic_abq_seed)
    if (c_total.value, c_z1.value, c_z2.value) != (py_total, *expected_z):
        raise RuntimeError(
            f"{label}: AVX2 zero-Q mismatch: C={(c_total.value, c_z1.value, c_z2.value)} "
            f"expected={(py_total, *expected_z)}"
        )
    if (py_z1, py_z2) != expected_z or (gen_z1, gen_z2) != (0, 0) or gen_total != py_total:
        raise RuntimeError(f"{label}: Python zero-Q cross-check failed")

    # 2b. Unwritten sk[48..95] witness (0xAA prefill) vs HASH_PK=1 control.
    assert avx2_sub.avx2_seed(buffer(keygen_seed)) == 0
    avx2_pk_buf = buffer(expected_pk)
    avx2_sk_buf = buffer(bytes([0xAA]) * 96)
    avx2_kg_rc = avx2_sub.avx2_keypair(avx2_pk_buf, avx2_sk_buf)
    avx2_pk = bytes(avx2_pk_buf)
    avx2_sk = bytes(avx2_sk_buf)
    unwritten_aa = sum(1 for b in avx2_sk[48:96] if b == 0xAA)
    if avx2_kg_rc != 0 or unwritten_aa != 48:
        raise RuntimeError(f"{label}: AVX2 unwritten sk tail failed: rc={avx2_kg_rc} aa={unwritten_aa}")

    # HASH_PK=1 control writes SHAKE256(pk, 48) into sk[48..95].
    assert avx2_ctl.avx2_seed(buffer(keygen_seed)) == 0
    ctl_pk_buf = buffer(expected_pk)
    ctl_sk_buf = buffer(bytes([0xAA]) * 96)
    ctl_kg_rc = avx2_ctl.avx2_keypair(ctl_pk_buf, ctl_sk_buf)
    ctl_pk = bytes(ctl_pk_buf)
    ctl_sk = bytes(ctl_sk_buf)
    expected_pk_digest = hashlib.shake_256(ctl_pk).digest(48)
    if ctl_kg_rc != 0 or ctl_pk != avx2_pk or ctl_sk[48:96] != expected_pk_digest:
        raise RuntimeError(f"{label}: AVX2 HASH_PK=1 control failed")

    # 2c. Cross-tree interop between generic (SNOVA_ABQ_{2,3,4}) and AVX2/GFNI (SNOVA_ABQ).
    pk_matches_generic = (avx2_pk == generic_submitted_pk)
    assert avx2_sub.avx2_seed(buffer(signing_seed)) == 0
    avx2_sm_buf = buffer(expected_sig + len(MESSAGE))
    avx2_smlen = ctypes.c_uint64()
    avx2_sign_rc = avx2_sub.avx2_sign(
        avx2_sm_buf, ctypes.byref(avx2_smlen), buffer(MESSAGE), len(MESSAGE), avx2_sk_buf
    )
    avx2_sm = bytes(avx2_sm_buf[:avx2_smlen.value])
    avx2_self_rc, avx2_self_ok = verify_avx2(avx2_sub, avx2_sm, avx2_pk, MESSAGE)
    gen_verifies_avx2_rc, _ = verify_generic(gen_sub_lib, avx2_sm, avx2_pk, MESSAGE)
    avx2_verifies_gen_rc, _ = verify_avx2(avx2_sub, generic_submitted_sm, generic_submitted_pk, MESSAGE)
    sigs_agree = (avx2_sm == generic_submitted_sm)

    if not (
        pk_matches_generic
        and avx2_sign_rc == 0
        and avx2_self_rc == 0
        and avx2_self_ok
        and not sigs_agree
        and gen_verifies_avx2_rc != 0
        and avx2_verifies_gen_rc != 0
    ):
        raise RuntimeError(
            f"{label}: cross-tree check failed: pk_match={pk_matches_generic} "
            f"sign={avx2_sign_rc} self={avx2_self_rc} sigs_agree={sigs_agree} "
            f"gen_v_avx2={gen_verifies_avx2_rc} avx2_v_gen={avx2_verifies_gen_rc}"
        )

    return {
        "parameter": label,
        "category_tag": cat,
        "generic": generic_obs,
        "avx2_gfni_ref": {
            "declared_sk_bytes": 96,
            "hash_pk_macro": 0,
            "keygen_rc": avx2_kg_rc,
            "sk_tail_0xAA_preserved": unwritten_aa,
            "hash_pk_control_sk_tail_matches_shake256_pk": True,
            "abq_seed": "SNOVA_ABQ",
            "generic_abq_seed": generic_abq_seed,
            "total_q_pairs": c_total.value,
            "zero_q1_matrices": c_z1.value,
            "zero_q2_matrices": c_z2.value,
            "generic_zero_q1_matrices": gen_z1,
            "generic_zero_q2_matrices": gen_z2,
            "pk_matches_generic": pk_matches_generic,
            "avx2_self_verify_rc": avx2_self_rc,
            "signature_matches_generic": sigs_agree,
            "generic_verifies_avx2_sig_rc": gen_verifies_avx2_rc,
            "avx2_verifies_generic_sig_rc": avx2_verifies_gen_rc,
        },
    }


def main() -> int:
    t0 = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None:
        print("SKIP SNOVA-7: C compiler unavailable")
        return 77
    soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
    wanted = 64 * 1024 * 1024
    if soft != resource.RLIM_INFINITY and soft < wanted:
        resource.setrlimit(
            resource.RLIMIT_STACK,
            (wanted if hard == resource.RLIM_INFINITY else min(wanted, hard), hard),
        )
    source_hashes = pin_sources()
    rows = []
    with tempfile.TemporaryDirectory(prefix="snova-7-") as temporary:
        directory = Path(temporary)
        for parameter in PARAMETERS:
            tag = parameter[1]
            default_gen = directory / f"{tag}-generic-submitted.so"
            hashed_gen = directory / f"{tag}-generic-hash-pk.so"
            default_avx2 = directory / f"{tag}-avx2-ref-submitted.so"
            hashed_avx2 = directory / f"{tag}-avx2-ref-hash-pk.so"
            compile_generic_library(cc, default_gen, parameter, False)
            compile_generic_library(cc, hashed_gen, parameter, True)
            compile_avx2_ref_library(cc, default_avx2, parameter, False)
            compile_avx2_ref_library(cc, hashed_avx2, parameter, True)
            rows.append(run_case(default_gen, hashed_gen, default_avx2, hashed_avx2, parameter))

    elapsed = round(time.monotonic() - t0, 3)
    result = {
        "format": "SNOVA-7-l2-public-key-binding-and-avx2-divergence-v2",
        "status": "PASS",
        "elapsed_seconds": elapsed,
        "source_sha256": source_hashes,
        "results": rows,
        "observation": (
            "All three submitted l=2 configurations in generic accepted one signature "
            "under two distinct public keys with the same evaluation at that signed "
            "input (48-byte sk; HASH_PK=1 rejected with 96-byte sk). Across all 36 "
            "byte-identical AVX2/GFNI directories (runtime-tested via portable "
            "ARCH=ref compiled from representative AVX2/SNOVA_I_K; the other 17 "
            "AVX2 and all 18 GFNI directories are covered by source pins), l=2 "
            "declares CRYPTO_SECRETKEYBYTES=96 yet leaves all 48/48 bytes of "
            "sk[48..95] unwritten (0xAA prefill intact), follows Algorithm 7 line 1 "
            "('SNOVA_ABQ') producing zero Q1/Q2 matrices (z1=1,z2=0; z1=0,z2=1; "
            "z1=2,z2=2 — an l=2 specification gap, whereas generic deviates with "
            "'SNOVA_ABQ_{2,3,4}'), and fails cross-tree verification with generic "
            "(0/3 signature agreement, 0/3 cross-verify)."
        ),
        "limitations": [
            "The three l=2 sets are Table 6 alternatives, not the nine recommended sets.",
            "The public-key-substitution witness targets the claimed BUFF property, not EUF-CMA forgery under a challenger-supplied key.",
            "Runtime builds execute representative AVX2/SNOVA_I_K with portable ARCH=ref; the remaining 17 AVX2 and all 18 GFNI directories are covered by pinned source-file identity.",
        ],
    }
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    print(
        f"PASS SNOVA-7: 3/3 generic l=2 BUFF substitutions accepted; "
        f"36-dir pinned AVX2/GFNI (AVX2 ARCH=ref runtime) l=2 confirmed 48/48 unwritten sk[48..95], "
        f"zero Q1/Q2 ((1,0),(0,1),(2,2)), and 0/3 cross-tree interop ({elapsed:.2f}s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
