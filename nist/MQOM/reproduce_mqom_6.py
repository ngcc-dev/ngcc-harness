#!/usr/bin/env python3
"""MQOM-6: Reference_Implementation_Python verifier accepts arbitrary trailing
signature bytes (SUF-CMA malleability, Python-vs-C divergence, parser bugs,
and KAT wrapper crypto_sign_open ignoring MQOM3.verify's return value).

Checks:
  1. Pins SHA-256 digests of Reference_Implementation_Python/{mqom/{parsing,mqom,params},kats/pqcgenkat_sign}.py.
  2. Compiles unmodified C Reference_Implementation in a temporary directory to
     generate honest (pk, msg, sig) tuples (Category 1 gf16_fast CT and OT by
     default; pass --all-cats for all 6 Cat 1/3/5 gf16_fast CT and OT sets).
  3. Confirms:
       - valid baseline passes C crypto_sign_open (0), C crypto_sign_verify (0),
         Python MQOM3.verify (True), and kats/pqcgenkat_sign.py:crypto_sign_open;
       - Python MQOM3.verify accepts sig + b"\\x00" and sig + 16 arbitrary bytes
         (True), while C crypto_sign_verify and crypto_sign_open reject +1 byte (-1);
       - 1-bit flipped message control returns False in Python;
       - truncated sig[:-1] raises an uncaught AssertionError in Python;
       - pk_format.parse, MatrixFrmt.parse, and parsing.parse ignore trailing bytes
         (while MQOM3.verify(pk + extra, ...) returns False because raw pk is hashed);
       - VectorFrmt.parse (parsing.py:39) raises AssertionError on valid zero-padded
         non-byte-aligned vectors (GF(2) len 5, GF(2) len 7, GF(16) len 1) while
         passing byte-aligned controls (GF(2) len 8, GF(16) len 2);
       - kats/pqcgenkat_sign.py:crypto_sign_open (lines 20-26) calls scheme.verify()
         and discards its boolean return value, returning msg without raising on an
         all-zero forged signature even though MQOM3.verify returns False (while
         execute_one_kat_sig at lines 57-61 comments out its crypto_sign_open call).
  4. Repaired temporary copy of mqom/ and kats/ rejects sig + b"\\x00", sig + 16B,
     and sig[:-1] cleanly with False (no AssertionError), parses valid non-byte-aligned
     vectors while rejecting nonzero padding bits, and raises from crypto_sign_open
     when MQOM3.verify returns False.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler, OpenSSL, numpy, or pycryptodome).
"""

from __future__ import annotations

import os
import sys

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

import argparse
from concurrent.futures import ProcessPoolExecutor
import ctypes
import hashlib
import importlib
import json
import shutil
import subprocess
import tempfile
import time
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package_v3"
C_REF = PKG / "Reference_Implementation"
PY_REF = PKG / "Reference_Implementation_Python"

CANDIDATE = "MQOM-6"
PINNED = {
    "mqom/parsing.py": "d83210da35b5d7449a0884c1526db64b89bee0f264f28483225b889f26458a6f",
    "mqom/mqom.py": "7bda23cfb7d830c842116109d1001f44cef15bacfdb00a195262b4a4b1c65648",
    "mqom/params.py": "4ca4d40724e7c58a937fe20302f4a35ac6b47a62eef1f2c265a45d2cf1f5f3be",
    "kats/pqcgenkat_sign.py": "3ecee3958e24adf38b19393d8605d4fc87f9f820d543a288e454f11762f0fabb",
}

C_SOURCES = (
    "xof.c", "prg.c", "seed_expand.c", "expand_mq.c", "keygen.c",
    "sign.c", "sign_memopt.c", "sign_pre.c", "crypto_sign.c",
    "verify_stream_ot.c", "verify_stream_ct.c", "generator/rng.c",
    "rijndael/rijndael_ref.c", "rijndael/rijndael_table.c",
    "rijndael/rijndael_aes_ni.c", "rijndael/rijndael_vaes.c",
    "rijndael/rijndael_ct64.c", "rijndael/rijndael_external.c",
    "rijndael/rijndael_arm_aes.c", "ggm_tree/ggm_tree_small.c",
    "ggm_tree/ggm_tree_small_incr.c", "ggm_tree/ggm_tree_small_incr_batch.c",
    "ggm_tree/ggm_tree_large_common_impl.c", "ggm_tree/ggm_tree_large_dfs.c",
    "ggm_tree/ggm_tree_large_incr.c", "ggm_tree/ggm_tree_large_incr_batch.c",
    "ggm_tree/ggm_tree_large_bfs.c", "blc/blc_ot_default.c",
    "blc/blc_ot_memopt.c", "blc/blc_ct_default.c", "blc/blc_ct_memopt.c",
    "piop/piop_default.c", "piop/piop_memopt.c", "piop/piop_bitslice.c",
    "sha3/KeccakHash.c", "sha3/KeccakSponge.c", "sha3/KeccakSpongetimes4.c",
    "sha3/KeccakHashtimes4.c", "sha3/opt64/KeccakP-1600-opt64.c",
    "sha3/opt64/KeccakP-1600-times4-on1.c",
)

C_HELPER = r"""
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "generator/rng.h"

int mqom6_sizes(uint64_t *pk_sz, uint64_t *sk_sz, uint64_t *sig_sz) {
    *pk_sz = CRYPTO_PUBLICKEYBYTES;
    *sk_sz = CRYPTO_SECRETKEYBYTES;
    *sig_sz = CRYPTO_BYTES;
    return 0;
}

int mqom6_sign_and_check(const uint8_t seed[48], const uint8_t *msg, uint64_t mlen,
                         uint8_t *pk, uint8_t *sig, uint64_t *siglen_out,
                         int *rc_open_ok, int *rc_verify_ok,
                         int *rc_open_plus1, int *rc_verify_plus1) {
    unsigned char s[48];
    memcpy(s, seed, 48);
    randombytes_init(s, NULL, 256);

    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    if (crypto_sign_keypair(pk, sk) != 0) return -1;

    uint8_t sm[4096 + CRYPTO_BYTES + 16];
    unsigned long long smlen = 0;
    if (mlen > 4096) return -2;
    if (crypto_sign(sm, &smlen, msg, mlen, sk) != 0) return -3;
    if (smlen != mlen + CRYPTO_BYTES) return -4;
    if (memcmp(sm, msg, (size_t)mlen) != 0) return -5;

    memcpy(sig, sm + mlen, CRYPTO_BYTES);
    *siglen_out = CRYPTO_BYTES;

    uint8_t out_m[4096 + CRYPTO_BYTES + 16];
    unsigned long long out_mlen = 9999;
    *rc_open_ok = crypto_sign_open(out_m, &out_mlen, sm, smlen, pk);
    if (*rc_open_ok == 0 && (out_mlen != mlen || memcmp(out_m, msg, (size_t)mlen) != 0))
        return -6;
    *rc_verify_ok = crypto_sign_verify(sig, CRYPTO_BYTES, msg, mlen, pk);

    sm[smlen] = 0x00;
    out_mlen = 9999;
    *rc_open_plus1 = crypto_sign_open(out_m, &out_mlen, sm, smlen + 1, pk);

    uint8_t sig_plus1[CRYPTO_BYTES + 1];
    memcpy(sig_plus1, sig, CRYPTO_BYTES);
    sig_plus1[CRYPTO_BYTES] = 0x00;
    *rc_verify_plus1 = crypto_sign_verify(sig_plus1, CRYPTO_BYTES + 1, msg, mlen, pk);
    return 0;
}
"""

ALL_SETS = (
    ("mqom3_cat1_gf16_fast_ct", 128, 0, "I", "CORRELATED_TREE"),
    ("mqom3_cat1_gf16_fast_ot", 128, 1, "I", "ONE_TREE"),
    ("mqom3_cat3_gf16_fast_ct", 192, 0, "III", "CORRELATED_TREE"),
    ("mqom3_cat3_gf16_fast_ot", 192, 1, "III", "ONE_TREE"),
    ("mqom3_cat5_gf16_fast_ct", 256, 0, "V", "CORRELATED_TREE"),
    ("mqom3_cat5_gf16_fast_ot", 256, 1, "V", "ONE_TREE"),
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def install_numba_stub_if_missing() -> bool:
    try:
        import numba  # noqa: F401
        return True
    except ImportError:
        pass
    stub = types.ModuleType("numba")

    def _noop_decorator(func=None, *args, **kwargs):
        if callable(func):
            return func
        return lambda fn: fn

    stub.jit = _noop_decorator
    stub.njit = _noop_decorator
    sys.modules["numba"] = stub
    return False


def install_joblib_stub_if_missing() -> bool:
    try:
        import joblib  # noqa: F401
        return True
    except ImportError:
        pass
    stub = types.ModuleType("joblib")
    stub.Parallel = lambda *args, **kwargs: (lambda gen: list(gen))
    stub.delayed = lambda fn: fn
    sys.modules["joblib"] = stub
    return False


def build_c_helper(cc: str, work: Path, set_name: str, sec: int, ot_flag: int) -> Path:
    sdir = C_REF / set_name
    helper_c = work / f"helper_{set_name}.c"
    helper_c.write_text(C_HELPER)
    out_so = work / f"lib_{set_name}.so"
    incs = [
        f"-I{sdir}", f"-I{sdir}/sha3", f"-I{sdir}/sha3/opt64",
        f"-I{sdir}/rijndael", f"-I{sdir}/ggm_tree", f"-I{sdir}/blc",
        f"-I{sdir}/piop", f"-I{sdir}/fields", f"-I{sdir}/fields_bitsliced",
    ]
    defs = [
        "-DNDEBUG", "-DFIELDS_REF", "-DRIJNDAEL_TABLE", "-DNO_MISALIGNED_ACCESSES",
        '-DKECCAK_PLATFORM="opt64"', f"-DMQOM3_PARAM_SECURITY={sec}",
        "-DMQOM3_PARAM_BASE_FIELD=4", "-DMQOM3_PARAM_TRADEOFF=0",
        f"-DMQOM3_PARAM_OT_VARIANT={ot_flag}",
    ]
    cmd = [
        cc, "-O2", "-fPIC", "-shared", "-Wl,-Bsymbolic", *defs, *incs,
        str(helper_c), *[str(sdir / s) for s in C_SOURCES],
        "-lcrypto", "-o", str(out_so),
    ]
    subprocess.run(cmd, check=True, capture_output=True)
    return out_so


def run_set_worker(args_tuple: tuple[str, str, int, int, str, str, str]) -> dict:
    cc, work_s, sec, ot_flag, cat_name, var_name, set_name = args_tuple
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    sys.dont_write_bytecode = True
    work = Path(work_s)
    has_numba = install_numba_stub_if_missing()
    has_joblib = install_joblib_stub_if_missing()
    for p in (str(PY_REF / "kats"), str(PY_REF)):
        if p not in sys.path:
            sys.path.insert(0, p)
    from mqom import Category, MQOM3, MQOM3Parameters, TradeOff, Variant  # type: ignore
    from mqom.field import F2to8  # type: ignore
    from mqom.parsing import ByteStrFrmt, MatrixFrmt, parse as mod_parse  # type: ignore
    from kats import pqcgenkat_sign  # type: ignore

    so_path = build_c_helper(cc, work, set_name, sec, ot_flag)
    lib = ctypes.CDLL(str(so_path))
    u64p = ctypes.POINTER(ctypes.c_uint64)
    ip = ctypes.POINTER(ctypes.c_int)
    bp = ctypes.POINTER(ctypes.c_ubyte)
    lib.mqom6_sizes.argtypes = [u64p, u64p, u64p]
    lib.mqom6_sign_and_check.argtypes = [bp, bp, ctypes.c_uint64, bp, bp, u64p, ip, ip, ip, ip]

    pk_sz, sk_sz, sig_sz = ctypes.c_uint64(), ctypes.c_uint64(), ctypes.c_uint64()
    assert lib.mqom6_sizes(ctypes.byref(pk_sz), ctypes.byref(sk_sz), ctypes.byref(sig_sz)) == 0

    msg = b"MQOM-6 Python reference verifier suffix-malleability witness"
    seed = bytes((0x41 + i) & 0xFF for i in range(48))
    pk_b = (ctypes.c_ubyte * pk_sz.value)()
    sig_b = (ctypes.c_ubyte * sig_sz.value)()
    siglen = ctypes.c_uint64()
    rc_oo, rc_vo, rc_op1, rc_vp1 = ctypes.c_int(), ctypes.c_int(), ctypes.c_int(), ctypes.c_int()
    rc = lib.mqom6_sign_and_check(
        (ctypes.c_ubyte * 48).from_buffer_copy(seed),
        (ctypes.c_ubyte * len(msg)).from_buffer_copy(msg),
        len(msg), pk_b, sig_b, ctypes.byref(siglen),
        ctypes.byref(rc_oo), ctypes.byref(rc_vo), ctypes.byref(rc_op1), ctypes.byref(rc_vp1),
    )
    assert rc == 0 and siglen.value == sig_sz.value
    pk_bytes, sig_bytes = bytes(pk_b), bytes(sig_b)

    params = MQOM3Parameters.get(getattr(Category, cat_name), 16, TradeOff.FAST, getattr(Variant, var_name))
    inst = MQOM3(params, lambda n: bytes(n))

    py_orig = inst.verify(pk_bytes, msg, sig_bytes)
    py_plus1 = inst.verify(pk_bytes, msg, sig_bytes + b"\x00")
    py_plus16 = inst.verify(pk_bytes, msg, sig_bytes + b"\xde\xad\xbe\xef" * 4)
    bad_msg = msg[:-1] + bytes([msg[-1] ^ 1])
    py_bad_msg = inst.verify(pk_bytes, bad_msg, sig_bytes)

    trunc_assert = False
    try:
        inst.verify(pk_bytes, msg, sig_bytes[:-1])
    except AssertionError:
        trunc_assert = True

    pk_extra = pk_bytes + b"\xca\xfe\xba\xbe"
    pk_parse_ignores = (inst.pk_format.parse(pk_extra) == inst.pk_format.parse(pk_bytes))
    mat_parse_ignores = (MatrixFrmt(F2to8, 1, len(pk_bytes)).parse(pk_extra) == MatrixFrmt(F2to8, 1, len(pk_bytes)).parse(pk_bytes))
    mod_parse_ignores = (mod_parse(pk_extra, ByteStrFrmt(len(pk_bytes))) == [pk_bytes])
    py_pk_extra_verify = inst.verify(pk_extra, msg, sig_bytes)

    # Item 5: kats/pqcgenkat_sign.py:crypto_sign_open ignores scheme.verify() return value
    forged_msg = b"MQOM-6 all-zero forged signature witness"
    zero_sig = bytes(inst.get_signature_bytesize())
    py_verify_allzero = inst.verify(pk_bytes, forged_msg, zero_sig)
    kat_open_valid_ok = (pqcgenkat_sign.crypto_sign_open(inst, pk_bytes, msg + sig_bytes) == msg)
    try:
        kat_open_forged_ret = pqcgenkat_sign.crypto_sign_open(inst, pk_bytes, forged_msg + zero_sig)
        kat_open_accepts_allzero = (kat_open_forged_ret == forged_msg)
    except Exception:
        kat_open_accepts_allzero = False
    kat_open_short_raises = False
    try:
        pqcgenkat_sign.crypto_sign_open(inst, pk_bytes, zero_sig[:-1])
    except Exception:
        kat_open_short_raises = True

    return {
        "set": set_name,
        "numba_available": has_numba,
        "joblib_available": has_joblib,
        "c_open_ok": rc_oo.value == 0,
        "c_verify_ok": rc_vo.value == 0,
        "c_open_plus1_rejected": rc_op1.value == -1,
        "c_verify_plus1_rejected": rc_vp1.value == -1,
        "py_verify_orig": py_orig is True,
        "py_verify_plus1_accepted": py_plus1 is True,
        "py_verify_plus16_accepted": py_plus16 is True,
        "py_verify_tampered_msg_rejected": py_bad_msg is False,
        "py_trunc_raises_assertion_error": trunc_assert,
        "py_pk_format_ignores_trailing": pk_parse_ignores,
        "py_matrix_format_ignores_trailing": mat_parse_ignores,
        "py_module_parse_ignores_trailing": mod_parse_ignores,
        "py_verify_pk_extra_rejected": py_pk_extra_verify is False,
        "py_verify_allzero_rejected": py_verify_allzero is False,
        "pqcgenkat_open_valid_ok": kat_open_valid_ok,
        "pqcgenkat_open_accepts_allzero_forged": kat_open_accepts_allzero,
        "pqcgenkat_open_rejects_short": kat_open_short_raises,
        "pk_hex": pk_bytes.hex(),
        "sig_hex": sig_bytes.hex(),
        "msg_hex": msg.hex(),
    }


def check_vector_and_repaired(work: Path, sample_cat1: dict) -> dict:
    install_numba_stub_if_missing()
    if str(PY_REF) not in sys.path:
        sys.path.insert(0, str(PY_REF))
    from mqom.field import F2, F2to4  # type: ignore
    from mqom.parsing import VectorFrmt  # type: ignore

    # Unmodified VectorFrmt.parse bug on non-byte-aligned zero-padded vectors
    bug_cases = [
        ("GF(2) len=5", F2, 5, b"\x1f"),
        ("GF(2) len=7", F2, 7, b"\x7f"),
        ("GF(16) len=1", F2to4, 1, b"\x0f"),
    ]
    unmod_nonaligned_fail = True
    for _, fld, length, raw in bug_cases:
        try:
            VectorFrmt(fld, length).parse(raw)
            unmod_nonaligned_fail = False
        except AssertionError:
            pass
    unmod_aligned_pass = (
        len(VectorFrmt(F2, 8).parse(b"\xff")) == 8
        and len(VectorFrmt(F2to4, 2).parse(b"\xff")) == 2
    )

    # Build repaired temporary copy of mqom/ and kats/
    rep_root = work / "repaired_pyref"
    shutil.copytree(PY_REF / "mqom", rep_root / "mqom")
    shutil.copytree(PY_REF / "kats", rep_root / "kats")
    p_file = rep_root / "mqom/parsing.py"
    p_txt = p_file.read_text()
    old_vec = "assert bitstr[self._length * self._field.bitsize:] == '0'*(self.get_bytesize()-self._length * self._field.bitsize)"
    new_vec = "assert bitstr[self._length * self._field.bitsize:] == '0'*(8*self.get_bytesize()-self._length * self._field.bitsize)"
    old_mat = "    def parse(self, bytestr):\n        row_byte_size = self.row_format.get_bytesize()"
    new_mat = "    def parse(self, bytestr):\n        assert len(bytestr) == self.get_bytesize()\n        row_byte_size = self.row_format.get_bytesize()"
    old_arr = "        return data\n\ndef parse(bytestr, *args):"
    new_arr = "        assert len(bytestr) == 0\n        return data\n\ndef parse(bytestr, *args):"
    old_mod = "        data.append(arg.parse(ser_data))\n    return data"
    new_mod = "        data.append(arg.parse(ser_data))\n    assert len(bytestr) == 0\n    return data"
    for o, n in ((old_vec, new_vec), (old_mat, new_mat), (old_arr, new_arr), (old_mod, new_mod)):
        assert p_txt.count(o) == 1
        p_txt = p_txt.replace(o, n, 1)
    p_file.write_text(p_txt)

    m_file = rep_root / "mqom/mqom.py"
    m_txt = m_file.read_text()
    old_v = "    def verify(self, pk, msg, sig):\n        \"\"\" MQOM3 -- Verification Algorithm \"\"\"\n        par = self.params"
    new_v = (
        "    def verify(self, pk, msg, sig):\n"
        "        \"\"\" MQOM3 -- Verification Algorithm \"\"\"\n"
        "        if len(pk) != self.get_public_key_bytesize() or len(sig) != self.get_signature_bytesize():\n"
        "            return False\n"
        "        par = self.params"
    )
    assert m_txt.count(old_v) == 1
    m_file.write_text(m_txt.replace(old_v, new_v, 1))

    k_file = rep_root / "kats/pqcgenkat_sign.py"
    k_txt = k_file.read_text()
    old_k = "    scheme.verify(pk, msg, sig)\n    return msg"
    new_k = "    if not scheme.verify(pk, msg, sig):\n        raise Exception('Invalid signature')\n    return msg"
    assert k_txt.count(old_k) == 1
    k_file.write_text(k_txt.replace(old_k, new_k, 1))

    # Run repaired checks in a clean subprocess so imports are isolated
    probe = work / "check_repaired.py"
    probe.write_text(
        "import os, sys, types\n"
        "os.environ['PYTHONDONTWRITEBYTECODE'] = '1'\n"
        "sys.dont_write_bytecode = True\n"
        "try:\n"
        "    import numba\n"
        "except ImportError:\n"
        "    s = types.ModuleType('numba')\n"
        "    s.jit = s.njit = lambda f=None, *a, **k: f if callable(f) else (lambda g: g)\n"
        "    sys.modules['numba'] = s\n"
        "try:\n"
        "    import joblib\n"
        "except ImportError:\n"
        "    j = types.ModuleType('joblib')\n"
        "    j.Parallel = lambda *a, **k: (lambda g: list(g))\n"
        "    j.delayed = lambda f: f\n"
        "    sys.modules['joblib'] = j\n"
        f"sys.path.insert(0, {str(rep_root / 'kats')!r})\n"
        f"sys.path.insert(0, {str(rep_root)!r})\n"
        "from mqom import Category, MQOM3, MQOM3Parameters, TradeOff, Variant\n"
        "from mqom.field import F2, F2to4\n"
        "from mqom.parsing import VectorFrmt\n"
        "from kats import pqcgenkat_sign\n"
        f"pk = bytes.fromhex({sample_cat1['pk_hex']!r})\n"
        f"sig = bytes.fromhex({sample_cat1['sig_hex']!r})\n"
        f"msg = bytes.fromhex({sample_cat1['msg_hex']!r})\n"
        "inst = MQOM3(MQOM3Parameters.get(Category.I, 16, TradeOff.FAST, Variant.CORRELATED_TREE), lambda n: bytes(n))\n"
        "assert pqcgenkat_sign.crypto_sign_open(inst, pk, msg + sig) == msg\n"
        "assert inst.verify(pk, msg, sig + b'\\x00') is False\n"
        "assert inst.verify(pk, msg, sig + b'\\xde\\xad\\xbe\\xef'*4) is False\n"
        "assert inst.verify(pk, msg, sig[:-1]) is False\n"
        "forged_rejected = False\n"
        "try:\n"
        "    pqcgenkat_sign.crypto_sign_open(inst, pk, b'forged' + bytes(inst.get_signature_bytesize()))\n"
        "except Exception:\n"
        "    forged_rejected = True\n"
        "assert forged_rejected\n"
        "assert len(VectorFrmt(F2, 5).parse(b'\\x1f')) == 5\n"
        "assert len(VectorFrmt(F2, 7).parse(b'\\x7f')) == 7\n"
        "assert len(VectorFrmt(F2to4, 1).parse(b'\\x0f')) == 1\n"
        "bad_pad_rejected = False\n"
        "try:\n"
        "    VectorFrmt(F2, 5).parse(b'\\xff')\n"
        "except AssertionError:\n"
        "    bad_pad_rejected = True\n"
        "assert bad_pad_rejected\n"
    )
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    r = subprocess.run([sys.executable, "-B", str(probe)], capture_output=True, text=True, env=env)
    return {
        "unmod_nonaligned_vector_raises_assertion": unmod_nonaligned_fail,
        "unmod_aligned_vector_passes": unmod_aligned_pass,
        "repaired_control_passed": r.returncode == 0,
        "repaired_stderr": r.stderr.strip(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce MQOM-6 Python reference verifier suffix malleability")
    ap.add_argument("--all-cats", action="store_true", help="Run all 6 Cat 1/3/5 gf16_fast CT and OT sets")
    ap.add_argument("--json", action="store_true", help="Print JSON summary")
    ap.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    # Check required Python deps (numpy + pycryptodome)
    for mod in ("numpy", "Crypto"):
        try:
            importlib.import_module(mod)
        except ModuleNotFoundError:
            print(f"SKIP: missing Python dependency '{mod}' for MQOM Python reference")
            return 77

    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        print("SKIP: no C compiler found")
        return 77

    t0 = time.monotonic()
    pinned_ok = all(sha256_file(PY_REF / rel) == h for rel, h in PINNED.items())
    assert pinned_ok, "Pinned MQOM Python source hash mismatch"
    kat_lines = (PY_REF / "kats/pqcgenkat_sign.py").read_text().splitlines()
    kat_open_commented_out = (
        kat_lines[24].strip() == "scheme.verify(pk, msg, sig)"
        and kat_lines[25].strip() == "return msg"
        and kat_lines[56].strip() == "#msg2 = crypto_sign_open(scheme, pk, sm)"
        and kat_lines[60].strip() == "#assert msg == msg2"
    )

    selected = ALL_SETS if args.all_cats else ALL_SETS[:2]

    with tempfile.TemporaryDirectory(prefix="mqom6_") as td:
        work = Path(td)
        ssl_c = work / "ssl_probe.c"
        ssl_c.write_text("#include <openssl/evp.h>\nint main(void){return 0;}\n")
        if subprocess.run([cc, str(ssl_c), "-lcrypto", "-o", str(work / "ssl_probe")], capture_output=True).returncode != 0:
            print("SKIP: OpenSSL development headers/libcrypto unavailable")
            return 77

        tasks = [(cc, str(work), sec, ot, cat, var, name) for name, sec, ot, cat, var in selected]
        with ProcessPoolExecutor(max_workers=len(tasks)) as pool:
            set_results = list(pool.map(run_set_worker, tasks))

        vec_rep = check_vector_and_repaired(work, set_results[0])

    def _set_ok(r: dict) -> bool:
        return all(r[k] for k in (
            "c_open_ok", "c_verify_ok", "c_open_plus1_rejected", "c_verify_plus1_rejected",
            "py_verify_orig", "py_verify_plus1_accepted", "py_verify_plus16_accepted",
            "py_verify_tampered_msg_rejected", "py_trunc_raises_assertion_error",
            "py_pk_format_ignores_trailing", "py_matrix_format_ignores_trailing",
            "py_module_parse_ignores_trailing", "py_verify_pk_extra_rejected",
            "py_verify_allzero_rejected", "pqcgenkat_open_valid_ok",
            "pqcgenkat_open_accepts_allzero_forged", "pqcgenkat_open_rejects_short",
        ))

    sets_passed = sum(1 for r in set_results if _set_ok(r))
    all_ok = (
        pinned_ok
        and kat_open_commented_out
        and sets_passed == len(selected)
        and vec_rep["unmod_nonaligned_vector_raises_assertion"]
        and vec_rep["unmod_aligned_vector_passes"]
        and vec_rep["repaired_control_passed"]
    )

    clean_sets = [{k: v for k, v in r.items() if not k.endswith("_hex")} for r in set_results]
    summary = {
        "candidate": CANDIDATE,
        "status": "PASS" if all_ok else "FAIL",
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "pinned_hashes_ok": pinned_ok,
        "kat_open_commented_out_in_execute_one_kat_sig": kat_open_commented_out,
        "sets_confirmed": f"{sets_passed}/{len(selected)}",
        "sets": clean_sets,
        "vector_and_repaired": vec_rep,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"{summary['status']} {CANDIDATE}: pinned=OK, sets={summary['sets_confirmed']}, "
            f"pqcgenkat_open_allzero=ACCEPTED, "
            f"vector_bug={vec_rep['unmod_nonaligned_vector_raises_assertion']}, "
            f"repaired_control={vec_rep['repaired_control_passed']} ({summary['elapsed_seconds']}s)"
        )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
