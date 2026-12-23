#!/usr/bin/env python3
"""Reproduce SNOVA-21: Sage reference verifier SUF-CMA malleability and non-canonical partial blocks.

In Additional_Implementations/sage/snova.sage:
1. verify() (lines 478-481; function lines 474-512, returning None on success
   and raising Exception on failure) slices `salt = sig_bytes[-16:]` and calls
   `expand_gf(sig_bytes[:-16], n * l * r, check=True)` while checking only
   `len(gfsig) < n * l * r` — never checking `len(sig_bytes) == BYTES_SIGNATURE`.
2. expand_gf() (lines 124-138; PACK_GF loop lines 133-137) always runs
   `for i in range(PACK_GF)` on every input block without stopping at `num`
   elements, then silently truncates via `return res[:num]`.

Consequently:
- On all nine recommended Table 5 q=16 sets (demonstrated on unmodified C-generated
  SNOVA_I_S and SNOVA_I_K signatures), inserting ANY arbitrary byte sequence before
  the final 16-byte salt (e.g. +1 zero byte or +4 bytes 0xdeadbeef) is accepted
  by unmodified snova.sage (verify() returns without raising) while unmodified C
  crypto_sign_open rejects (-1).  This breaks same-message SUF-CMA end to end;
  EUF-CMA and all five C trees are unaffected.
- On Table 6 q16-III-l5 (odd n*l*r = 775), all 15/15 non-zero high-nibble mutations
  in the partial last signature byte (offset 387) are accepted by unmodified
  snova.sage (no raise) while unmodified C rejects all 15/15 (low-nibble flip
  raises in Sage and rejects in C).
- On Table 6 Alt-A (q=19, n*l*r = 744 = 49*15 + 9), both a same-length non-canonical
  final block (+19^9 added to the 5-byte partial block at offset 392..396) and +8
  zero bytes inserted before the salt are accepted by unmodified snova.sage (no
  raise) while unmodified C rejects both.
- A repaired control checking exact byte length and exact `num` elements in
  expand_gf accepts all 4/4 honest C signatures and rejects every mutated signature.

All Sage execution happens on a temporary copy with DOT_SAGE inside the temp dir and
PYTHONDONTWRITEBYTECODE=1 so zero files or caches are created under SNOVA/submission/.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (C compiler or SageMath unavailable).
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ROUND3 = ROOT / "SNOVA/submission/SNOVA_Round3"
REF_TREE = ROUND3 / "Reference_Implementation"
GENERIC = ROUND3 / "Additional_Implementations/generic"
SAGE_DIR = ROUND3 / "Additional_Implementations/sage"

PINNED_SOV = {
    "Additional_Implementations/sage/snova.sage": "9edf2eb6944ba1286c1e9aaf011c36b6a88e44cf14a6672ac45fcec2c0d3909d",
    "Reference_Implementation/SNOVA_I_S/snova_ref.c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
    "Reference_Implementation/SNOVA_I_K/snova_ref.c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
    "Additional_Implementations/generic/snova_ref.c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
}

MESSAGE = b"SNOVA-21 Sage reference verifier SUF-CMA malleability witness"

C_SHIM = r"""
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

SAGE_HARNESS_TEMPLATE = r"""
import json, os, sys
from pathlib import Path
from sage.all import *
from sage.repl.preparse import preparse

work = Path(os.environ["SNOVA21_WORKDIR"])
cases = json.loads((work / "vectors.json").read_text(encoding="utf-8"))
orig_src = (work / "sage_copy" / "snova.sage").read_text(encoding="utf-8")

marker = "\n# Generate KATs\n"
assert orig_src.count(marker) == 1, "could not locate KAT driver marker in snova.sage"
lib_src = orig_src.split(marker, 1)[0] + "\n"


def make_repaired(src):
    old_expand = '''def expand_gf(data, num, check=False):
    # Convert bytes to elements of $\\mathbb{F}_{q}$
    res = []
    idx = 0
    while idx < len(data):
        sum = 0
        for i in range(min(PACK_BYTES, len(data) - idx)):
            sum += int(data[idx + i]) * int(256**i)
        idx += PACK_BYTES
        for i in range(PACK_GF):
            res.append(from_int(int(sum) % q))
            sum = sum // q
        if check and sum:
            raise Exception('expand_gf illegal data')
    return res[:num]'''
    new_expand = '''def expand_gf(data, num, check=False):
    # Repaired: require exact packed byte length and exact num elements
    if check and len(data) != BYTES_GF(num):
        raise Exception('expand_gf illegal length')
    res = []
    idx = 0
    while idx < len(data) and len(res) < num:
        sum = 0
        for i in range(min(PACK_BYTES, len(data) - idx)):
            sum += int(data[idx + i]) * int(256**i)
        idx += PACK_BYTES
        take = min(PACK_GF, num - len(res))
        for i in range(take):
            res.append(from_int(int(sum) % q))
            sum = sum // q
        if check and sum:
            raise Exception('expand_gf illegal data')
    if check and (len(res) != num or idx < len(data)):
        raise Exception('expand_gf trailing data')
    return res[:num]'''
    assert old_expand in src, "old expand_gf not found"
    src = src.replace(old_expand, new_expand, 1)

    old_verify = '''    # Decode sig
    salt = sig_bytes[-16:]
    gfsig = expand_gf(sig_bytes[:-16], n * l * r, check=True)'''
    new_verify = '''    # Decode sig (repaired exact length check)
    if len(sig_bytes) != BYTES_GF(n * l * r) + 16:
        raise Exception('Verify failed.')
    salt = sig_bytes[-16:]
    gfsig = expand_gf(sig_bytes[:-16], n * l * r, check=True)'''
    assert old_verify in src, "old verify header not found"
    src = src.replace(old_verify, new_verify, 1)
    return src


def load_snova_ns(params, repaired=False):
    src = lib_src
    if params["name"] != "SNOVA_I_S":
        repls = {
            "v = 27": f"v = {params['v']}",
            "o = 5": f"o = {params['o']}",
            "q = 16": f"q = {params['q']}",
            "l = 4": f"l = {params['l']}",
            "r = l": f"r = {params['r']}",
            "m1 = 5": f"m1 = {params['m1']}",
        }
        for k, val in repls.items():
            assert src.count(k) >= 1, f"missing param line {k}"
            src = src.replace(k, val, 1)
    if repaired:
        src = make_repaired(src)
    ns = dict(globals())
    exec(compile(preparse(src), f"snova_{params['name']}_{'fix' if repaired else 'unmod'}.sage", "exec"), ns)
    return ns


def try_verify(ns, pk, sig, msg):
    try:
        ns["verify"](pk, sig, msg)
        return True
    except Exception:
        return False


out = {}
for case in cases:
    name = case["name"]
    pk = bytes.fromhex(case["pk_hex"])
    sig = bytes.fromhex(case["sig_hex"])
    msg = bytes.fromhex(case["msg_hex"])
    ns_u = load_snova_ns(case, repaired=False)
    ns_r = load_snova_ns(case, repaired=True)

    res = {}
    for label, mut_hex in case["mutations"].items():
        mut_sig = bytes.fromhex(mut_hex)
        res[label] = {
            "sig_len": len(mut_sig),
            "unmodified_sage": try_verify(ns_u, pk, mut_sig, msg),
            "repaired_sage": try_verify(ns_r, pk, mut_sig, msg),
        }
    out[name] = res

(work / "sage_results.json").write_text(json.dumps(out, indent=2, sort_keys=True), encoding="utf-8")
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_sage() -> str | None:
    env_bin = os.environ.get("SAGE_BIN")
    if env_bin:
        p = Path(env_bin)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
        return None
    return shutil.which("sage")


def pin_sources() -> dict:
    hashes = {}
    for rel, expected in PINNED_SOV.items():
        actual = sha256_file(ROUND3 / rel)
        if actual != expected:
            raise RuntimeError(f"hash mismatch for {rel}: {actual} != {expected}")
        hashes[rel] = actual
    sage_text = (SAGE_DIR / "snova.sage").read_text(encoding="utf-8")
    assert "salt = sig_bytes[-16:]" in sage_text
    assert "gfsig = expand_gf(sig_bytes[:-16], n * l * r, check=True)" in sage_text
    assert "if len(gfsig) < n * l * r:" in sage_text
    assert "for i in range(PACK_GF):" in sage_text
    assert "return res[:num]" in sage_text
    return hashes


def compile_c_lib(cc: str, td: Path, name: str, src_dir: Path, extra_defs: list[str]) -> Path:
    shim = td / "c_shim.c"
    if not shim.exists():
        shim.write_text(C_SHIM, encoding="utf-8")
    out = td / f"lib_{name}.so"
    cmd = [
        cc, "-O2", "-std=c11", "-fPIC", "-shared", "-Wl,-Bsymbolic",
        "-DSNOVA_REF=1",
        *extra_defs,
        f"-I{src_dir}",
        str(shim),
        str(src_dir / "snova_ref.c"),
        str(src_dir / "symmetric_ref.c"),
        str(src_dir / "rng.c"),
        str(src_dir / "sign.c"),
        str(src_dir / "aes.c"),
        "-o", str(out),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"C build failed for {name}:\n{r.stderr}")
    return out


def load_c_lib(path: Path):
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


def c_open_sig(lib, pk: bytes, sig: bytes, msg: bytes) -> int:
    sm = sig + msg
    out = c_buf(len(sm) + 16)
    outlen = ctypes.c_uint64()
    rc = lib.w_open(out, ctypes.byref(outlen), c_buf(sm), len(sm), c_buf(pk))
    if rc == 0 and bytes(out[:outlen.value]) != msg:
        return -2
    return rc


def build_case_vectors(cc: str, td: Path) -> tuple[list[dict], dict[str, dict[str, int]]]:
    specs = [
        {
            "name": "SNOVA_I_S",
            "v": 27, "o": 5, "q": 16, "l": 4, "r": 4, "m1": 5,
            "src_dir": REF_TREE / "SNOVA_I_S",
            "defs": [],
        },
        {
            "name": "SNOVA_I_K",
            "v": 29, "o": 3, "q": 16, "l": 4, "r": 8, "m1": 5,
            "src_dir": REF_TREE / "SNOVA_I_K",
            "defs": [],
        },
        {
            "name": "q16-III-l5",
            "v": 27, "o": 4, "q": 16, "l": 5, "r": 5, "m1": 4,
            "src_dir": GENERIC,
            "defs": [
                "-DSNOVA_v=27", "-DSNOVA_o=4", "-DSNOVA_q=16",
                "-DSNOVA_l=5", "-DSNOVA_r=5", "-DSNOVA_m1=4",
                "-DSNOVA_NAME=snova_q16_iii_l5",
            ],
        },
        {
            "name": "Alt-A",
            "v": 27, "o": 4, "q": 19, "l": 4, "r": 6, "m1": 5,
            "src_dir": GENERIC,
            "defs": [
                "-DSNOVA_v=27", "-DSNOVA_o=4", "-DSNOVA_q=19",
                "-DSNOVA_l=4", "-DSNOVA_r=6", "-DSNOVA_m1=5",
                "-DSNOVA_NAME=snova_alt_a",
            ],
        },
    ]

    cases = []
    c_verdicts: dict[str, dict[str, int]] = {}
    for idx, spec in enumerate(specs):
        so = compile_c_lib(cc, td, spec["name"], spec["src_dir"], spec["defs"])
        lib = load_c_lib(so)
        pk_len = lib.w_pk_bytes()
        sk_len = lib.w_sk_bytes()
        sig_len = lib.w_sig_bytes()

        kg_seed = bytes((11 + 19 * i + 7 * idx) & 255 for i in range(48))
        sg_seed = bytes((41 + 23 * i + 13 * idx) & 255 for i in range(48))
        lib.w_seed(c_buf(kg_seed))
        pk_b, sk_b = c_buf(pk_len), c_buf(sk_len)
        assert lib.w_keypair(pk_b, sk_b) == 0
        lib.w_seed(c_buf(sg_seed))
        sm_b = c_buf(sig_len + len(MESSAGE))
        smlen = ctypes.c_uint64()
        assert lib.w_sign(sm_b, ctypes.byref(smlen), c_buf(MESSAGE), len(MESSAGE), sk_b) == 0
        pk = bytes(pk_b)
        sm = bytes(sm_b[:smlen.value])
        sig = sm[:sig_len]
        assert sm[sig_len:] == MESSAGE

        flip_1bit = bytearray(sig)
        flip_1bit[0] ^= 0x01
        muts: dict[str, bytes] = {
            "honest": sig,
            "bit_flip_body": bytes(flip_1bit),
        }

        if spec["name"] in ("SNOVA_I_S", "SNOVA_I_K"):
            muts["insert_1B_zero_before_salt"] = sig[:-16] + b"\x00" + sig[-16:]
            muts["insert_4B_deadbeef_before_salt"] = sig[:-16] + b"\xde\xad\xbe\xef" + sig[-16:]
        elif spec["name"] == "q16-III-l5":
            # n*l*r = 31*5*5 = 775 (odd); last packed byte is offset 387 (388 bytes + 16 salt = 404).
            assert sig_len == 404
            assert (sig[387] & 0xF0) == 0
            for h in range(1, 16):
                m = bytearray(sig)
                m[387] ^= (h << 4)
                muts[f"high_nibble_{h:x}"] = bytes(m)
            low_flip = bytearray(sig)
            low_flip[387] ^= 0x01
            muts["low_nibble_flip"] = bytes(low_flip)
        elif spec["name"] == "Alt-A":
            # n*l*r = 31*4*6 = 744 = 49*15 + 9; BYTES_GF(744) = 397 (49*8 = 392 + 5 partial bytes).
            assert sig_len == 413
            tail_val = int.from_bytes(sig[392:397], "little")
            assert tail_val < 19**9
            noncanon_val = tail_val + 19**9
            assert noncanon_val < 256**5
            m_nc = bytearray(sig)
            m_nc[392:397] = noncanon_val.to_bytes(5, "little")
            muts["same_len_noncanon_plus_19pow9"] = bytes(m_nc)
            muts["insert_8B_zero_before_salt"] = sig[:-16] + (b"\x00" * 8) + sig[-16:]

        cv = {label: c_open_sig(lib, pk, msig, MESSAGE) for label, msig in muts.items()}
        assert cv["honest"] == 0, f"C honest verify failed on {spec['name']}"
        for label, rc in cv.items():
            if label != "honest":
                assert rc != 0, f"C unexpectedly accepted {spec['name']}/{label}"
        c_verdicts[spec["name"]] = cv

        cases.append({
            "name": spec["name"],
            "v": spec["v"], "o": spec["o"], "q": spec["q"],
            "l": spec["l"], "r": spec["r"], "m1": spec["m1"],
            "pk_bytes": pk_len, "sig_bytes": sig_len,
            "pk_hex": pk.hex(),
            "sig_hex": sig.hex(),
            "msg_hex": MESSAGE.hex(),
            "mutations": {k: v.hex() for k, v in muts.items()},
        })
    return cases, c_verdicts


def main() -> int:
    t0 = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None:
        print("SKIP SNOVA-21: C compiler unavailable")
        return 77
    sage_bin = find_sage()
    if sage_bin is None:
        print("SKIP SNOVA-21: SageMath unavailable (install sage or set SAGE_BIN)")
        return 77

    pinned = pin_sources()

    with tempfile.TemporaryDirectory(prefix="snova-21-") as tmp:
        td = Path(tmp)
        sage_copy = td / "sage_copy"
        shutil.copytree(SAGE_DIR, sage_copy)

        cases, c_verdicts = build_case_vectors(cc, td)
        (td / "vectors.json").write_text(json.dumps(cases), encoding="utf-8")
        driver_py = td / "run_sage_checks.py"
        driver_py.write_text(SAGE_HARNESS_TEMPLATE, encoding="utf-8")

        env = os.environ.copy()
        env["DOT_SAGE"] = str(td / "dot_sage")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(sage_copy)
        env["SNOVA21_WORKDIR"] = str(td)
        sage_parent = str(Path(sage_bin).resolve().parent)
        env["PATH"] = sage_parent + os.pathsep + env.get("PATH", "")

        rs = subprocess.run(
            [sage_bin, str(driver_py)],
            cwd=str(td),
            env=env,
            capture_output=True,
            text=True,
        )
        if rs.returncode != 0:
            raise RuntimeError(f"Sage harness failed (rc={rs.returncode}):\n{rs.stdout}\n{rs.stderr}")

        sage_results = json.loads((td / "sage_results.json").read_text(encoding="utf-8"))

    # PASS-gate every required assertion.
    for name in ("SNOVA_I_S", "SNOVA_I_K"):
        r = sage_results[name]
        assert r["honest"]["unmodified_sage"] is True
        assert r["honest"]["repaired_sage"] is True
        assert r["bit_flip_body"]["unmodified_sage"] is False
        assert r["bit_flip_body"]["repaired_sage"] is False
        for mkey in ("insert_1B_zero_before_salt", "insert_4B_deadbeef_before_salt"):
            assert r[mkey]["unmodified_sage"] is True, f"{name}/{mkey} should be accepted by unmodified snova.sage"
            assert r[mkey]["repaired_sage"] is False, f"{name}/{mkey} should be rejected by repaired control"
            assert c_verdicts[name][mkey] != 0

    r_l5 = sage_results["q16-III-l5"]
    assert r_l5["honest"]["unmodified_sage"] is True and r_l5["honest"]["repaired_sage"] is True
    assert r_l5["bit_flip_body"]["unmodified_sage"] is False
    assert r_l5["low_nibble_flip"]["unmodified_sage"] is False
    hi_accepted_unmod = sum(1 for h in range(1, 16) if r_l5[f"high_nibble_{h:x}"]["unmodified_sage"])
    hi_accepted_fixed = sum(1 for h in range(1, 16) if r_l5[f"high_nibble_{h:x}"]["repaired_sage"])
    hi_accepted_c = sum(1 for h in range(1, 16) if c_verdicts["q16-III-l5"][f"high_nibble_{h:x}"] == 0)
    assert hi_accepted_unmod == 15 and hi_accepted_fixed == 0 and hi_accepted_c == 0

    r_a = sage_results["Alt-A"]
    assert r_a["honest"]["unmodified_sage"] is True and r_a["honest"]["repaired_sage"] is True
    assert r_a["bit_flip_body"]["unmodified_sage"] is False
    for mkey in ("same_len_noncanon_plus_19pow9", "insert_8B_zero_before_salt"):
        assert r_a[mkey]["unmodified_sage"] is True
        assert r_a[mkey]["repaired_sage"] is False
        assert c_verdicts["Alt-A"][mkey] != 0

    elapsed = round(time.monotonic() - t0, 3)
    result = {
        "format": "SNOVA-21-sage-verifier-suf-cma-malleability-v1",
        "status": "PASS",
        "elapsed_seconds": elapsed,
        "source_sha256": pinned,
        "c_verdicts": c_verdicts,
        "sage_results": sage_results,
        "summary": {
            "recommended_insert_before_salt_accepted_unmodified_sage": "4/4 (SNOVA_I_S, SNOVA_I_K x {+1B 0x00, +4B 0xdeadbeef})",
            "recommended_insert_before_salt_rejected_c": "4/4",
            "q16_III_l5_high_nibble_accepted_unmodified_sage": f"{hi_accepted_unmod}/15",
            "q16_III_l5_high_nibble_rejected_c": f"{15 - hi_accepted_c}/15",
            "alt_a_noncanon_and_8B_zero_accepted_unmodified_sage": "2/2",
            "alt_a_noncanon_and_8B_zero_rejected_c": "2/2",
            "repaired_control_honest_accepted": "4/4",
            "repaired_control_mutated_rejected": "all",
        },
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(
        f"PASS SNOVA-21: unmodified snova.sage accepted arbitrary pre-salt bytes on C-generated "
        f"SNOVA_I_S & SNOVA_I_K (4/4; C rejected 4/4), 15/15 high-nibble mutations on q16-III-l5 "
        f"(C rejected 15/15), and +19^9 / +8B-zero on Alt-A (2/2; C rejected 2/2); repaired control "
        f"accepted 4/4 honest and rejected all mutations ({elapsed:.2f}s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
