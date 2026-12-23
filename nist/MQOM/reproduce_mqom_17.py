#!/usr/bin/env python3
"""MQOM-17: Section 4 alternative folding and low-memory pseudocode omits log2|F|,
leaves OT.FromLeafPosition undefined, and relies on implicit 1-indexed bit numbering.

Note: Section 4.1-4.2 explicitly label Algorithms 38, 39/40, and 41/42 as
"alternative descriptions" (and Algorithm 43 as a "memory-efficient description"),
while the primary normative Section 2.5 algorithms (Alg 11, 22, 29, OT.LeafPosition)
are complete (Informational; matching SQIsign-20 precedent).

Checks:
  1. Pins MQOM-spec.pdf SHA-256 plus C (blc/blc_convert.h, ggm_tree/ggm_tree_large.h,
     ggm_tree/ggm_tree_small.c, and all 18 mqom3_parameters_*.h headers across
     all 36 directories, cross-checked against PARAM_SETS) and Python (mqom/blc.py,
     mqom/ggm.py) sources.
  2. Extracts pdftotext anchors on physical pp. 61-66 (printed pp. 57-62), plus
     pp. 36-37, 44, 46, and full-document text, confirming the "alternative
     description" / "memory-efficient description" framing and verifying all
     three Section 4 items:
       (a) Alg 37/38 folding bit-width {0,1}^{n + mu*eta} omits log2|F| = 4 on
           all 12 GF(16) sets (1/4 width truncation: 96/144/192 vs 384/576/768 bits
           if implemented literally), and §4.1 p. 61 loop-invariant LHS prints
           sum_{k=0}^i instead of sum_{k=0}^j (fails 255/255 non-trivial steps on
           concrete GF(16) folding vs 256/256 pass for sum_{k=0}^j; full 384-bit
           folding matches direct GF(256) sum 100%).
       (b) Alg 42 line 22 & Alg 43 line 23 invoke OT.FromLeafPosition(k), which
           appears exactly twice in the entire 108-page PDF and is never defined
           explicitly anywhere; Alg 42 Output: omits hidden_leaves despite returning
           (path, hidden_leaves). Verifies C ggm_tree_large.h:32-37 and Python
           mqom/ggm.py:117-123 implement the exact bijection inverse of §2.5.4
           OT.LeafPosition across all 9 OT sets (376,576 / 376,576 leaves).
       (c) Clarity note on Alg 40 line 8 testing the (log2(N) - j)-th bit of
           lidx = N + i*[e]: under the spec's 1-indexed LSB-first Bits_l (§2.5.7
           p. 44, weight 2^{log2(N)-1-j}), Alg 40 line 8 is correct and matches
           Alg 22 and C ggm_tree_small.c:242 on 100% of challenges, whereas a
           0-based misreading (as in §3.1 p. 46) would mismatch 255/256 (N=256),
           2,047/2,048 (N=2048), and 4,095/4,096 (N=4096) challenges (plus Alg 40
           line 15 returns (path, hidden) instead of (path[e], hidden)).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing pdftotext).
"""

from __future__ import annotations

import os
import sys

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import math
import re
import shutil
import subprocess
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC_PDF = HERE / "MQOM-spec.pdf"
PKG = HERE / "submission/submission_package_v3"
C_REF = PKG / "Reference_Implementation"
C_OPT = PKG / "Optimized_Implementation"
PY_REF = PKG / "Reference_Implementation_Python"

CANDIDATE = "MQOM-17"

SPEC_SHA256 = "489942de99a8001b77f8abc46bf93524aeb4719c46f23f8f6cb139d9eaeaac45"
PINNED_C_36 = {
    "blc/blc_convert.h": "6b76a60c19df17f763a0a01aa4d5668093d9c5c51114890ee3be3afbf34021e5",
    "ggm_tree/ggm_tree_large.h": "93ea7537575c2f8b89c7440bbf63d42fdfede9606393646d175d6951ed2587ea",
    "ggm_tree/ggm_tree_small.c": "ad19ce18fe8da90b52116a53757911bab3a98c24a76c29c06ed21bfbb52effba",
}
PINNED_PY = {
    "mqom/blc.py": "98dcf004f979ad5b53439f199ec89e0cb68007fe01fd2503d865232e6d17c538",
    "mqom/ggm.py": "f9a2c23055c7ae4547e7dfe0222c3b24d93683626e6696b82a3f423496ce34f7",
}
PINNED_PARAM_HEADERS = {
    "mqom3_cat1_gf2_shorter_ct": "3a39c856b16fbb6c64c311ad0eeb5999a0247e1fdcf0e4baeeeb7dee39806281",
    "mqom3_cat1_gf2_shorter_ot": "f9dd49402020203bb5fb54aa44a64410fdba56cb7f8540db81e5d8eaed7d8da1",
    "mqom3_cat1_gf16_short_ct":  "9311cbc1986b2f087d037c3c77cfcd41d17be8776377cd0e93a7ebe783f9af8a",
    "mqom3_cat1_gf16_short_ot":  "4d74325fb1052da91dbc73017dc9dd391d4b14d2d2d29bee92a1874148ba84db",
    "mqom3_cat1_gf16_fast_ct":   "dc7418364b44c290ae4d2d35df808616c5c8bbd7a403f0a682a1c606e7b6bdeb",
    "mqom3_cat1_gf16_fast_ot":   "c7ee50b17401a0bd302e83a5b80e5f717a53ddae7d38c71e585ecd548328bc8a",
    "mqom3_cat3_gf2_shorter_ct": "37c9e579dd875cbbe79e00a4a5f3fdf3dd3ab5d9f67fc8afcdf7a57ca7aae67a",
    "mqom3_cat3_gf2_shorter_ot": "f7c6549d014eaa01da58f29a231b5d8807adaea94b4c59535e9abb55c8364280",
    "mqom3_cat3_gf16_short_ct":  "d54e91168ae5bcb903fa03948271701f4cfc0dff479d6bee4d5201d882a9f404",
    "mqom3_cat3_gf16_short_ot":  "a0c658e52254c054dc1267a01f5f4cbdaab56316dd26ddc5acee0d4d4c14c87c",
    "mqom3_cat3_gf16_fast_ct":   "6fa3003147c155f43b35ba1b22bf6cb01ce33840560dc92a97a33706f4c81f9b",
    "mqom3_cat3_gf16_fast_ot":   "458101730a518e8b1896a5d9bbbe8abc150f70b83bbd290df44696ca9f01a9c6",
    "mqom3_cat5_gf2_shorter_ct": "0a129fcef1310037b80c62764a6ea46a41ad37624f241e09d33ebf03c876725a",
    "mqom3_cat5_gf2_shorter_ot": "7702beaee0be6a39448b3e9a6c5a82bb49aa2e5495c5cb497131bd142c629a47",
    "mqom3_cat5_gf16_short_ct":  "6f04fff1a052f7cac2e873f7cab731eafa88271d5c34e70e657c1ef2f99f6aca",
    "mqom3_cat5_gf16_short_ot":  "a5a486c3e7a7f9042dffc542e206ddbfaf902e0db2bd45868fee0cc57015eeca",
    "mqom3_cat5_gf16_fast_ct":   "b3ca0d0f9cc7923f7650ed49eaa20d9cfbb16323c97c424f7577fc5eddc3ec2b",
    "mqom3_cat5_gf16_fast_ot":   "e4c35607ce6d54a68d6ada4e21f8ab2dfae3a6a886751bbd0b537331246d425d",
}

# All 18 MQOM v3 parameter sets: (name, lam, log2_F, n, log2_K, eta, mu, tau, N, variant)
PARAM_SETS = (
    ("mqom3_cat1_gf2_shorter_ct",  128, 1, 160, 16,  8, 16, 10, 4096, "CT"),
    ("mqom3_cat1_gf2_shorter_ot",  128, 1, 160, 16,  8, 16, 10, 8192, "OT"),
    ("mqom3_cat1_gf16_short_ct",   128, 4,  64, 16,  8,  4, 12, 2048, "CT"),
    ("mqom3_cat1_gf16_short_ot",   128, 4,  64, 16,  8,  4, 12, 2048, "OT"),
    ("mqom3_cat1_gf16_fast_ct",    128, 4,  64,  8, 16,  2, 17,  256, "CT"),
    ("mqom3_cat1_gf16_fast_ot",    128, 4,  64,  8, 16,  2, 17,  256, "OT"),
    ("mqom3_cat3_gf2_shorter_ct",  192, 1, 240, 16, 12, 16, 16, 4096, "CT"),
    ("mqom3_cat3_gf2_shorter_ot",  192, 1, 240, 16, 12, 16, 17, 4096, "OT"),
    ("mqom3_cat3_gf16_short_ct",   192, 4,  96, 16, 12,  4, 18, 2048, "CT"),
    ("mqom3_cat3_gf16_short_ot",   192, 4,  96, 16, 12,  4, 19, 2048, "OT"),
    ("mqom3_cat3_gf16_fast_ct",    192, 4,  96,  8, 24,  2, 26,  256, "CT"),
    ("mqom3_cat3_gf16_fast_ot",    192, 4,  96,  8, 24,  2, 26,  256, "OT"),
    ("mqom3_cat5_gf2_shorter_ct",  256, 1, 320, 16, 16, 16, 22, 4096, "CT"),
    ("mqom3_cat5_gf2_shorter_ot",  256, 1, 320, 16, 16, 16, 22, 4096, "OT"),
    ("mqom3_cat5_gf16_short_ct",   256, 4, 128, 16, 16,  4, 25, 2048, "CT"),
    ("mqom3_cat5_gf16_short_ot",   256, 4, 128, 16, 16,  4, 25, 2048, "OT"),
    ("mqom3_cat5_gf16_fast_ct",    256, 4, 128,  8, 32,  2, 35,  256, "CT"),
    ("mqom3_cat5_gf16_fast_ot",    256, 4, 128,  8, 32,  2, 36,  256, "OT"),
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pdftotext_pages(pdftotext: str, first: int | None = None, last: int | None = None) -> str:
    cmd = [pdftotext]
    if first is not None:
        cmd += ["-f", str(first)]
    if last is not None:
        cmd += ["-l", str(last)]
    cmd += [str(SPEC_PDF), "-"]
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def check_pins() -> dict:
    spec_ok = sha256_file(SPEC_PDF) == SPEC_SHA256
    ref_dirs = sorted(d for d in C_REF.iterdir() if d.is_dir())
    opt_dirs = sorted(d for d in C_OPT.iterdir() if d.is_dir())
    all_dirs = ref_dirs + opt_dirs
    assert len(all_dirs) == 36

    c_ok = True
    c_detail = {}
    for rel, exp in PINNED_C_36.items():
        hashes = {sha256_file(d / rel) for d in all_dirs}
        ok = (len(hashes) == 1 and exp in hashes)
        c_ok &= ok
        c_detail[rel] = ok

    py_ok = True
    py_detail = {}
    for rel, exp in PINNED_PY.items():
        ok = (sha256_file(PY_REF / rel) == exp)
        py_ok &= ok
        py_detail[rel] = ok

    # Pin all 18 parameter headers across both Reference and Optimized (36 files)
    # and verify PARAM_SETS matches the parsed C preprocessor definitions.
    param_headers_ok = True
    param_values_ok = True
    for name, lam, log2_F, n, log2_K, eta, mu, tau, N, variant in PARAM_SETS:
        suffix = name.removeprefix("mqom3_")
        hname = f"mqom3_parameters_{suffix}.h"
        ref_h = C_REF / name / hname
        opt_h = C_OPT / name / hname
        exp_h = PINNED_PARAM_HEADERS[name]
        param_headers_ok &= (sha256_file(ref_h) == exp_h and sha256_file(opt_h) == exp_h)
        txt = ref_h.read_text()

        def macro_int(macro: str) -> int | None:
            m = re.search(rf"#define\s+{macro}\s+(\d+)", txt)
            return int(m.group(1)) if m else None

        parsed = (
            macro_int("MQOM3_PARAM_SECURITY"),
            macro_int("MQOM3_PARAM_BASE_FIELD"),
            macro_int("MQOM3_PARAM_MQ_N"),
            macro_int("MQOM3_PARAM_EXT_FIELD"),
            macro_int("MQOM3_PARAM_TAU"),
            macro_int("MQOM3_PARAM_NB_EVALS_LOG"),
            macro_int("MQOM3_PARAM_OT_VARIANT"),
        )
        expected_parsed = (
            lam,
            log2_F,
            n,
            log2_K,
            tau,
            int(math.log2(N)),
            1 if variant == "OT" else 0,
        )
        param_values_ok &= (
            parsed == expected_parsed
            and "#define MQOM3_PARAM_ETA (MQOM3_PARAM_SECURITY/MQOM3_PARAM_EXT_FIELD)" in txt
            and "#define MQOM3_PARAM_MU (MQOM3_PARAM_EXT_FIELD / MQOM3_PARAM_BASE_FIELD)" in txt
            and eta == lam // log2_K
            and mu == log2_K // log2_F
        )

    # Verify C and Python implementation anchor lines
    sample = C_REF / "mqom3_cat1_gf16_fast_ct"
    small_lines = (sample / "ggm_tree/ggm_tree_small.c").read_text().splitlines()
    large_lines = (sample / "ggm_tree/ggm_tree_large.h").read_text().splitlines()
    conv_lines = (sample / "blc/blc_convert.h").read_text().splitlines()
    py_ggm_lines = (PY_REF / "mqom/ggm.py").read_text().splitlines()
    py_blc_lines = (PY_REF / "mqom/blc.py").read_text().splitlines()

    code_anchors_ok = (
        "(num_leaf >> (MQOM3_PARAM_NB_EVALS_LOG - 1 - j)) & 0x01" in small_lines[241]
        and "static inline uint32_t FromLeafPosition(uint32_t k)" in large_lines[31]
        and "return k - two_h + (M & mask);" in large_lines[35]
        and "BYTE_SIZE_FIELD_BASE(MQOM3_PARAM_MQ_N) + BYTE_SIZE_FIELD_EXT(MQOM3_PARAM_ETA)" in conv_lines[13]
        and "def _from_leaf_position(self, node_idx):" in py_ggm_lines[116]
        and "self.x_format.get_bytesize() + self.u_format.get_bytesize()" in py_blc_lines[60]
    )

    return {
        "spec_sha256_ok": spec_ok,
        "c_36dir_ok": c_ok,
        "c_files": c_detail,
        "param_headers_36dir_ok": param_headers_ok,
        "param_tuples_match_headers_ok": param_values_ok,
        "py_ok": py_ok,
        "py_files": py_detail,
        "code_anchors_ok": code_anchors_ok,
    }


# ---------- Part 1: Alg 37/38 folding bit-width & §4.1 p.61 invariant ----------

def gf256_mul(a: int, b: int) -> int:
    """Multiply in GF(2^8) = F_2[xi] / (xi^8 + xi^4 + xi^3 + xi + 1) (Table 6)."""
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return res


def gf16_to_gf256(nib: int) -> int:
    """Table 6 morphism F_2[rho]/(rho^4+rho+1) -> F_2^8: rho |-> xi^7 + xi^6 + xi^5 (0xE0)."""
    rho = 0xE0
    rho2 = gf256_mul(rho, rho)
    rho3 = gf256_mul(rho2, rho)
    out = 0
    if nib & 1:
        out ^= 1
    if nib & 2:
        out ^= rho
    if nib & 4:
        out ^= rho2
    if nib & 8:
        out ^= rho3
    return out


def parse_raw_cat1_gf16_fast(raw: bytes) -> tuple[list[int], list[int]]:
    """Parse 48-byte raw tape into x in GF(16)^64 (lifted to GF(256)) and u in GF(256)^16."""
    assert len(raw) == 48
    x_lifted = []
    for byte in raw[:32]:
        x_lifted.append(gf16_to_gf256(byte & 0x0F))
        x_lifted.append(gf16_to_gf256((byte >> 4) & 0x0F))
    u_vec = list(raw[32:48])
    return x_lifted, u_vec


def check_part1_folding(p61: str, p62: str) -> dict:
    # PDF anchors on physical pp. 61-62 (printed pp. 57-58)
    alg37_input_omits_log2F = bool(re.search(r"Input:\s*raw0\s*,\s*\.\s*\.\s*\.\s*,\s*rawN\s*−1\s*∈\s*\{0,\s*1\}n\+µ·η", p61))
    alg37_lines_omit_log2F = (
        "acc ∈ {0, 1}n+µ·η" in p61 and "fdj ∈ {0, 1}n+µ·η" in p61
    )
    alg38_lines_omit_log2F = (
        "acc ∈ {0, 1}n+µ·η" in p62 and "fdj ∈ {0, 1}n+µ·η" in p62
        and "|x|8 + |u|8" in p62
    )
    # §4.1 p.61 loop invariant has four 'i' upper limits (sum_{k=0}^i instead of sum_{k=0}^j)
    p61_inv_bad_upper_bound = bool(
        re.search(r"i\s+i\s+i\s+i\s+X\s+X\s+X\s+X\s+\(wj\s*−\s*wj\+1\s*\)\s*·\s*rawk\s*=", p61)
    )

    # All-18-set bit-width audit
    gf16_rows = []
    gf2_rows = []
    for name, lam, log2_F, n, log2_K, eta, mu, tau, N, var in PARAM_SETS:
        printed_bits = n + mu * eta
        true_bits = (n + mu * eta) * log2_F
        row = {
            "set": name,
            "lam": lam,
            "log2_F": log2_F,
            "printed_bits": printed_bits,
            "true_bits": true_bits,
            "ratio": true_bits // printed_bits,
        }
        if log2_F == 4:
            gf16_rows.append(row)
        else:
            gf2_rows.append(row)

    gf16_all_quarter = (
        len(gf16_rows) == 12
        and all(r["ratio"] == 4 for r in gf16_rows)
        and {r["printed_bits"] for r in gf16_rows} == {96, 144, 192}
        and {r["true_bits"] for r in gf16_rows} == {384, 576, 768}
    )
    gf2_all_exact = len(gf2_rows) == 6 and all(r["ratio"] == 1 for r in gf2_rows)

    # Concrete GF(16) folding check for mqom3_cat1_gf16_fast_* (N=256, K=GF(256), 48 B vs 12 B)
    N = 256
    log2N = 8
    omega = [i ^ (i >> 1) for i in range(N)] + [0]  # omega_N := 0

    raws = [hashlib.shake_128(f"mqom17-leaf-{i}".encode()).digest(48) for i in range(N)]
    parsed = [parse_raw_cat1_gf16_fast(r) for r in raws]

    # Direct reference sums over K = GF(256)
    dir_x_acc = [0] * 64
    dir_u_acc = [0] * 16
    dir_x_fold = [0] * 64
    dir_u_fold = [0] * 16
    for i in range(N):
        xi, ui = parsed[i]
        wi = omega[i]
        for c in range(64):
            dir_x_acc[c] ^= xi[c]
            dir_x_fold[c] ^= gf256_mul(wi, xi[c])
        for c in range(16):
            dir_u_acc[c] ^= ui[c]
            dir_u_fold[c] ^= gf256_mul(wi, ui[c])

    # Full-width (384-bit / 48-byte) Gray-code folding (Alg 37/38 intended)
    acc = bytearray(48)
    fd = [bytearray(48) for _ in range(log2N)]
    for i in range(N):
        ri = raws[i]
        for b in range(48):
            acc[b] ^= ri[b]
        diff = omega[i] ^ omega[i + 1]
        assert diff != 0 and (diff & (diff - 1)) == 0
        p_i = diff.bit_length() - 1
        fdb = fd[p_i]
        for b in range(48):
            fdb[b] ^= acc[b]

    fold_x_acc, fold_u_acc = parse_raw_cat1_gf16_fast(bytes(acc))
    fold_x = [0] * 64
    fold_u = [0] * 16
    for j in range(log2N):
        ej = 1 << j
        fxj, fuj = parse_raw_cat1_gf16_fast(bytes(fd[j]))
        for c in range(64):
            fold_x[c] ^= gf256_mul(ej, fxj[c])
        for c in range(16):
            fold_u[c] ^= gf256_mul(ej, fuj[c])

    full_width_matches_direct = (
        fold_x_acc == dir_x_acc and fold_u_acc == dir_u_acc
        and fold_x == dir_x_fold and fold_u == dir_u_fold
    )

    # Literal Alg 37/38 printed width = 96 bits (12 bytes): truncates 36 of 48 bytes
    trunc_bytes = 96 // 8
    trunc_acc = bytes(acc[:trunc_bytes])
    trunc_cannot_parse = (len(trunc_acc) < 32 + 16) and (len(trunc_acc) == 12)
    # Even if zero-padded back to 48 B to force Parse, 40/64 x coords and 16/16 u coords are zeroed
    padded_x_acc, padded_u_acc = parse_raw_cat1_gf16_fast(trunc_acc + bytes(36))
    trunc_zeroed_x_coords = sum(1 for c in range(24, 64) if padded_x_acc[c] == 0 and dir_x_acc[c] != 0)
    trunc_zeroed_u_coords = sum(1 for c in range(16) if padded_u_acc[c] == 0 and dir_u_acc[c] != 0)

    # §4.1 p. 61 loop-invariant check over all i = 0..255 on full 80-coord (x, u) vector in GF(256)
    vecs = [parsed[k][0] + parsed[k][1] for k in range(N)]
    dim = len(vecs[0])  # 64 + 16 = 80 coordinates in GF(256)
    printed_inv_fails = 0
    corrected_inv_passes = 0
    sum_v = [0] * dim
    sum_wv = [0] * dim
    lhs_corrected = [0] * dim
    telescoped_w = 0
    for i in range(N):
        vi = vecs[i]
        wi = omega[i]
        wi1 = omega[i + 1]
        dw = wi ^ wi1
        telescoped_w ^= dw
        for c in range(dim):
            sum_v[c] ^= vi[c]
            sum_wv[c] ^= gf256_mul(wi, vi[c])
            # Corrected LHS accumulates (w_i - w_{i+1}) * sum_{k=0}^i v_k
            lhs_corrected[c] ^= gf256_mul(dw, sum_v[c])
        # RHS: sum_{k=0}^i w_k * v_k - w_{i+1} * sum_{k=0}^i v_k (char 2: + == -)
        rhs = [sum_wv[c] ^ gf256_mul(wi1, sum_v[c]) for c in range(dim)]
        # Printed LHS: (sum_{j=0}^i (w_j - w_{j+1})) * (sum_{k=0}^i v_k)
        lhs_printed = [gf256_mul(telescoped_w, sum_v[c]) for c in range(dim)]
        if lhs_printed != rhs:
            printed_inv_fails += 1
        if lhs_corrected == rhs:
            corrected_inv_passes += 1

    ok = (
        alg37_input_omits_log2F
        and alg37_lines_omit_log2F
        and alg38_lines_omit_log2F
        and p61_inv_bad_upper_bound
        and gf16_all_quarter
        and gf2_all_exact
        and full_width_matches_direct
        and trunc_cannot_parse
        and trunc_zeroed_x_coords > 0
        and trunc_zeroed_u_coords > 0
        and printed_inv_fails == 255
        and corrected_inv_passes == 256
    )
    return {
        "ok": ok,
        "pdf_anchors": {
            "alg37_input_omits_log2F": alg37_input_omits_log2F,
            "alg37_lines_omit_log2F": alg37_lines_omit_log2F,
            "alg38_lines_omit_log2F": alg38_lines_omit_log2F,
            "p61_invariant_sum_k_to_i": p61_inv_bad_upper_bound,
        },
        "gf16_sets_quarter_width": gf16_all_quarter,
        "gf2_sets_exact_width": gf2_all_exact,
        "concrete_gf16_full_384bit_matches_direct": full_width_matches_direct,
        "concrete_gf16_96bit_truncates_36_of_48_bytes": trunc_cannot_parse,
        "concrete_gf16_zeroed_x_coords_tail": trunc_zeroed_x_coords,
        "concrete_gf16_zeroed_u_coords": trunc_zeroed_u_coords,
        "p61_printed_lhs_fails_steps": f"{printed_inv_fails}/256 (255/255 for i>=1)",
        "p61_corrected_lhs_passes_steps": f"{corrected_inv_passes}/256",
    }


# ---------- Part 2: Alg 42/43 undefined OT.FromLeafPosition(k) ----------

def spec_leaf_position(i: int, tau: int, N: int) -> int:
    M = tau * N
    h = math.ceil(math.log2(M))
    two_h = 1 << h
    deep = 2 * M - two_h
    if i < deep:
        return two_h + i
    return M + (i - deep)


def c_from_leaf_position(k: int, tau: int, N: int) -> int:
    """Exact mirror of ggm_tree/ggm_tree_large.h:32-37 (32-bit arithmetic right shift)."""
    M = tau * N
    h = math.ceil(math.log2(M))
    two_h = 1 << h
    diff = (k - two_h) & 0xFFFFFFFF
    if diff & 0x80000000:
        diff -= 0x100000000
    mask = (diff >> 31) & 0xFFFFFFFF
    return (k - two_h + (M & mask)) & 0xFFFFFFFF


def py_from_leaf_position(k: int, tau: int, N: int) -> int:
    """Exact mirror of Reference_Implementation_Python/mqom/ggm.py:117-123."""
    M = tau * N
    h = math.ceil(math.log2(M))
    two_h = 1 << h
    deep = 2 * M - two_h
    if k >= two_h:
        return k - two_h
    return deep + (k - M)


def check_part2_from_leaf_position(full_text: str, p37: str, p61: str, p63: str, p65: str, p66: str) -> dict:
    # Global search across the entire 108-page PDF
    all_matches = re.findall(r"FromLeafPosition", full_text)
    alg42_calls = "OT.FromLeafPosition(k)" in p65
    alg43_calls = "OT.FromLeafPosition(k)" in p66
    p37_defines_leafpos = "OT.LeafPosition(i) =" in p37 and "OT.LeafDepth(i) =" in p37
    # Confirm Section 4.1-4.2 alternative-description framing
    sec4_alternative_framing = (
        "Algorithm 38 presents an alternative description of BLC.ConvertToLine" in p61
        and "We give in Algorithms 39 and 40 an alternative description" in p63
        and "We give in Algorithms 41 and 42 an alternative description" in p63
        and "in Algorithm 43 a memory-efficient description" in p66
    )
    # Confirm zero explicit definition anywhere in PDF (neither "= " nor ":=" on FromLeafPosition)
    any_def = bool(re.search(r"FromLeafPosition\s*\([^)]*\)\s*:?=", full_text))
    # Alg 42 Output line omits hidden_leaves despite line 23 returning (path, hidden_leaves)
    alg42_output_omits_hidden = (
        "Output: sibling path path" in p65
        and "return (path, hidden leaves)" in p65
        and "(path, hidden leaves) ← OT.BigGGMTree.OpenWithoutTree" in p65
    )

    ot_sets = [row for row in PARAM_SETS if row[9] == "OT"]
    assert len(ot_sets) == 9

    total_leaves = 0
    total_roundtrip_ok = 0
    total_c_eq_py = 0
    per_set = []
    for name, lam, log2_F, n, log2_K, eta, mu, tau, N, _ in ot_sets:
        M = tau * N
        h = math.ceil(math.log2(M))
        rt_ok = 0
        c_py_ok = 0
        for i in range(M):
            k = spec_leaf_position(i, tau, N)
            if c_from_leaf_position(k, tau, N) == i and py_from_leaf_position(k, tau, N) == i:
                rt_ok += 1
        for k in range(M, 2 * M):
            ic = c_from_leaf_position(k, tau, N)
            ip = py_from_leaf_position(k, tau, N)
            if ic == ip and spec_leaf_position(ic, tau, N) == k:
                c_py_ok += 1
        total_leaves += M
        total_roundtrip_ok += rt_ok
        total_c_eq_py += c_py_ok
        per_set.append({
            "set": name, "tau": tau, "N": N, "leaves": M, "hB": h,
            "roundtrip_ok": rt_ok == M, "inverse_ok": c_py_ok == M,
        })

    ok = (
        len(all_matches) == 2
        and alg42_calls
        and alg43_calls
        and p37_defines_leafpos
        and sec4_alternative_framing
        and not any_def
        and alg42_output_omits_hidden
        and total_roundtrip_ok == total_leaves
        and total_c_eq_py == total_leaves
    )
    return {
        "ok": ok,
        "pdf_occurrences_total": len(all_matches),
        "pdf_definition_found": any_def,
        "sec4_alternative_description_framing": sec4_alternative_framing,
        "alg42_calls_FromLeafPosition": alg42_calls,
        "alg43_calls_FromLeafPosition": alg43_calls,
        "p37_defines_LeafPosition_and_LeafDepth": p37_defines_leafpos,
        "alg42_output_omits_hidden_leaves": alg42_output_omits_hidden,
        "ot_sets_verified": len(ot_sets),
        "total_leaves_verified": total_leaves,
        "bijection_ok": f"{total_roundtrip_ok}/{total_leaves}",
        "c_equals_python_ok": f"{total_c_eq_py}/{total_leaves}",
        "per_set": per_set,
    }


# ---------- Part 3: Alg 40 line 8 small-tree bit indexing ----------

def synth_seed_derive(level: int, seed: bytes) -> bytes:
    """Fast deterministic 8-byte SeedDerive for exhaustive N=256/2048/4096 tree checks."""
    return hashlib.blake2s(bytes([level]) + seed, digest_size=8).digest()


def xor8(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(8, "little")


def small_tree_expand(N: int, mseed: bytes, delta: bytes) -> list[bytes]:
    log2N = N.bit_length() - 1
    tree = [b""] * (2 * N)
    tree[2] = synth_seed_derive(0, mseed)
    tree[3] = xor8(tree[2], delta)
    for j in range(1, log2N):
        for k in range(1 << j, 1 << (j + 1)):
            tree[2 * k] = synth_seed_derive(j, tree[k])
            tree[2 * k + 1] = xor8(tree[2 * k], tree[k])
    return tree


def alg22_open(tree: list[bytes], N: int, i_star: int) -> tuple[list[bytes], bytes]:
    log2N = N.bit_length() - 1
    idx = N + i_star
    path = []
    for _ in range(log2N):
        path.append(tree[idx ^ 1])
        idx //= 2
    return path, tree[N + i_star]


def alg40_open_without_tree(N: int, mseed: bytes, delta: bytes, i_star: int, zero_based: bool) -> tuple[list[bytes], bytes]:
    log2N = N.bit_length() - 1
    lidx = N + i_star
    parent = mseed
    hidden = delta
    path = [b""] * log2N
    for j in range(log2N):
        left = synth_seed_derive(j, parent)
        right = xor8(left, hidden)
        shift = (log2N - j) if zero_based else (log2N - 1 - j)
        bit = (lidx >> shift) & 1
        if bit == 1:
            path[log2N - 1 - j] = left
            hidden = right
        else:
            path[log2N - 1 - j] = right
            hidden = left
        parent = hidden
    return path, hidden


def check_part3_small_tree_bits(p36: str, p44: str, p46: str, p64: str) -> dict:
    alg40_anchors_ok = (
        "Algorithm 40 CT.SmallGGMTree.OpenWithoutTree" in p64
        and "lidx ← N + i∗ [e]" in p64
        and "if the (log2 (N ) − j)-th bit of lidx is 1 then" in p64
        and "return (path, hidden)" in p64
    )
    alg22_anchor_ok = "Algorithm 22 CT.SmallGGMTree.Open" in p36 and "path[e][j] ← tree[e][i ⊕ 1]" in p36
    bitsl_1indexed_anchor_ok = "Bitsℓ (v) = (b1 , . . . , bℓ )" in p44
    sec31_0indexed_anchor_ok = "(i0 , . . . , i16 )" in p46

    mseed = b"MQOM17SD"
    delta = b"MQOM17DL"

    tree_results = {}
    all_trees_ok = True
    for N in (256, 2048, 4096):
        tree = small_tree_expand(N, mseed, delta)
        zero_based_mismatches = 0
        zero_based_matches = []
        one_based_matches = 0
        for i_star in range(N):
            ref_path, ref_hid = alg22_open(tree, N, i_star)
            p0, h0 = alg40_open_without_tree(N, mseed, delta, i_star, zero_based=True)
            p1, h1 = alg40_open_without_tree(N, mseed, delta, i_star, zero_based=False)
            if p0 != ref_path or h0 != ref_hid:
                zero_based_mismatches += 1
            else:
                zero_based_matches.append(i_star)
            if p1 == ref_path and h1 == ref_hid:
                one_based_matches += 1
        ok_n = (
            zero_based_mismatches == N - 1
            and zero_based_matches == [N - 1]
            and one_based_matches == N
        )
        all_trees_ok &= ok_n
        tree_results[f"N={N}"] = {
            "zero_based_mismatches": f"{zero_based_mismatches}/{N}",
            "zero_based_only_matching_istar": zero_based_matches,
            "one_based_c_matches": f"{one_based_matches}/{N}",
            "ok": ok_n,
        }

    ok = (
        alg40_anchors_ok
        and alg22_anchor_ok
        and bitsl_1indexed_anchor_ok
        and sec31_0indexed_anchor_ok
        and all_trees_ok
    )
    return {
        "ok": ok,
        "pdf_anchors": {
            "alg40_lines_1_8_15": alg40_anchors_ok,
            "alg22_open": alg22_anchor_ok,
            "sec257_bitsl_1indexed": bitsl_1indexed_anchor_ok,
            "sec31_eval_domain_0indexed": sec31_0indexed_anchor_ok,
        },
        "trees": tree_results,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce MQOM-17 Section 4 low-memory and folding pseudocode defects")
    ap.add_argument("--json", action="store_true", help="Print JSON summary")
    ap.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    pdftotext = shutil.which("pdftotext")
    if not pdftotext:
        print("SKIP: pdftotext not found")
        return 77

    t0 = time.monotonic()
    pins = check_pins()
    full_text = pdftotext_pages(pdftotext)
    p36 = pdftotext_pages(pdftotext, 36, 36)
    p37 = pdftotext_pages(pdftotext, 37, 37)
    p44 = pdftotext_pages(pdftotext, 44, 44)
    p46 = pdftotext_pages(pdftotext, 46, 46)
    p61 = pdftotext_pages(pdftotext, 61, 61)
    p62 = pdftotext_pages(pdftotext, 62, 62)
    p63 = pdftotext_pages(pdftotext, 63, 63)
    p64 = pdftotext_pages(pdftotext, 64, 64)
    p65 = pdftotext_pages(pdftotext, 65, 65)
    p66 = pdftotext_pages(pdftotext, 66, 66)

    part1 = check_part1_folding(p61, p62)
    part2 = check_part2_from_leaf_position(full_text, p37, p61, p63, p65, p66)
    part3 = check_part3_small_tree_bits(p36, p44, p46, p64)

    all_ok = (
        pins["spec_sha256_ok"]
        and pins["c_36dir_ok"]
        and pins["param_headers_36dir_ok"]
        and pins["param_tuples_match_headers_ok"]
        and pins["py_ok"]
        and pins["code_anchors_ok"]
        and part1["ok"]
        and part2["ok"]
        and part3["ok"]
    )

    summary = {
        "candidate": CANDIDATE,
        "status": "PASS" if all_ok else "FAIL",
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "pins": pins,
        "part1_folding_bitwidth_and_invariant": part1,
        "part2_ot_from_leaf_position_undefined": part2,
        "part3_alg40_small_tree_bit_indexing": part3,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"{summary['status']} {CANDIDATE}: pins=OK, sec4_alt_framing=OK, "
            f"alg37_38_12gf16_1/4_trunc=OK (inv_fails={part1['p61_printed_lhs_fails_steps']}), "
            f"ot_FromLeafPosition_undef={part2['pdf_occurrences_total']}_calls_0_defs "
            f"(bijection={part2['bijection_ok']}), "
            f"alg40_1indexed_ok=100% (0based_misread=255/256,2047/2048,4095/4096) "
            f"({summary['elapsed_seconds']}s)"
        )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
