#!/usr/bin/env python3
"""Reproduce SNOVA-20: gcc compiles odd-q constant-time field reductions into hardware divides on secret data.

Specification §5.4 states that the optimized implementation of SNOVA is constant time
(apart from rejection sampling), and ``Additional_Implementations/generic/README.md``
calls that tree *"the official constant-time optimized implementation of the SNOVA
signature scheme"* while documenting odd-``q`` builds.  For odd prime ``q`` (Table 6
Alternatives A--F, ``q in {11, 13, 19}``), both odd-``q`` optimized trees reduce secret
field elements with the C ``% SNOVA_q`` operator rather than an explicit multiply-high
(Barrett) sequence:

- ``Additional_Implementations/generic/snova_opt_q_r.c`` and ``snova_opt_q_s.c``:
  ``ct_gf_inverse`` (``:56,58,62,65``), ``expand_T12`` (``:483``, secret seed byte
  ``% SNOVA_q``), ``genkeys``, ``sk_expand``, and ``sign`` (including ``:808..1201``).
- ``Additional_Implementations/{AVX2,GFNI}/*/src/snova_core/snova_rect.h`` (shared across
  all 36 directories, used by ``ARCH=portable_opt`` and ``ARCH=ref``): ``gf_mult_sec``
  (``:103``, ``((unsigned)a * b) % SNOVA_q``) and ``expand_T12`` (``:671``,
  ``sk_data[idx] % SNOVA_q``).

(``Optimized_Implementation/`` ships only ``q = 16`` files ``snova_opt_16.c`` and
``snova_opt_16_5.c``, which reject ``SNOVA_q != 16`` at compile time.)

Because the source uses ``% SNOVA_q``, whether a variable-latency hardware divide
instruction is emitted depends on the compiler's target cost model and optimization
flags:

- On ``aarch64`` and ``ppc64le``, ``gcc -O3`` (shipped optimization level) emits
  hundreds of ``udiv`` / ``divwu`` instructions on secret odd-``q`` operands (reported by
  Bhabani Sankar Das, ``@007bsd``; auto-tested here whenever ``aarch64-linux-gnu-gcc`` or
  ``powerpc64le-linux-gnu-gcc`` is installed on the host).
- On ``x86-64`` (locally verified on this host), ``gcc -O3`` and ``clang -O3``/``-Os``
  emit multiply-high reductions (``0`` divides), whereas ``gcc -Os`` (and ``clang -O0``)
  emits hardware ``div``/``idiv`` instructions directly on those secret odd-``q`` field
  reductions in both ``Additional_Implementations/generic`` and
  ``Additional_Implementations/{AVX2,GFNI}`` (``ARCH=portable_opt``) across ``q = 19``,
  ``q = 13``, and ``q = 11``, while ``q = 16`` emits ``0`` secret-path divides and
  explicit Barrett multiply-high controls emit ``0`` secret-path divides under ``gcc -Os``
  with byte-identical keypair and signature outputs.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (not x86-64 Linux, or no gcc or objdump on host).
"""

from __future__ import annotations

import argparse
import collections
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
ROUND3 = HERE / "submission/SNOVA_Round3"
OPT_TREE = ROUND3 / "Optimized_Implementation"
GEN_TREE = ROUND3 / "Additional_Implementations/generic"
AVX2_TREE = ROUND3 / "Additional_Implementations/AVX2"
GFNI_TREE = ROUND3 / "Additional_Implementations/GFNI"
AVX2_BASE = AVX2_TREE / "SNOVA_I_K"

CANDIDATE = "SNOVA-20"
EVIDENCE = (
    "For odd-characteristic SNOVA parameter sets (Table 6 Alternatives A--F, q in "
    "{11, 13, 19}), both odd-q optimized codebases — Additional_Implementations/generic "
    "(snova_opt_q_r.c, snova_opt_q_s.c) and Additional_Implementations/{AVX2,GFNI}'s "
    "portable backends (snova_rect.h:103 gf_mult_sec and :671 expand_T12) — reduce "
    "secret field elements with C '% SNOVA_q' instead of explicit Barrett reduction; "
    "locally on x86-64, gcc -Os (and clang -O0) compiles those secret reductions into "
    "hardware div/idiv instructions across q = 19, 13, and 11 (while gcc -O3, clang "
    "-O3/-Os, q = 16 builds, and explicit Barrett multiply-high controls under gcc -Os "
    "emit 0 secret-path divides with byte-identical key/signature outputs), and when "
    "aarch64/ppc64le gcc cross-compilers are present the same -O3 hardware-divide "
    "emission is checked directly (otherwise attributed to @007bsd's gcc-15 cross census)."
)

PINNED = {
    "generic/README.md": "5631b76b753738f2022f02b76af9855c675c6881d2161947a9305aa0e21968aa",
    "generic/Makefile": "0d865a9717ede3cd1f6a1aee72a43c62287de6b53c41dc5a071bce83d37f3e54",
    "generic/snova_opt.c": "e274a66c399a3bdf4890df564086b633d00e2a292e359cfce43463a4f1e38841",
    "generic/snova_opt_q_r.c": "c5992f77a79ba0474a5d3b553f369165c1660810a6b72a43652409bd4aa0bffc",
    "generic/snova_opt_q_s.c": "fc6dc682b1a96aa16087af59f4ca0fd7d6788e7db6eadad89788bcad6af7c5dd",
    "avx2/snova_rect.h": "c4aadde75c026b58973b83f5aae3059f4335b62705083ab44ac65d557f4a71d4",
    "avx2/makefile": "48046483b3feba6837751fc13f48a1dd901d25179aad0e9bcd4dc8ca8ab4e942",
    "avx2/README.md": "1cf2f0019a226f0de4acb13ca3745753089d1ff5f587110f00ecec6e2ea4010d",
}

DIV_PATTERNS = {
    "x86": re.compile(r"^\s+[0-9a-f]+:\s+(div|idiv)[bwlq]?\b"),
    "a64": re.compile(r"^\s+[0-9a-f]+:\s+[su]div\b"),
    "ppc": re.compile(r"^\s+[0-9a-f]+:\s+(divw|divwu|divd|divdu|divwe|divweu|divde|divdeu|modsw|moduw|modsd|modud)\.?\b"),
}

FUNC_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "api.h"
#ifdef AVX2_TREE_BUILD
#include "snova_core/drbg.h"
#else
#include "rng.h"
#endif

static void print_hex(const char *label, const uint8_t *buf, size_t n) {
    printf("%s=", label);
    for (size_t i = 0; i < n; i++) printf("%02x", buf[i]);
    printf("\n");
}

int main(void) {
    uint8_t ent[48];
    for (int i = 0; i < 48; i++) ent[i] = (uint8_t)(0x42 + 13 * i);
    randombytes_init(ent, NULL, 256);

    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    const uint8_t msg[27] = "SNOVA-20 Barrett eq control";
    static uint8_t sm[CRYPTO_BYTES + sizeof(msg)], out[CRYPTO_BYTES + sizeof(msg)];
    unsigned long long smlen = 0, outlen = 0;
    if (crypto_sign_keypair(pk, sk) != 0) return 2;
    if (crypto_sign(sm, &smlen, msg, sizeof(msg), sk) != 0) return 3;
    int rc = crypto_sign_open(out, &outlen, sm, smlen, pk);
    int msg_ok = (rc == 0 && outlen == sizeof(msg) && memcmp(out, msg, sizeof(msg)) == 0);
    printf("open_rc=%d\nmsg_ok=%d\n", rc, msg_ok);
    print_hex("pk", pk, sizeof(pk) < 64 ? sizeof(pk) : 64);
    print_hex("sk", sk, sizeof(sk));
    print_hex("sm", sm, (size_t)smlen < 96 ? (size_t)smlen : 96);
    return msg_ok ? 0 : 4;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lines_at(path: Path, first: int, count: int) -> str:
    all_lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(all_lines[first - 1 : first - 1 + count])


def source_checks() -> tuple[dict[str, bool], dict[str, str], list[str]]:
    checks: dict[str, bool] = {}
    pinned: dict[str, str] = {}
    problems: list[str] = []

    gen_ok = True
    for name in ("README.md", "Makefile", "snova_opt.c", "snova_opt_q_r.c", "snova_opt_q_s.c"):
        p = GEN_TREE / name
        actual = sha256_file(p)
        pinned[f"Additional_Implementations/generic/{name}"] = actual
        if actual != PINNED[f"generic/{name}"]:
            problems.append(f"generic/{name} sha256 mismatch: {actual}")
            gen_ok = False

    avx_ok = True
    for tree_name, tree in (("AVX2", AVX2_TREE), ("GFNI", GFNI_TREE)):
        tdirs = sorted(p for p in tree.iterdir() if p.is_dir())
        if len(tdirs) != 18:
            problems.append(f"{tree_name}: expected 18 dirs, got {len(tdirs)}")
            avx_ok = False
        for d in tdirs:
            for key, rel in (("avx2/snova_rect.h", "src/snova_core/snova_rect.h"),
                             ("avx2/makefile", "makefile"),
                             ("avx2/README.md", "README.md")):
                if sha256_file(d / rel) != PINNED[key]:
                    problems.append(f"{tree_name}/{d.name}/{rel} sha256 mismatch")
                    avx_ok = False
    for rel in ("src/snova_core/snova_rect.h", "makefile", "README.md"):
        pinned[f"Additional_Implementations/{{AVX2,GFNI}}/*/{rel}"] = sha256_file(AVX2_BASE / rel)

    # Confirm Optimized_Implementation only ships q=16 files (rejecting SNOVA_q != 16).
    opt_dirs = sorted(p for p in OPT_TREE.iterdir() if p.is_dir())
    opt_q16_only = len(opt_dirs) == 18 and all(
        not (d / "snova_opt_q_r.c").exists()
        and not (d / "snova_opt_q_s.c").exists()
        and (
            ((d / "snova_opt_16.c").is_file() and '#error "SNOVA_q != 16"' in (d / "snova_opt_16.c").read_text(encoding="utf-8"))
            or ((d / "snova_opt_16_5.c").is_file() and '#error "SNOVA_q != 16"' in (d / "snova_opt_16_5.c").read_text(encoding="utf-8"))
        )
        for d in opt_dirs
    )

    checks["source_pinned_oddq_files_match_across_generic_and_all_36_avx2_gfni_dirs"] = gen_ok and avx_ok
    checks["source_optimized_implementation_tree_ships_q16_only"] = opt_q16_only

    sites_ok = (
        "official constant-time optimized implementation" in (GEN_TREE / "README.md").read_text(encoding="utf-8")
        and "SNOVA_q=23" in (GEN_TREE / "README.md").read_text(encoding="utf-8")
        and "return (gf_t)(((unsigned)a * b) % SNOVA_q);" in lines_at(AVX2_BASE / "src/snova_core/snova_rect.h", 101, 5)
        and "T12coef[t_idx] = sk_data[idx] % SNOVA_q;" in lines_at(AVX2_BASE / "src/snova_core/snova_rect.h", 670, 3)
        and "T12coef[t_idx] = sk_data[idx] % SNOVA_q;" in lines_at(GEN_TREE / "snova_opt_q_r.c", 482, 3)
        and "pow = (pow * pow) % SNOVA_q;" in lines_at(GEN_TREE / "snova_opt_q_r.c", 57, 3)
        and "T12coef[t_idx] = sk_data[idx] % SNOVA_q;" in lines_at(GEN_TREE / "snova_opt_q_s.c", 482, 3)
    )
    checks["source_cited_secret_mod_q_sites_and_ct_claims_match"] = sites_ok
    return checks, pinned, problems


def check_barrett_identities() -> tuple[bool, dict]:
    """Exhaustively verify multiply-high Barrett reduction constants for q in {11, 13, 19}."""
    m16_table = {11: 5958, 13: 5042, 19: 3450}
    m32_table = {11: 390451573, 13: 330382100, 19: 226050911}
    ok = True
    summary = {}
    for q in (11, 13, 19):
        m16 = m16_table[q]
        m32 = m32_table[q]
        bad16 = sum(1 for x in range(325) if x - q * ((x * m16) >> 16) != x % q)
        bad32 = sum(1 for x in range(65536) if x - q * ((x * m32) >> 32) != x % q)
        ok &= (bad16 == 0 and bad32 == 0)
        summary[f"q{q}"] = {"M16_0_324": m16, "bad16": bad16, "M32_0_65535": m32, "bad32": bad32}
    return ok, summary


def divide_census(objdump_bin: str, arch_key: str, obj_path: Path) -> dict:
    done = subprocess.run(
        [objdump_bin, "-d", "-l", "--no-show-raw-insn", str(obj_path)],
        capture_output=True, text=True, check=True, timeout=60,
    )
    rx = DIV_PATTERNS[arch_key]
    fn = loc = "?"
    by_fn: collections.Counter[str] = collections.Counter()
    by_loc: collections.Counter[str] = collections.Counter()
    by_pair: collections.Counter[tuple[str, str]] = collections.Counter()
    for ln in done.stdout.splitlines():
        m = re.match(r"^[0-9a-f]+ <(.+)>:$", ln)
        if m:
            fn = m.group(1)
            continue
        m = re.match(r"^(/\S+):(\d+)", ln)
        if m:
            loc = Path(m.group(1)).name + ":" + m.group(2)
            continue
        if rx.match(ln):
            by_fn[fn] += 1
            by_loc[loc] += 1
            by_pair[(fn, loc)] += 1
    return {
        "total": sum(by_fn.values()),
        "by_function": dict(by_fn.most_common()),
        "by_line": dict(by_loc.most_common()),
        "by_fn_line": {f"{f}@{l}": c for (f, l), c in sorted(by_pair.items())},
    }


def patch_avx2_barrett_q19(src_dir: Path, dst_dir: Path) -> None:
    shutil.copytree(src_dir, dst_dir)
    rect_p = dst_dir / "snova_core/snova_rect.h"
    txt = rect_p.read_text(encoding="utf-8")
    old_mult = "    return (gf_t)(((unsigned)a * b) % SNOVA_q);"
    new_mult = (
        "    uint32_t _p = (uint32_t)a * (uint32_t)b;\n"
        "    uint32_t _t = (_p * 3450u) >> 16;\n"
        "    return (gf_t)(_p - 19u * _t);"
    )
    old_t12 = "                T12coef[t_idx] = sk_data[idx] % SNOVA_q;"
    new_t12 = (
        "                uint32_t _b = sk_data[idx];\n"
        "                uint32_t _t = (_b * 3450u) >> 16;\n"
        "                T12coef[t_idx] = (gf_t)(_b - 19u * _t);"
    )
    if txt.count(old_mult) != 1 or txt.count(old_t12) != 1:
        raise RuntimeError("unexpected snova_rect.h anchors for Barrett control")
    rect_p.write_text(txt.replace(old_mult, new_mult, 1).replace(old_t12, new_t12, 1), encoding="utf-8")


def patch_generic_barrett_q19(src_dir: Path, dst_dir: Path) -> None:
    shutil.copytree(src_dir, dst_dir)
    qr_p = dst_dir / "snova_opt_q_r.c"
    lines = qr_p.read_text(encoding="utf-8").splitlines(keepends=True)
    # Replace secret-path % SNOVA_q sites (lines 50..1210) cleanly using ct_mod_q19.
    text = "".join(lines)
    helper = (
        "static inline uint16_t ct_mod_q19(uint32_t x) {\n"
        "\tuint32_t t = (uint32_t)(((uint64_t)x * 226050911ULL) >> 32);\n"
        "\treturn (uint16_t)(x - 19u * t);\n"
        "}\n\n"
    )
    anchor = "static inline uint16_t ct_gf_inverse(uint16_t val) {"
    if text.count(anchor) != 1:
        raise RuntimeError("unexpected ct_gf_inverse anchor")
    text = text.replace(anchor, helper + anchor, 1)

    replacements = [
        ("res = (pow * res) % SNOVA_q;", "res = ct_mod_q19(pow * res);"),
        ("pow = (pow * pow) % SNOVA_q;", "pow = ct_mod_q19(pow * pow);"),
        ("return res % SNOVA_q;", "return ct_mod_q19(res);"),
        ("Qm[i1] = sum % SNOVA_q;", "Qm[i1] = ct_mod_q19(sum);"),
        ("T12coef[t_idx] = sk_data[idx] % SNOVA_q;", "T12coef[t_idx] = (gf_t)ct_mod_q19(sk_data[idx]);"),
        ("F12[i1] = (F12[i1] + P12[mi * SNOVA_v * SNOVA_o * SNOVA_l2 + i1]) % SNOVA_q;",
         "F12[i1] = ct_mod_q19((uint32_t)F12[i1] + P12[mi * SNOVA_v * SNOVA_o * SNOVA_l2 + i1]);"),
        ("P22[i1] = P22[i1] % SNOVA_q;", "P22[i1] = ct_mod_q19(P22[i1]);"),
        ("P22gf[mi * SNOVA_o * SNOVA_o * SNOVA_l2 + i1] = (SNOVA_q - (P22[i1] % SNOVA_q)) % SNOVA_q;",
         "P22gf[mi * SNOVA_o * SNOVA_o * SNOVA_l2 + i1] = (gf_t)ct_mod_q19(SNOVA_q - ct_mod_q19(P22[i1]));"),
        ("skx->F21[i1] = (F21[i1] + P21[i1]) % SNOVA_q;", "skx->F21[i1] = ct_mod_q19((uint32_t)F21[i1] + P21[i1]);"),
        ("skx->F12[i1] = (F12[i1] + P12[i1]) % SNOVA_q;", "skx->F12[i1] = ct_mod_q19((uint32_t)F12[i1] + P12[i1]);"),
        ("whipped_sig[i1] = whipped_sig[i1] % SNOVA_q;", "whipped_sig[i1] = ct_mod_q19(whipped_sig[i1]);"),
        ("sum_t0[i1] = sum_t0[i1] % SNOVA_q;", "sum_t0[i1] = ct_mod_q19(sum_t0[i1]);"),
        ("sum_t1[i1] = sum_t1[i1] % SNOVA_q;", "sum_t1[i1] = ct_mod_q19(sum_t1[i1]);"),
        ("gfm_temp0[i1] = gfm_temp0[i1] % SNOVA_q;", "gfm_temp0[i1] = ct_mod_q19(gfm_temp0[i1]);"),
        ("gfm_temp1[i1] = gfm_temp1[i1] % SNOVA_q;", "gfm_temp1[i1] = ct_mod_q19(gfm_temp1[i1]);"),
        ("gfm_temp2[i1] = gfm_temp2[i1] % SNOVA_q;", "gfm_temp2[i1] = ct_mod_q19(gfm_temp2[i1]);"),
        ("(hash_in_GF16[mi * SNOVA_lr + i1] + SNOVA_q - Fvv_in_GF16Matrix[mi * SNOVA_lr + i1] % SNOVA_q) %\n\t\t\t\t\t    SNOVA_q;",
         "ct_mod_q19((uint32_t)hash_in_GF16[mi * SNOVA_lr + i1] + SNOVA_q - ct_mod_q19(Fvv_in_GF16Matrix[mi * SNOVA_lr + i1]));"),
        ("whipped_F21[i1] = whipped_F21[i1] % SNOVA_q;", "whipped_F21[i1] = ct_mod_q19(whipped_F21[i1]);"),
        ("whipped_F12[i1] = whipped_F12[i1] % SNOVA_q;", "whipped_F12[i1] = ct_mod_q19(whipped_F12[i1]);"),
        ("(gauss[(mi * SNOVA_lr + ti1 * SNOVA_l + ti2)][idx * SNOVA_lr + tj1 * SNOVA_r + tj2] +\n"
         "\t\t\t\t\t\t\t\t     gausstmp1[((mi * SNOVA_r + ti1) * SNOVA_r + tj2) * SNOVA_olr + idx * SNOVA_l2 +\n"
         "\t\t\t\t\t\t\t\t               tj1 * SNOVA_l + ti2]) %\n"
         "\t\t\t\t\t\t\t\t    SNOVA_q;",
         "ct_mod_q19((uint32_t)gauss[(mi * SNOVA_lr + ti1 * SNOVA_l + ti2)][idx * SNOVA_lr + tj1 * SNOVA_r + tj2] +\n"
         "\t\t\t\t\t\t\t\t     gausstmp1[((mi * SNOVA_r + ti1) * SNOVA_r + tj2) * SNOVA_olr + idx * SNOVA_l2 +\n"
         "\t\t\t\t\t\t\t\t               tj1 * SNOVA_l + ti2]);"),
        ("(gauss[(mi * SNOVA_lr + ti1 * SNOVA_l + ti2)][idx * SNOVA_lr + tj1 * SNOVA_r + tj2] +\n"
         "\t\t\t\t\t\t\t\t     gausstmp2[(mi * SNOVA_r * SNOVA_r + ti2 * SNOVA_r + tj2) * SNOVA_olr + idx * SNOVA_lr +\n"
         "\t\t\t\t\t\t\t\t               ti1 * SNOVA_l + tj1]) %\n"
         "\t\t\t\t\t\t\t\t    SNOVA_q;",
         "ct_mod_q19((uint32_t)gauss[(mi * SNOVA_lr + ti1 * SNOVA_l + ti2)][idx * SNOVA_lr + tj1 * SNOVA_r + tj2] +\n"
         "\t\t\t\t\t\t\t\t     gausstmp2[(mi * SNOVA_r * SNOVA_r + ti2 * SNOVA_r + tj2) * SNOVA_olr + idx * SNOVA_lr +\n"
         "\t\t\t\t\t\t\t\t               ti1 * SNOVA_l + tj1]);"),
        ("gauss[i][k] = gauss[i][k] % SNOVA_q;", "gauss[i][k] = ct_mod_q19(gauss[i][k]);"),
        ("gauss[j][k] = gauss[j][k] % SNOVA_q;", "gauss[j][k] = ct_mod_q19(gauss[j][k]);"),
        ("gauss[j][i + 1] = gauss[j][i + 1] % SNOVA_q;", "gauss[j][i + 1] = ct_mod_q19(gauss[j][i + 1]);"),
        ("solution[i] = (gauss[i][SNOVA_o * SNOVA_lr] + SNOVA_q - (sum % SNOVA_q)) % SNOVA_q;",
         "solution[i] = ct_mod_q19((uint32_t)gauss[i][SNOVA_o * SNOVA_lr] + SNOVA_q - ct_mod_q19(sum));"),
        ("(signature_in_GF16[index * SNOVA_lr + i1 * SNOVA_r + j1] % SNOVA_q +\n"
         "\t\t\t\t\t\t     signature_in_GF[index * SNOVA_lr + i1 * SNOVA_r + j1] + SNOVA_q) %\n"
         "\t\t\t\t\t\t    SNOVA_q;",
         "ct_mod_q19((uint32_t)ct_mod_q19(signature_in_GF16[index * SNOVA_lr + i1 * SNOVA_r + j1]) +\n"
         "\t\t\t\t\t\t     signature_in_GF[index * SNOVA_lr + i1 * SNOVA_r + j1] + SNOVA_q);"),
    ]
    for old, new in replacements:
        if old not in text:
            raise RuntimeError(f"missing Barrett patch target in snova_opt_q_r.c: {old[:60]!r}")
        text = text.replace(old, new)
    qr_p.write_text(text, encoding="utf-8")


def find_host_clang(work: Path) -> str | None:
    p_c = work / "cl_probe.c"
    p_b = work / "cl_probe"
    p_c.write_text("int main(void){return 0;}\n", encoding="utf-8")
    for version in range(21, 14, -1):
        cand = shutil.which(f"clang-{version}")
        if not cand:
            continue
        r = subprocess.run([cand, "-std=c11", "-O1", str(p_c), "-o", str(p_b)], capture_output=True, text=True)
        if r.returncode != 0:
            continue
        try:
            if subprocess.run([str(p_b)], capture_output=True, timeout=10).returncode == 0:
                return cand
        except OSError:
            continue
    return None


def parse_kv(stdout: str) -> dict[str, str]:
    out = {}
    for ln in stdout.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write the JSON result to this file")
    args = parser.parse_args()
    started = time.monotonic()

    result: dict = {
        "candidate": CANDIDATE,
        "evidence": EVIDENCE,
        "checks": {},
        "measurements": {},
        "source_sha256": {},
        "status": "FAIL",
    }

    checks, pinned, problems = source_checks()
    result["checks"].update(checks)
    result["source_sha256"] = pinned
    barrett_ok, barrett_summary = check_barrett_identities()
    result["checks"]["barrett_multiply_high_identities_exact_for_q_11_13_19"] = barrett_ok
    result["measurements"]["barrett_exhaustive_verification"] = barrett_summary
    if problems:
        result["problems"] = problems
    if not all(result["checks"].values()):
        return emit(result, args.output)

    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        result["status"] = "SKIP"
        result["skip_reason"] = "x86-64 Linux host required for x86-64 disassembly check"
        return emit(result, args.output)
    gcc = shutil.which("gcc")
    objdump = shutil.which("objdump")
    if not gcc or not objdump:
        result["status"] = "SKIP"
        result["skip_reason"] = "gcc or objdump not found on host"
        return emit(result, args.output)

    with tempfile.TemporaryDirectory(prefix="snova-20-") as tmp:
        work = Path(tmp)
        try:
            host_clang = find_host_clang(work)
            gcc_ver = subprocess.run([gcc, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
            clang_ver = (
                subprocess.run([host_clang, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
                if host_clang else None
            )
            result["measurements"]["host_tools"] = {
                "machine": platform.machine(),
                "gcc": gcc_ver,
                "clang": clang_ver,
                "objdump": subprocess.run([objdump, "--version"], capture_output=True, text=True).stdout.splitlines()[0],
            }

            # Prepare temporary Barrett-patched trees and positive-control / functional drivers.
            barrett_avx2_src = work / "barrett_avx2_src"
            barrett_gen_dir = work / "barrett_gen"
            patch_avx2_barrett_q19(AVX2_BASE / "src", barrett_avx2_src)
            patch_generic_barrett_q19(GEN_TREE, barrett_gen_dir)
            patched_gen_qr_lines = (barrett_gen_dir / "snova_opt_q_r.c").read_text(encoding="utf-8").splitlines()

            pos_c = work / "pos_control.c"
            pos_c.write_text("unsigned pos_mod(unsigned a, unsigned b) { return a % b; }\n", encoding="utf-8")
            func_c = work / "func_driver.c"
            func_c.write_text(FUNC_DRIVER_C, encoding="utf-8")

            # Parameter flags for Table 6 odd-q Alternatives A (q=19), B (q=13), C (q=11) and q=16 I_K.
            gen_sets = {
                "A_q19_r": ["-DSNOVA_v=27", "-DSNOVA_o=4", "-DSNOVA_q=19", "-DSNOVA_l=4", "-DSNOVA_r=6", "-DSNOVA_m1=5"],
                "B_q13_s": ["-DSNOVA_v=27", "-DSNOVA_o=5", "-DSNOVA_q=13", "-DSNOVA_l=4", "-DSNOVA_r=4", "-DSNOVA_m1=5"],
                "C_q11_r": ["-DSNOVA_v=39", "-DSNOVA_o=5", "-DSNOVA_q=11", "-DSNOVA_l=4", "-DSNOVA_r=6", "-DSNOVA_m1=7"],
            }
            avx_sets = {
                "A_q19": ["-DSNOVA_ARCH_PORTABLE_OPT=1", "-DSNOVA_V=27", "-DSNOVA_O=4", "-DSNOVA_Q=19", "-DSNOVA_L=4", "-DSNOVA_R=6", "-DSNOVA_M1=5", "-DSNOVA_PK_EXPAND_SHAKE=1", "-DSNOVA_WRAPPER_STACK=1"],
                "B_q13": ["-DSNOVA_ARCH_PORTABLE_OPT=1", "-DSNOVA_V=27", "-DSNOVA_O=5", "-DSNOVA_Q=13", "-DSNOVA_L=4", "-DSNOVA_R=4", "-DSNOVA_M1=5", "-DSNOVA_PK_EXPAND_SHAKE=1", "-DSNOVA_WRAPPER_STACK=1"],
                "C_q11": ["-DSNOVA_ARCH_PORTABLE_OPT=1", "-DSNOVA_V=39", "-DSNOVA_O=5", "-DSNOVA_Q=11", "-DSNOVA_L=4", "-DSNOVA_R=6", "-DSNOVA_M1=7", "-DSNOVA_PK_EXPAND_SHAKE=1", "-DSNOVA_WRAPPER_STACK=1"],
                "IK_q16": ["-DSNOVA_ARCH_PORTABLE_OPT=1", "-DSNOVA_V=29", "-DSNOVA_O=3", "-DSNOVA_Q=16", "-DSNOVA_L=4", "-DSNOVA_R=8", "-DSNOVA_M1=5", "-DSNOVA_PK_EXPAND_SHAKE=1", "-DSNOVA_WRAPPER_STACK=1"],
            }
            inc_avx = [f"-I{AVX2_BASE / 'src'}", f"-I{AVX2_BASE / 'src/third_party/shake_xkcp'}"]
            inc_avx_bar = [f"-I{barrett_avx2_src}", f"-I{barrett_avx2_src / 'third_party/shake_xkcp'}"]

            # Local x86-64 object compile jobs.
            obj_jobs: list[tuple[str, list[str], Path]] = [
                ("x86_pos_control", [gcc, "-std=c11", "-O2", "-g", "-c", str(pos_c), "-o", str(work / "pos_control.o")], work / "pos_control.o"),
            ]
            for sname, pflags in gen_sets.items():
                for opt in ("-Os", "-O3"):
                    o = work / f"gen_{sname}_gcc_{opt.lstrip('-')}.o"
                    obj_jobs.append((f"generic/{sname}/gcc{opt}", [gcc, "-std=c11", opt, "-g", *pflags, f"-I{GEN_TREE}", "-c", str(GEN_TREE / "snova_opt.c"), "-o", str(o)], o))
            for sname, pflags in avx_sets.items():
                for opt in ("-Os", "-O3"):
                    o = work / f"avx_{sname}_gcc_{opt.lstrip('-')}.o"
                    obj_jobs.append((f"avx2tree/{sname}/gcc{opt}", [gcc, "-std=c11", opt, "-g", *pflags, *inc_avx, "-c", str(AVX2_BASE / "src/snova_core/snova.c"), "-o", str(o)], o))

            # Barrett-patched controls under gcc -Os on Alternative A (q = 19).
            o_bar_avx = work / "avx_A_q19_barrett_gcc_Os.o"
            obj_jobs.append(("avx2tree/A_q19/barrett_gcc-Os", [gcc, "-std=c11", "-Os", "-g", *avx_sets["A_q19"], *inc_avx_bar, "-c", str(barrett_avx2_src / "snova_core/snova.c"), "-o", str(o_bar_avx)], o_bar_avx))
            o_bar_gen = work / "gen_A_q19_barrett_gcc_Os.o"
            obj_jobs.append(("generic/A_q19_r/barrett_gcc-Os", [gcc, "-std=c11", "-Os", "-g", *gen_sets["A_q19_r"], f"-I{barrett_gen_dir}", "-c", str(barrett_gen_dir / "snova_opt.c"), "-o", str(o_bar_gen)], o_bar_gen))

            if host_clang:
                for opt in ("-O3", "-Os", "-O0"):
                    og = work / f"gen_A_q19_clang_{opt.lstrip('-')}.o"
                    oa = work / f"avx_A_q19_clang_{opt.lstrip('-')}.o"
                    obj_jobs.append((f"generic/A_q19_r/clang{opt}", [host_clang, "-std=c11", opt, "-g", *gen_sets["A_q19_r"], f"-I{GEN_TREE}", "-c", str(GEN_TREE / "snova_opt.c"), "-o", str(og)], og))
                    obj_jobs.append((f"avx2tree/A_q19/clang{opt}", [host_clang, "-std=c11", opt, "-g", *avx_sets["A_q19"], *inc_avx, "-c", str(AVX2_BASE / "src/snova_core/snova.c"), "-o", str(oa)], oa))

            # Functional equivalence builds (unmodified vs Barrett-patched under gcc -Os on Alt A q=19).
            avx_sup_srcs = [
                AVX2_BASE / "src/snova_core/drbg.c",
                AVX2_BASE / "src/primitives/snova_aes.c",
                AVX2_BASE / "src/gf16_core/gf16.c",
                AVX2_BASE / "src/gf16_core/gf16m.c",
                AVX2_BASE / "src/gf16_core/gf16m_mul.c",
                AVX2_BASE / "src/platforms/portable_opt/xgf16_opt.c",
                AVX2_BASE / "src/platforms/ref/aes_ref.c",
                AVX2_BASE / "src/third_party/shake_xkcp/KeccakHash.c",
                AVX2_BASE / "src/third_party/shake_xkcp/SimpleFIPS202.c",
                AVX2_BASE / "src/third_party/shake_xkcp/KeccakP-1600-opt64.c",
                AVX2_BASE / "src/third_party/shake_xkcp/KeccakSponge.c",
                AVX2_BASE / "src/third_party/shake_xkcp/snova_shake_ref.c",
                AVX2_BASE / "src/third_party/keccak_legacy/keccak.c",
            ]
            func_jobs = [
                ("func_gen_unmod", [gcc, "-std=c11", "-Os", *gen_sets["A_q19_r"], f"-I{GEN_TREE}", str(GEN_TREE / "snova_opt.c"), str(GEN_TREE / "symmetric.c"), str(GEN_TREE / "sign.c"), str(GEN_TREE / "aes.c"), str(GEN_TREE / "rng.c"), str(func_c), "-o", str(work / "func_gen_unmod")]),
                ("func_gen_barrett", [gcc, "-std=c11", "-Os", *gen_sets["A_q19_r"], f"-I{barrett_gen_dir}", str(barrett_gen_dir / "snova_opt.c"), str(GEN_TREE / "symmetric.c"), str(GEN_TREE / "sign.c"), str(GEN_TREE / "aes.c"), str(GEN_TREE / "rng.c"), str(func_c), "-o", str(work / "func_gen_barrett")]),
                ("func_avx_unmod", [gcc, "-std=c11", "-Os", "-DAVX2_TREE_BUILD=1", *avx_sets["A_q19"], *inc_avx, str(AVX2_BASE / "src/snova_core/snova.c"), *[str(s) for s in avx_sup_srcs], str(func_c), "-o", str(work / "func_avx_unmod")]),
                ("func_avx_barrett", [gcc, "-std=c11", "-Os", "-DAVX2_TREE_BUILD=1", *avx_sets["A_q19"], *inc_avx_bar, str(barrett_avx2_src / "snova_core/snova.c"), *[str(s) for s in avx_sup_srcs], str(func_c), "-o", str(work / "func_avx_barrett")]),
            ]

            def compile_census(item):
                key, cmd, obj = item
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                if r.returncode != 0:
                    raise RuntimeError(f"compile {key} failed: {r.stderr[-800:]}")
                return key, divide_census(objdump, "x86", obj)

            def compile_link(item):
                key, cmd = item
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                if r.returncode != 0:
                    raise RuntimeError(f"link {key} failed: {r.stderr[-800:]}")
                out = subprocess.run([str(work / key)], capture_output=True, text=True, check=True, timeout=30).stdout
                return key, parse_kv(out)

            workers = min(os.cpu_count() or 4, 12)
            with ThreadPoolExecutor(max_workers=workers) as pool:
                f_cens = pool.submit(lambda: dict(pool.map(compile_census, obj_jobs)))
                f_func = pool.submit(lambda: dict(pool.map(compile_link, func_jobs)))
                x86_census = f_cens.result()
                func_eq = f_func.result()

            # Optional cross-compiler checks (auto-detected if installed on runner host).
            cross_results: dict = {}
            for arch_key, gcc_names, od_name in (
                ("a64", ("aarch64-linux-gnu-gcc-15", "aarch64-linux-gnu-gcc"), "aarch64-linux-gnu-objdump"),
                ("ppc", ("powerpc64le-linux-gnu-gcc-15", "powerpc64le-linux-gnu-gcc"), "powerpc64le-linux-gnu-objdump"),
            ):
                xcc = next((shutil.which(n) for n in gcc_names if shutil.which(n)), None)
                xod = shutil.which(od_name)
                if not xcc or not xod:
                    cross_results[arch_key] = {
                        "available": False,
                        "note": "cross-compiler not installed on this host; aarch64/ppc64le gcc -O3 counts in SNOVA-20.md are attributed to @007bsd",
                    }
                    continue
                xver = subprocess.run([xcc, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
                xjobs = [
                    ("pos_control", [xcc, "-std=c11", "-O2", "-g", "-c", str(pos_c), "-o", str(work / f"{arch_key}_pos.o")], work / f"{arch_key}_pos.o"),
                    ("avx2tree_A_q19_O3", [xcc, "-std=c11", "-O3", "-g", *avx_sets["A_q19"], *inc_avx, "-c", str(AVX2_BASE / "src/snova_core/snova.c"), "-o", str(work / f"{arch_key}_avx_q19.o")], work / f"{arch_key}_avx_q19.o"),
                    ("avx2tree_IK_q16_O3", [xcc, "-std=c11", "-O3", "-g", *avx_sets["IK_q16"], *inc_avx, "-c", str(AVX2_BASE / "src/snova_core/snova.c"), "-o", str(work / f"{arch_key}_avx_q16.o")], work / f"{arch_key}_avx_q16.o"),
                    ("avx2tree_A_q19_barrett_O3", [xcc, "-std=c11", "-O3", "-g", *avx_sets["A_q19"], *inc_avx_bar, "-c", str(barrett_avx2_src / "snova_core/snova.c"), "-o", str(work / f"{arch_key}_avx_bar.o")], work / f"{arch_key}_avx_bar.o"),
                    ("generic_A_q19_O3", [xcc, "-std=c11", "-O3", "-g", *gen_sets["A_q19_r"], f"-I{GEN_TREE}", "-c", str(GEN_TREE / "snova_opt.c"), "-o", str(work / f"{arch_key}_gen_q19.o")], work / f"{arch_key}_gen_q19.o"),
                    ("generic_A_q19_barrett_O3", [xcc, "-std=c11", "-O3", "-g", *gen_sets["A_q19_r"], f"-I{barrett_gen_dir}", "-c", str(barrett_gen_dir / "snova_opt.c"), "-o", str(work / f"{arch_key}_gen_bar.o")], work / f"{arch_key}_gen_bar.o"),
                ]
                xcensus = {}
                for xk, xcmd, xobj in xjobs:
                    xr = subprocess.run(xcmd, capture_output=True, text=True, timeout=120)
                    if xr.returncode != 0:
                        raise RuntimeError(f"cross compile {arch_key}/{xk} failed: {xr.stderr[-600:]}")
                    xcensus[xk] = divide_census(xod, arch_key, xobj)
                cross_results[arch_key] = {"available": True, "compiler": xver, "census": xcensus}
        except (RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as error:
            result.setdefault("problems", []).append(str(error))
            return emit(result, args.output)

    result["measurements"]["x86_64_local_divide_census"] = {
        k: {"total": v["total"], "by_function": v["by_function"], "key_secret_lines": {
            lk: lv for lk, lv in v["by_line"].items()
            if lk in {"snova_rect.h:103", "snova_rect.h:671", "snova_opt_q_r.c:483",
                      "snova_opt_q_r.c:58", "snova_opt_q_r.c:62", "snova_opt_q_r.c:1116",
                      "snova_opt_q_r.c:1200", "snova_opt_q_r.c:1201", "snova_opt_q_s.c:483",
                      "snova_opt_q_s.c:58", "snova_opt_q_s.c:56"}
        }}
        for k, v in x86_census.items()
    }
    result["measurements"]["barrett_functional_equivalence_q19"] = {
        "generic_unmod_equals_barrett": func_eq["func_gen_unmod"] == func_eq["func_gen_barrett"],
        "generic_open_rc": int(func_eq["func_gen_barrett"]["open_rc"]),
        "avx2tree_unmod_equals_barrett": func_eq["func_avx_unmod"] == func_eq["func_avx_barrett"],
        "avx2tree_open_rc": int(func_eq["func_avx_barrett"]["open_rc"]),
    }
    result["measurements"]["optional_cross_targets"] = cross_results

    c = result["checks"]
    c["control_x86_positive_mod_emits_hardware_divide"] = x86_census["x86_pos_control"]["total"] >= 1

    # Generic tree x86-64 gcc -Os secret divides across q=19, 13, 11 vs gcc -O3 = 0.
    c["x86_gcc_Os_generic_oddq_emits_secret_divides_across_q_19_13_11"] = all(
        x86_census[f"generic/{s}/gcc-Os"]["by_function"].get("_SNOVA_NAME_SNOVA_OPT_sign", 0) > 0
        and x86_census[f"generic/{s}/gcc-Os"]["by_function"].get("_SNOVA_NAME_SNOVA_OPT_genkeys", 0) > 0
        and x86_census[f"generic/{s}/gcc-Os"]["by_function"].get("_SNOVA_NAME_SNOVA_OPT_sk_expand", 0) > 0
        and x86_census[f"generic/{s}/gcc-Os"]["by_function"].get("expand_T12", 0) > 0
        for s in ("A_q19_r", "B_q13_s", "C_q11_r")
    )
    c["x86_gcc_Os_avx2tree_portable_oddq_emits_secret_divides_at_rect_103_and_671"] = all(
        x86_census[f"avx2tree/{s}/gcc-Os"]["by_line"].get("snova_rect.h:103", 0) > 0
        and x86_census[f"avx2tree/{s}/gcc-Os"]["by_line"].get("snova_rect.h:671", 0) > 0
        and x86_census[f"avx2tree/{s}/gcc-Os"]["by_fn_line"].get("rct_sign_expanded@snova_rect.h:103", 0) > 0
        for s in ("A_q19", "B_q13", "C_q11")
    )
    c["control_x86_gcc_O3_emits_0_divides_on_oddq_targets"] = all(
        x86_census[k]["total"] == 0
        for k in (
            "generic/A_q19_r/gcc-O3", "generic/B_q13_s/gcc-O3", "generic/C_q11_r/gcc-O3",
            "avx2tree/A_q19/gcc-O3", "avx2tree/B_q13/gcc-O3", "avx2tree/C_q11/gcc-O3",
        )
    )
    if host_clang:
        c["control_x86_clang_O3_and_Os_emit_0_divides_while_O0_emits_secret_divides"] = (
            x86_census["generic/A_q19_r/clang-O3"]["total"] == 0
            and x86_census["generic/A_q19_r/clang-Os"]["total"] == 0
            and x86_census["avx2tree/A_q19/clang-O3"]["total"] == 0
            and x86_census["avx2tree/A_q19/clang-Os"]["total"] == 0
            and x86_census["generic/A_q19_r/clang-O0"]["by_function"].get("_SNOVA_NAME_SNOVA_OPT_sign", 0) > 0
            and x86_census["avx2tree/A_q19/clang-O0"]["by_line"].get("snova_rect.h:103", 0) > 0
            and x86_census["avx2tree/A_q19/clang-O0"]["by_line"].get("snova_rect.h:671", 0) > 0
        )

    c["control_q16_emits_0_secret_divides_under_gcc_Os"] = (
        x86_census["avx2tree/IK_q16/gcc-Os"]["by_line"].get("snova_rect.h:103", 0) == 0
        and x86_census["avx2tree/IK_q16/gcc-Os"]["by_line"].get("snova_rect.h:671", 0) == 0
        and x86_census["avx2tree/IK_q16/gcc-Os"]["by_function"].get("expand_T12", 0) == 0
    )

    bar_avx = x86_census["avx2tree/A_q19/barrett_gcc-Os"]
    bar_gen = x86_census["generic/A_q19_r/barrett_gcc-Os"]
    # In both Barrett controls, every secret % SNOVA_q divide vanishes; the only divides
    # remaining inside the signer are the 3 public loop-index i_prime(mi, alpha) % m1 sites
    # (matching the q = 16 build's exact 3 public divides in rct_sign_expanded).
    avx_public_sign_sites = {
        "rct_sign_expanded@rct_sign_gfni.h:160",
        "rct_sign_expanded@rct_sign_scalar.h:378",
        "rct_sign_expanded@rct_sign_scalar.h:500",
    }
    avx_bar_sign_sites = {k for k in bar_avx["by_fn_line"] if k.startswith("rct_sign_expanded@")}
    gen_bar_sign_sites = {k for k in bar_gen["by_fn_line"] if k.startswith("_SNOVA_NAME_SNOVA_OPT_sign@")}
    # Compute the exact line numbers of the public i_prime(mi, alpha) % SNOVA_m1 calls in
    # the patched generic source (the only non-secret modulo operations inside sign).
    gen_public_sign_sites = {
        f"_SNOVA_NAME_SNOVA_OPT_sign@snova_opt_q_r.c:{idx}"
        for idx, ln in enumerate(patched_gen_qr_lines, 1)
        if "i_prime(" in ln
    }
    c["control_barrett_reduction_eliminates_secret_divides_under_gcc_Os_and_matches_outputs"] = (
        bar_avx["by_line"].get("snova_rect.h:103", 0) == 0
        and bar_avx["by_line"].get("snova_rect.h:671", 0) == 0
        and bar_avx["by_function"].get("expand_T12", 0) == 0
        and bar_avx["by_function"].get("gf_mat_mul_add_sec", 0) == 0
        and bar_avx["by_function"].get("gf_mat_mul_add_lr_sec", 0) == 0
        and avx_bar_sign_sites.issubset(avx_public_sign_sites)
        and gen_bar_sign_sites.issubset(gen_public_sign_sites)
        and bar_gen["by_function"].get("_SNOVA_NAME_SNOVA_OPT_genkeys", 0) == 0
        and bar_gen["by_function"].get("_SNOVA_NAME_SNOVA_OPT_sk_expand", 0) == 0
        and bar_gen["by_function"].get("expand_T12", 0) == 0
        and func_eq["func_gen_unmod"] == func_eq["func_gen_barrett"]
        and func_eq["func_gen_barrett"]["open_rc"] == "0"
        and func_eq["func_avx_unmod"] == func_eq["func_avx_barrett"]
        and func_eq["func_avx_barrett"]["open_rc"] == "0"
    )

    # Gate optional cross-compiler checks only when those toolchains are installed.
    for arch_key in ("a64", "ppc"):
        if cross_results[arch_key]["available"]:
            xc = cross_results[arch_key]["census"]
            xbar_gen_sites = {k for k in xc["generic_A_q19_barrett_O3"]["by_fn_line"]
                              if k.startswith("_SNOVA_NAME_SNOVA_OPT_sign@")}
            c[f"cross_{arch_key}_gcc_O3_oddq_emits_secret_divides_eliminated_by_barrett"] = (
                xc["pos_control"]["total"] >= 1
                and xc["avx2tree_A_q19_O3"]["by_line"].get("snova_rect.h:103", 0) > 0
                and xc["avx2tree_A_q19_O3"]["by_line"].get("snova_rect.h:671", 0) > 0
                and xc["avx2tree_A_q19_barrett_O3"]["by_line"].get("snova_rect.h:103", 0) == 0
                and xc["avx2tree_A_q19_barrett_O3"]["by_line"].get("snova_rect.h:671", 0) == 0
                and xc["generic_A_q19_O3"]["by_function"].get("_SNOVA_NAME_SNOVA_OPT_sign", 0) > 0
                and xbar_gen_sites.issubset(gen_public_sign_sites)
            )

    result["status"] = "PASS" if all(c.values()) and not problems else "FAIL"
    print(f"elapsed {time.monotonic() - started:.1f} s", file=sys.stderr)
    return emit(result, args.output)


def render(value, depth: int = 0) -> str:
    if isinstance(value, dict) and value and depth < 3:
        pad = "  " * (depth + 1)
        rows = [f"{pad}{json.dumps(k)}: {render(v, depth + 1)}" for k, v in value.items()]
        return "{\n" + ",\n".join(rows) + "\n" + "  " * depth + "}"
    return json.dumps(value)


def emit(result: dict, output: Path | None) -> int:
    result["status"] = result.pop("status")
    rendered = render(result) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    sys.stdout.flush()
    print(f"{result['status']} {CANDIDATE}", file=sys.stderr)
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


if __name__ == "__main__":
    raise SystemExit(main())
