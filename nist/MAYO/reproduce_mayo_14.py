#!/usr/bin/env python3
"""Reproduce MAYO-14: documented verifier failure value 1 versus actual -1.

The five submitted C trees are SHA-256 pinned for include/mayo.h and src/mayo.c.
The header documents 1 on failure for mayo_verify, mayo_verify_epk, and
mayo_open_epk, while the implementation and specification Algorithm 8 use
MAYO_ERR = -1. A live Reference_Implementation dynamic-parameter binary checks
all four main parameter sets:

* valid signatures return 0 and mayo_open/mayo_open_epk recover the message;
* bit-flipped signatures and truncated mayo_open_epk input return -1, never 1;
* a caller implementing the documented `rc == 1` rejection test therefore
  accepts each invalid input;
* the shipped mayo_open compact-key wrapper rejects the bit-flipped signature,
  bounding the demonstrated fail-open consequence to callers that follow the
  erroneous public-header contract.

The mayo_verify mayo_expand_pk error branch is source-pinned but not fault
injected. No physical big-endian, additional-tree, or downstream runtime test is
claimed. Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing GCC or pdftotext).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
SPEC_PDF = HERE / "MAYO-spec.pdf"
PKG = HERE / "submission/MAYO"
REF = PKG / "Reference_Implementation"
TREES = (
    "Reference_Implementation",
    "Optimized_Implementation",
    "Additional_Implementations/AVX2",
    "Additional_Implementations/GFNI",
    "Additional_Implementations/NEON",
)
SPEC_SHA256 = "1fc7561dc8ffdbe36c101b985266e4d3c8aa88fa580e18ead215a80ac7bb371f"
FILE_SHA256 = {
    "include/mayo.h": "bd98575ab86a90a874d4e794772b85e37f3ff7d50f6b528620136ff1b2d95902",
    "src/mayo.c": "d57c77dff3bafad3e063e000544eedb4390197e56762cb8b10d5758cede54645",
}

DRIVER_C = r"""
#include <stdio.h>
#include <string.h>
#include <mayo.h>
#include <randombytes.h>

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 17);
    randombytes_init(seed, NULL, 256);

    const mayo_params_t *sets[4] = { &MAYO_1, &MAYO_2, &MAYO_3, &MAYO_5 };
    const char *names[4] = { "MAYO_1", "MAYO_2", "MAYO_3", "MAYO_5" };
    static unsigned char pk[CPK_BYTES_MAX], sk[CSK_BYTES_MAX], sig[SIG_BYTES_MAX];
    static pk_t epk;
    static unsigned char sm[SIG_BYTES_MAX + 16], m_out[SIG_BYTES_MAX + 16];
    const unsigned char msg[3] = "abc";

    printf("{\"sets\":{");
    int all_ok = 1;
    for (int idx = 0; idx < 4; idx++) {
        const mayo_params_t *p = sets[idx];
        size_t sl = 0, ml = 0;
        if (mayo_keypair(p, pk, sk) != MAYO_OK) return 2;
        if (mayo_sign_signature(p, sig, &sl, msg, sizeof msg, sk) != MAYO_OK) return 3;
        if (mayo_expand_pk(p, pk, epk.p) != MAYO_OK) return 4;
        memcpy(sm, sig, sl);
        memcpy(sm + sl, msg, sizeof msg);

        int v_ok = mayo_verify(p, msg, sizeof msg, sig, pk);
        int vepk_ok = mayo_verify_epk(p, msg, sizeof msg, sig, epk.p);
        int oepk_ok = mayo_open_epk(p, m_out, &ml, sm, sl + sizeof msg, epk.p);
        int oepk_msg_ok = (ml == sizeof msg && memcmp(m_out, msg, sizeof msg) == 0);
        ml = 0;
        int open_ok = mayo_open(p, m_out, &ml, sm, sl + sizeof msg, pk);
        int open_msg_ok = (ml == sizeof msg && memcmp(m_out, msg, sizeof msg) == 0);

        sig[0] ^= 1;
        sm[0] ^= 1;
        int v_bad = mayo_verify(p, msg, sizeof msg, sig, pk);
        int vepk_bad = mayo_verify_epk(p, msg, sizeof msg, sig, epk.p);
        int oepk_bad = mayo_open_epk(p, m_out, &ml, sm, sl + sizeof msg, epk.p);
        int oepk_short = mayo_open_epk(p, m_out, &ml, sm, sl - 1, epk.p);
        int open_bad = mayo_open(p, m_out, &ml, sm, sl + sizeof msg, pk);

        /* Literal implementation of the header's documented `== 1` rejection. */
        int doc_accepts[4] = { v_bad != 1, vepk_bad != 1, oepk_bad != 1, oepk_short != 1 };
        int set_ok = (
            v_ok == 0 && vepk_ok == 0 && oepk_ok == 0 && open_ok == 0
            && oepk_msg_ok && open_msg_ok
            && v_bad == -1 && vepk_bad == -1 && oepk_bad == -1
            && oepk_short == -1 && open_bad == -1
            && doc_accepts[0] && doc_accepts[1] && doc_accepts[2] && doc_accepts[3]
        );
        if (!set_ok) all_ok = 0;
        printf("%s\"%s\":{\"valid\":[%d,%d,%d,%d],\"invalid\":[%d,%d,%d,%d],\"nist_open_invalid\":%d,\"documented_caller_accepts_invalid\":[%d,%d,%d,%d],\"ok\":%d}",
               idx ? "," : "", names[idx], v_ok, vepk_ok, oepk_ok, open_ok,
               v_bad, vepk_bad, oepk_bad, oepk_short, open_bad,
               doc_accepts[0], doc_accepts[1], doc_accepts[2], doc_accepts[3], set_ok);
    }
    printf("},\"all_ok\":%d}\n", all_ok);
    return all_ok ? 0 : 1;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def check_sources(pdftotext: str) -> dict:
    require(sha256_file(SPEC_PDF) == SPEC_SHA256, "MAYO-spec.pdf SHA-256 mismatch")
    pages = subprocess.check_output([pdftotext, str(SPEC_PDF), "-"], text=True).split("\f")
    page16 = pages[15] if len(pages) >= 16 else ""
    spec_anchors = {
        "algorithm_8": "Algorithm 8 MAYO.Verify(epk, M, sig)" in page16,
        "zero_or_negative": "valid (result = 0) or invalid (result < 0)" in page16,
    }
    require(all(spec_anchors.values()), "Algorithm 8 return-value anchors missing")

    header = (REF / "include/mayo.h").read_text().splitlines()
    mayo_c = (REF / "src/mayo.c").read_text().splitlines()
    anchors = {
        "status_constants": "#define MAYO_OK 0" in header[64] and "#define MAYO_ERR -1" in header[65],
        "verify_doc_1": "returns 0, otherwise 1" in header[231] and "succeeded, 1 otherwise" in header[239],
        "verify_epk_doc_1": "succeeded, 1 otherwise" in header[258],
        "open_epk_doc_1": "succeeded, 1 otherwise" in header[277],
        "verify_epk_error": "return MAYO_ERR; // bad signature" in mayo_c[791],
        "open_epk_short_error": "return MAYO_ERR;" in mayo_c[799],
        "verify_expand_error": "return MAYO_ERR;" in mayo_c[817],
    }
    require(all(anchors.values()), "public-header/implementation anchors missing")

    pins = {}
    for rel, expected in FILE_SHA256.items():
        pins[rel] = {
            tree: sha256_file(PKG / tree / rel) == expected
            for tree in TREES
        }
        require(all(pins[rel].values()), f"pinned source mismatch: {rel}")
    return {"spec_anchors": spec_anchors, "source_anchors": anchors, "pins": pins}


def run_live(gcc: str, work: Path) -> dict:
    driver = work / "driver.c"
    exe = work / "driver"
    driver.write_text(DRIVER_C)
    cmd = [
        gcc, "-O2", "-std=gnu99", "-DMAYO_BUILD_TYPE_REF", "-DENABLE_PARAMS_DYNAMIC",
        f"-I{REF}/include", f"-I{REF}/src", f"-I{REF}/src/common", f"-I{REF}/src/generic",
        str(REF / "src/mayo.c"), str(REF / "src/arithmetic.c"), str(REF / "src/params.c"),
        str(REF / "src/common/mem.c"), str(REF / "src/common/fips202.c"),
        str(REF / "src/common/aes_c.c"), str(REF / "src/common/randombytes_ctrdrbg.c"),
        str(driver), "-o", str(exe),
    ]
    built = subprocess.run(cmd, capture_output=True, text=True)
    require(built.returncode == 0, f"build failed: {built.stderr}")
    proc = subprocess.run([str(exe)], capture_output=True, text=True)
    require(proc.stdout.strip(), f"no JSON output (rc={proc.returncode}): {proc.stderr}")
    parsed = json.loads(proc.stdout)
    require(proc.returncode == 0 and parsed.get("all_ok") == 1, f"live witness gate failed: {parsed}")
    require(set(parsed.get("sets", {})) == {"MAYO_1", "MAYO_2", "MAYO_3", "MAYO_5"}, "parameter-set coverage incomplete")
    return parsed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    gcc = shutil.which("gcc")
    pdftotext = shutil.which("pdftotext")
    if not gcc or not pdftotext:
        reason = "missing gcc" if not gcc else "missing pdftotext"
        result = {"candidate": "MAYO-14", "status": "SKIP", "reason": reason}
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2) + "\n")
        print(f"SKIP MAYO-14: {reason}")
        return 77

    try:
        sources = check_sources(pdftotext)
        with tempfile.TemporaryDirectory(prefix="mayo14_") as td:
            live = run_live(gcc, Path(td))
        result = {
            "candidate": "MAYO-14",
            "status": "PASS",
            "sources": sources,
            "live": live,
            "expand_pk_fault_injection": "not run; source-derived branch only",
            "runtime_scope": "Reference_Implementation dynamic ref; MAYO-1/2/3/5",
        }
        rc = 0
    except (RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        result = {"candidate": "MAYO-14", "status": "FAIL", "error": str(exc)}
        rc = 1
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n")
    if args.json:
        print(json.dumps(result, indent=2))
    elif result["status"] == "PASS":
        print("PASS MAYO-14: 5/5 trees pinned; MAYO-1/2/3/5 return -1 (not documented 1), documented callers accept invalid inputs, mayo_open rejects")
    else:
        print(f"FAIL MAYO-14: {result.get('error', 'unknown error')}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
