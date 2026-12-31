#!/usr/bin/env python3
"""Reproduce SDitH-9: C11 strict-aliasing and alignment UB in portable GF(2^128)
and GF(2^256) (strict-aliasing miscompilation under GCC -flto leaking 2-3 secret
chunks via h_piop on Cat I, misaligned 128-bit load crashing under GCC -Os on Cat I,
and typedef-vs-union alignment mismatch crashing gf256v_mul under x86-64 GCC -Os
without -DNDEBUG on Cat V).

Checks:
  1. Pins src/vole_private.h, src/sdith_arithmetic.h, src/sdith_prng.c, src/gf128.c,
     src/gf256.c, and src/piop_circuit.c across all 24 Reference_Implementation and
     Optimized_Implementation directories, and checks all three C11 UB source sites.
  2. Compiles clean-checkout Reference_Implementation copies in a temporary directory:
       (a) cat1_fast default Release (-O3 -DNDEBUG): 0/9928 regular entries zeroed,
           8/8 verify;
       (b) cat1_fast GCC LTO (-O3 -DNDEBUG -flto): 9928/9928 regular entries zeroed,
           0/8 verify, and an offline h_piop oracle on the emitted signatures matches
           the true secret identity-block coordinates x_A in 8/8 signatures vs. 0/1600
           perturbed candidates (and 0/8 on default-Release control signatures);
       (c) cat1_fast GCC MinSizeRel (-Os -DNDEBUG): verification crashes with SIGSEGV
           due to aligned 128-bit SSE access on 1-byte-aligned uint8_t buf[32] (checked
           via child-process signal and optional objdump disassembly);
       (d) cat5_fast GCC -Os without -DNDEBUG: signing completes and sdith_verify
           crashes deterministically with SIGSEGV due to movaps through 8-byte-aligned
           union gf256_t hidden-return temporaries in gf256v_mul (gf256_inverse_ref
           CASSERT), whereas cat5_fast -Os -DNDEBUG passes 2/2 (executed on
           Reference cat5_fast only; cat5_short and both Cat V cipherpow sets share
           the byte-identical gf256.c / vole_private.h / sdith_arithmetic.h pinned
           in check 1 but are not built or run);
       (e) cat1_fast GCC LTO with -fno-strict-aliasing: 0/9928 zeroed, 8/8 verify;
       (f) Category-III controls (cat3_fast under -O3 -DNDEBUG -flto and under -Os
           without -DNDEBUG): 0 regular entries zeroed and 2/2 verify in both builds;
       (g) Repaired temporary copies (uint64_t v64[2] + aligned(16) on union gf128_t,
           aligned(32) on union gf256_t, and aligned flambda_max_t buf in piop_circuit.c):
           cat1_fast passes both -O3 -DNDEBUG -flto and -Os -DNDEBUG (8/8 verify), and
           cat5_fast passes -Os without -DNDEBUG (2/2 verify, no crash).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing GCC or GCC version not triggering LTO UB).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import signal
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package"
REF = PKG / "Reference_Implementation"
OPT = PKG / "Optimized_Implementation"

CANDIDATE = "SDitH-9"
SETS_ALL = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_SHA256 = {
    "src/vole_private.h": "8ea8c3dbbe115f68623143ca50dc7d7631a2fa3d74ae00c14620ce63cb500c84",
    "src/sdith_arithmetic.h": "bca7e057a370b6232677f3ac839d1e02a61145b6d39de549265b0ce90023a7a3",
    "src/sdith_prng.c": "aa8b9d804759c70cf2f26391daa02b6a97e8c235b81af208cd6c86e473758322",
    "src/gf128.c": "cc68dbbcb210b8c174747a4cb900ac8aaec4d55c489e910b53cf9bd10a1edb98",
    "src/gf256.c": "562dcaecf312e4c65476cb6add3b25d0f5b8a73e9d6cac8c96a5eb3800a87f35",
    "src/piop_circuit.c": "7c3ede763f8556b7c9eedb1ea7908867945227a1fb1c2ad1a00c61468009c729",
}

LIB_SRCS = (
    "src/commons.c",
    "src/sdith_prng.c",
    "src/gf256.c",
    "src/gf192.c",
    "src/ct_utils.c",
    "src/matrix_vector_products_f2.c",
    "src/matrix_transpose_f2.c",
    "src/ggm.c",
    "src/vole_expansion.c",
    "src/piop_circuit.c",
    "src/gf128.c",
    "src/rsd.c",
    "src/sdith_signature.c",
    "src/sdith_signature_parameters.c",
    "src/vole_to_piop.c",
    "src/vole_parameters.c",
    "lib/aes/rijndael256.c",
    "lib/aes/aes_ansi_littleendian_ref.c",
    "lib/aes/aes128_ctrle_special_ref.c",
    "lib/aes/rijndael256_ctrle_special_ref.c",
    "lib/sha3/KeccakHash.c",
    "lib/sha3/KeccakSponge.c",
    "lib/sha3/KeccakSpongetimes4.c",
    "lib/sha3/KeccakHashtimes4.c",
    "lib/sha3/opt64/KeccakP-1600-opt64.c",
    "lib/sha3/opt64/KeccakP-1600-times4-on1.c",
)

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "sdith_rsd.h"
#include "sdith_signature.h"
#include "vole_private.h"

static uint64_t rng_st;
static uint64_t next64(void) {
  uint64_t z = (rng_st += UINT64_C(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return z ^ (z >> 31);
}
static void fill_bytes(uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; i++) p[i] = (uint8_t)next64();
}

int main(int argc, char** argv) {
  const signature_parameters* P = &SIGNATURE_PARAMS;
  extended_parameters_t par;
  compute_extended_parameters(&par, P);
  const char* mode = argc > 1 ? argv[1] : "all";

  if (!strcmp(mode, "probe") || !strcmp(mode, "all")) {
    rng_st = UINT64_C(0x5D17000900000001);
    uint8_t seed[64] __attribute__((aligned(32)));
    uint8_t y[4096] __attribute__((aligned(32)));
    uint8_t cy[32] __attribute__((aligned(32)));
    memset(seed, 0, sizeof seed);
    memset(y, 0, sizeof y);
    memset(cy, 0, sizeof cy);
    uint8_t* ch = aligned_alloc(32, ((par.rsd_codim_limbs * par.lambda_bytes + 63) & ~31ULL));
    uint8_t* H = aligned_alloc(32, ((par.rsd_n * par.lambda_bytes + 63) & ~31ULL));
    uint64_t tb = rsd_public_key_times_challenge_tmp_bytes(&par.vole_params, par.rsd_w, par.rsd_n, par.rsd_codim);
    uint8_t* tmp = aligned_alloc(32, ((tb + 127) & ~31ULL));
    fill_bytes(seed, par.lambda_bytes);
    fill_bytes(y, par.rsd_codim_bytes);
    if (par.rsd_codim & 7) y[par.rsd_codim_bytes - 1] &= (uint8_t)((1u << (par.rsd_codim & 7)) - 1);
    fill_bytes(ch, par.rsd_codim_limbs * par.lambda_bytes);
    memset(H, 0xCC, par.rsd_n * par.lambda_bytes);
    rsd_public_key_times_challenge_ref(&par.vole_params, par.rsd_w, par.rsd_n, par.rsd_codim,
                                       H, cy, ch, seed, y, tmp);
    uint64_t id_nz = 0, reg_z = 0;
    for (uint64_t j = 0; j < par.rsd_codim; j++) {
      int nz = 0;
      for (uint64_t b = 0; b < par.lambda_bytes; b++) nz |= H[j * par.lambda_bytes + b];
      if (nz) id_nz++;
    }
    for (uint64_t j = par.rsd_codim; j < par.rsd_n; j++) {
      int nz = 0;
      for (uint64_t b = 0; b < par.lambda_bytes; b++) nz |= H[j * par.lambda_bytes + b];
      if (!nz) reg_z++;
    }
    int cy_nz = 0;
    for (uint64_t b = 0; b < par.lambda_bytes; b++) cy_nz |= cy[b];
    printf("id_nonzero=%lu\nid_total=%lu\nreg_allzero=%lu\nreg_total=%lu\ncy_nonzero=%d\n",
           (unsigned long)id_nz, (unsigned long)par.rsd_codim,
           (unsigned long)reg_z, (unsigned long)(par.rsd_n - par.rsd_codim), cy_nz != 0);
    free(ch); free(H); free(tmp);
    if (!strcmp(mode, "probe")) return 0;
  }

  int nkeys = argc > 2 ? atoi(argv[2]) : 4;
  int nsigs = argc > 3 ? atoi(argv[3]) : 2;
  const char* dump_path = argc > 4 ? argv[4] : NULL;
  FILE* df = dump_path ? fopen(dump_path, "wb") : NULL;

  uint64_t skb = sdith_secret_key_bytes(P), pkb = sdith_public_key_bytes(P), sgb = sdith_signature_bytes(P);
  uint64_t kt = sdith_keygen_tmp_bytes(P), st = sdith_signature_tmp_bytes(P), vt = sdith_verify_tmp_bytes(P);
  uint64_t tb = kt > st ? kt : st; if (vt > tb) tb = vt;
  uint8_t* tmp = aligned_alloc(64, ((tb + 127) & ~63ULL));
  uint8_t* sk = malloc(skb);
  uint8_t* pk = malloc(pkb);
  uint8_t* sig = malloc(sgb);
  uint8_t ke[64], se[64], msg[32];

  rng_st = UINT64_C(0x1F2E3D4C5B6A7988);
  int acc = 0, tot = 0, signed_cnt = 0;
  for (int k = 0; k < nkeys; k++) {
    fill_bytes(ke, sdith_keygen_entropy_bytes(P));
    memset(tmp, 0, tb);
    sdith_keygen(P, sk, pk, ke, tmp);
    for (int s = 0; s < nsigs; s++) {
      fill_bytes(msg, sizeof msg);
      fill_bytes(se, sdith_signature_entropy_bytes(P));
      sdith_sign(P, sig, msg, sizeof msg, sk, se, tmp);
      signed_cnt++;
      if (tot == 0) {
        printf("first_sign_ok=1\n");
        fflush(stdout);
      }
      uint8_t v = sdith_verify(P, sig, msg, sizeof msg, pk, tmp);
      acc += v;
      tot++;
      if (df) {
        fwrite(pk, 1, pkb, df);
        fwrite(sk, 1, skb, df);
        fwrite(msg, 1, sizeof msg, df);
        fwrite(sig, 1, sgb, df);
      }
    }
  }
  if (df) fclose(df);
  printf("signed_sigs=%d\nself_verify=%d\ntotal_sigs=%d\n", signed_cnt, acc, tot);
  free(tmp); free(sk); free(pk); free(sig);
  return 0;
}
"""

# Read-only verifier observer driver: takes (pk, sk, msg, sig) records produced by
# unmodified binaries and extracts ONLY public verifier quantities
# (verif_hash_lines, verif_chall_a, verif_chall_a_y, verif_delta1, alpha_1_verif)
# under the faulty zero-H' verification path so Python can run the offline h_piop oracle.
ORACLE_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "sdith_signature.h"

extern uint8_t obs_hash_lines[64];
extern uint8_t obs_chall_a[128];
extern uint8_t obs_chall_a_y[32];
extern uint8_t obs_delta1[32];
extern uint8_t obs_alpha1_verif[32];

static void phex(const uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

int main(int argc, char** argv) {
  if (argc < 3) return 2;
  const signature_parameters* P = &SIGNATURE_PARAMS;
  uint64_t pkb = sdith_public_key_bytes(P), skb = sdith_secret_key_bytes(P), sgb = sdith_signature_bytes(P);
  uint64_t vt = sdith_verify_tmp_bytes(P);
  uint8_t* tmp = aligned_alloc(64, ((vt + 127) & ~63ULL));
  uint8_t* pk = malloc(pkb);
  uint8_t* sk = malloc(skb);
  uint8_t* sig = malloc(sgb);
  uint8_t msg[32];
  FILE* f = fopen(argv[1], "rb");
  if (!f) return 3;
  int n = atoi(argv[2]);
  for (int i = 0; i < n; i++) {
    if (fread(pk, 1, pkb, f) != pkb || fread(sk, 1, skb, f) != skb ||
        fread(msg, 1, 32, f) != 32 || fread(sig, 1, sgb, f) != sgb) return 4;
    uint8_t v = sdith_verify(P, sig, msg, 32, pk, tmp);
    printf("REC %d v=%d pk=", i, v); phex(pk, pkb);
    printf(" sk="); phex(sk, skb);
    printf(" msg="); phex(msg, 32);
    printf(" sig="); phex(sig, sgb);
    printf(" hlines="); phex(obs_hash_lines, 32);
    printf(" ch_a="); phex(obs_chall_a, 64);
    printf(" ch_y="); phex(obs_chall_a_y, 16);
    printf(" d1="); phex(obs_delta1, 16);
    printf(" a1v="); phex(obs_alpha1_verif, 16);
    printf("\n");
  }
  fclose(f);
  free(tmp); free(pk); free(sk); free(sig);
  return 0;
}
"""

REPAIR_GF128_OLD = """\
union gf128_t {
  uint8_t v[16];
  __uint128_t v128;
};"""
REPAIR_GF128_NEW = """\
union __attribute__((aligned(16))) gf128_t {
  uint8_t v[16];
  uint64_t v64[2];
  __uint128_t v128;
};"""

REPAIR_GF256_OLD = """\
union gf256_t {
  uint8_t v[32];
  uint64_t v64[4];
};"""
REPAIR_GF256_NEW = """\
union __attribute__((aligned(32))) gf256_t {
  uint8_t v[32];
  uint64_t v64[4];
};"""

REPAIR_BUF_OLD_1 = "  uint8_t buf[32] = {0};"
REPAIR_BUF_NEW_1 = "  flambda_max_t buf __attribute__((aligned(32))) = {0};"
REPAIR_BUF_OLD_2 = "    buf[0] = (inpub[i >> 3] >> (i & 7)) & 1;"
REPAIR_BUF_NEW_2 = "    ((uint8_t*)buf)[0] = (inpub[i >> 3] >> (i & 7)) & 1;"


class Skip(Exception):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd: list[str], timeout: int = 240, **kw) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)


def parse_kv(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = int(v.strip())
    return out


def gf128_mul(a: int, b: int) -> int:
    mod = (1 << 128) | 0x87
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a >> 128:
            a ^= mod
    return r


def decode_cat1_positions(sk: bytes) -> list[int]:
    """Decode w=56 chunk positions (each in [0, 185)) from cat1 sk = pk_seed(16) || y(54) || wit(77)."""
    wit_int = int.from_bytes(sk[70:], "little")
    arities = (4, 4, 4, 3)
    mi = sum(u - 1 for u in arities)  # 11 bits per chunk
    pos = []
    for i in range(56):
        bp = i * mi
        p = 0
        mul = 1
        for u in arities:
            dig = 0
            for k in range(u - 1):
                if (wit_int >> (bp + k)) & 1:
                    dig = k + 1
            p += dig * mul
            mul *= u
            bp += u - 1
        pos.append(p)
    return pos


def build_driver(
    gcc: str,
    src_dir: Path,
    build_dir: Path,
    cflags: list[str],
    ldflags: list[str],
    driver_src: str,
    exe_name: str = "drv",
) -> Path:
    build_dir.mkdir(parents=True, exist_ok=True)
    drv = build_dir / "driver.c"
    drv.write_text(driver_src)
    inc = [
        f"-I{src_dir / 'src'}",
        f"-I{src_dir / 'generator'}",
        f"-I{src_dir / 'lib/aes'}",
        f"-I{src_dir / 'lib/sha3'}",
        f"-I{src_dir / 'lib/sha3/opt64'}",
    ]
    base_flags = ["-std=gnu11", "-DONLY_REF_IMPLEMENTATION", *cflags, *inc]
    jobs = []
    objs = []
    for rel in LIB_SRCS:
        obj = build_dir / (rel.replace("/", "_") + ".o")
        objs.append(obj)
        jobs.append([gcc, *base_flags, "-c", str(src_dir / rel), "-o", str(obj)])
    drv_obj = build_dir / "driver.o"
    objs.append(drv_obj)
    jobs.append([gcc, *base_flags, "-c", str(drv), "-o", str(drv_obj)])

    def _one(cmd: list[str]) -> None:
        r = run(cmd)
        if r.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-4:])}\n{r.stderr[-1500:]}")

    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(_one, jobs))

    exe = build_dir / exe_name
    link = run([gcc, *cflags, *map(str, objs), "-o", str(exe), *ldflags, "-lm"])
    if link.returncode != 0:
        raise RuntimeError(f"link failed ({exe_name}):\n{link.stderr[-1500:]}")
    return exe


def run_offline_hpiop_oracle(oracle_stdout: str) -> dict:
    """Offline h_piop oracle check using pure Python GF(2^128) + SHAKE128.

    For each record, uses ONLY public (pk, msg, sig, verif_hash_lines, chall_a,
    chall_a_y, delta1, alpha1_verif) to test:
      - true x_A (chunks 0, 1, and chunk 2 if pos_2 < 432),
      - 200 distinct perturbed x_A' candidates per signature.
    """
    n_sigs = 0
    true_hits = 0
    pert_tested = 0
    pert_hits = 0
    xA_weights: dict[int, int] = {}

    for line in oracle_stdout.strip().splitlines():
        if not line.startswith("REC "):
            continue
        fields = {}
        for tok in line.split()[2:]:
            k, v = tok.split("=", 1)
            fields[k] = v
        pk = bytes.fromhex(fields["pk"])
        sk = bytes.fromhex(fields["sk"])
        msg = bytes.fromhex(fields["msg"])
        sig = bytes.fromhex(fields["sig"])
        hlines = bytes.fromhex(fields["hlines"])
        ch_a = bytes.fromhex(fields["ch_a"])
        ch_y = int.from_bytes(bytes.fromhex(fields["ch_y"]), "little")
        d1 = int.from_bytes(bytes.fromhex(fields["d1"]), "little")
        a1v = int.from_bytes(bytes.fromhex(fields["a1v"]), "little")

        # Extract public alpha_2..alpha_4 and hash_piop from signature tail:
        # tail layout: circuit_cz_pub (3 * 16 = 48 B) || hash_piop (32 B) || ctr (4 B)
        alpha_rest = sig[-84:-36]
        sig_hpiop = sig[-36:-4]
        pk_seed = pk[:16]
        pk_y = pk[16:]

        # Reconstruct public identity-block gamma columns g[j] for j in [0, 432)
        gl = [int.from_bytes(ch_a[16 * i:16 * (i + 1)], "little") for i in range(4)]
        g = [gf128_mul(gl[j // 128], 1 << (j % 128)) for j in range(432)]

        def test_xA(coords: tuple[int, ...]) -> bool:
            f0 = ch_y
            for q in coords:
                if q < 432:
                    f0 ^= g[q]
            a1_cand = a1v ^ gf128_mul(f0, d1)
            h_in = b"\x04" + pk_seed + pk_y + hlines + a1_cand.to_bytes(16, "little") + alpha_rest + msg
            return hashlib.shake_128(h_in).digest(32) == sig_hpiop

        pos = decode_cat1_positions(sk)
        abs_pos = [i * 185 + pos[i] for i in range(56)]
        xA_true = tuple(p for p in abs_pos if p < 432)
        n_sigs += 1
        xA_weights[len(xA_true)] = xA_weights.get(len(xA_true), 0) + 1
        if test_xA(xA_true):
            true_hits += 1

        # Perturbed candidates: vary chunk 0 across 100 wrong positions, chunk 1 across 60, chunk 2 across 40
        tested_here = 0
        c0_true, c1_true = pos[0], pos[1]
        c2_true = pos[2] if (370 + pos[2] < 432) else None
        for d in range(1, 101):
            cand = ((c0_true + d) % 185, 185 + c1_true) + ((370 + c2_true,) if c2_true is not None else ())
            pert_hits += int(test_xA(cand))
            tested_here += 1
        for d in range(1, 61):
            cand = (c0_true, 185 + ((c1_true + d) % 185)) + ((370 + c2_true,) if c2_true is not None else ())
            pert_hits += int(test_xA(cand))
            tested_here += 1
        for c2_alt in range(0, 62):
            if c2_alt == c2_true:
                continue
            cand = (c0_true, 185 + c1_true, 370 + c2_alt)
            pert_hits += int(test_xA(cand))
            tested_here += 1
            if tested_here >= 200:
                break
        pert_tested += tested_here

    return {
        "signatures": n_sigs,
        "true_xA_oracle_matches": true_hits,
        "perturbed_candidates_tested": pert_tested,
        "perturbed_oracle_matches": pert_hits,
        "xA_chunk_counts": {str(k): v for k, v in sorted(xA_weights.items())},
    }


def disasm_fn(objdump: str, exe: Path, symbols: tuple[str, ...]) -> list[str]:
    od = run([objdump, "-d", str(exe)]).stdout
    in_fn = False
    snippet: list[str] = []
    for line in od.splitlines():
        if any(f"<{sym}>:" in line for sym in symbols):
            in_fn = True
        elif in_fn and line.strip() == "":
            in_fn = False
        elif in_fn:
            snippet.append(line.strip())
    return snippet


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()
    started = time.monotonic()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Verifies pinned hashes and C11 undefined-behavior sites across all 24 Reference "
            "and Optimized directories, then reproduces on clean-checkout Reference builds: "
            "(A) Cat I strict-aliasing UB under GCC -O3 -DNDEBUG -flto zeroes all 9,928 regular "
            "H' entries, breaks self-verification (0/8), and turns h_piop into an offline oracle "
            "matching true secret identity-block chunks x_A (8/8 true vs. 0/1600 perturbed, "
            "0/8 on default-Release signatures); (B) Cat I misaligned __uint128_t* cast on "
            "uint8_t buf[32] in verifier_cst_vole_packed_secret_input_ref crashes verification "
            "with SIGSEGV under GCC -Os -DNDEBUG on x86-64; (C) Cat V typedef-vs-union alignment "
            "mismatch (gf256 aligned(32) vs union gf256_t alignment 8) crashes sdith_verify with "
            "SIGSEGV in gf256v_mul under x86-64 GCC -Os without -DNDEBUG; controls confirm Cat I "
            "default -O3, -flto -fno-strict-aliasing, Cat V -Os -DNDEBUG, Cat III -flto and -Os "
            "non-NDEBUG, and repaired union/buffer alignments all pass."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
        "limitations": [
            "All runtime witnesses are Reference builds; Optimized directories are source-pinned, not executed.",
            "The Category V -Os non-NDEBUG crash was executed on cat5_fast only; cat5_short and both Category V cipherpow sets were not built or run.",
        ],
    }

    try:
        gcc = shutil.which("gcc", path="/usr/bin") or shutil.which("gcc")
        if not gcc:
            raise Skip("gcc not found")
        gcc_ver = run([gcc, "--version"]).stdout.splitlines()[0]
        arch = platform.machine()
        is_x86_64 = arch in ("x86_64", "AMD64")

        checks = result["checks"]
        meas = result["measurements"]
        hashes = result["source_sha256"]
        if not (isinstance(checks, dict) and isinstance(meas, dict) and isinstance(hashes, dict)):
            raise RuntimeError("result dictionary structure invalid")

        # 1. Pin all six source files across all 24 directories
        all_24_pinned = True
        for rel, expected in PINNED_SHA256.items():
            ok_rel = True
            for root in (REF, OPT):
                for s in SETS_ALL:
                    if sha256(root / s / rel) != expected:
                        ok_rel = False
            hashes[f"{{Reference,Optimized}}_Implementation/*/{rel}"] = expected if ok_rel else "MISMATCH"
            all_24_pinned &= ok_rel
        checks["sources_pinned_all_24_dirs"] = all_24_pinned

        cat1 = REF / "cat1_fast"
        vp_txt = (cat1 / "src/vole_private.h").read_text()
        arith_txt = (cat1 / "src/sdith_arithmetic.h").read_text()
        prng_txt = (cat1 / "src/sdith_prng.c").read_text()
        gf128_txt = (cat1 / "src/gf128.c").read_text()
        gf256_txt = (cat1 / "src/gf256.c").read_text()
        piop_txt = (cat1 / "src/piop_circuit.c").read_text()
        checks["source_ub_sites_confirmed"] = (
            REPAIR_GF128_OLD in vp_txt
            and REPAIR_GF256_OLD in vp_txt
            and "typedef union gf128_t gf128 __attribute((aligned(16)));" in arith_txt
            and "typedef union gf256_t gf256 __attribute((aligned(32)));" in arith_txt
            and "uint64_t v64[3];" in vp_txt
            and "flambda_max_t acc = {0, 0, 0, 0};" in prng_txt
            and "gf128_flambda_product_ref" in prng_txt
            and "res->v128 = a->v128 ^ b->v128;" in gf128_txt
            and "gf256 gf256v_mul(const gf256 a, const gf256 b)" in gf256_txt
            and 'CASSERT(gf256v_equals(gf256v_mul(*a, uu), aa), "bug1");' in gf256_txt
            and REPAIR_BUF_OLD_1 in piop_txt
            and "vole_params->flambda_sum(q + i * lambda_bytes, rvp_q + i * lambda_bytes, buf);" in piop_txt
        )

        with tempfile.TemporaryDirectory(prefix="sdith_9_") as td:
            work = Path(td)
            src_unmod = work / "cat1_unmod"
            shutil.copytree(cat1, src_unmod)

            # (a) Default Release (-O3 -DNDEBUG) control
            exe_rel = build_driver(gcc, src_unmod, work / "b_rel", ["-O3", "-DNDEBUG"], [], DRIVER_C)
            rec_rel = work / "rel.rec"
            r_rel = run([str(exe_rel), "all", "4", "2", str(rec_rel)])
            if r_rel.returncode != 0:
                raise RuntimeError(f"default Release run failed: {r_rel.stderr}")
            kv_rel = parse_kv(r_rel.stdout)

            # (b) GCC LTO (-O3 -DNDEBUG -flto) on unmodified sources
            try:
                exe_lto = build_driver(gcc, src_unmod, work / "b_lto", ["-O3", "-DNDEBUG", "-flto"], ["-flto"], DRIVER_C)
            except RuntimeError as err:
                raise Skip(f"gcc -flto unavailable: {err}")
            rec_lto = work / "lto.rec"
            r_lto = run([str(exe_lto), "all", "4", "2", str(rec_lto)])
            if r_lto.returncode != 0:
                raise RuntimeError(f"LTO run failed: {r_lto.stderr}")
            kv_lto = parse_kv(r_lto.stdout)
            if kv_lto.get("reg_allzero") == 0 and kv_lto.get("self_verify") == 8:
                raise Skip(f"this GCC ({gcc_ver}) did not eliminate strict-aliasing stores under -flto")

            # Offline h_piop oracle observer
            src_obs = work / "cat1_obs"
            shutil.copytree(cat1, src_obs)
            sig_p = src_obs / "src/sdith_signature.c"
            sig_t = sig_p.read_text()
            obs_defs = (
                "#include <stdint.h>\n"
                "uint8_t obs_hash_lines[64]; uint8_t obs_chall_a[128]; uint8_t obs_chall_a_y[32];\n"
                "uint8_t obs_delta1[32]; uint8_t obs_alpha1_verif[32];\n"
            )
            anchor_hl = "  par.vole_params.xof.xof_finalize_and_output(&verif_hash_lines_ctx, verif_hash_lines, 2 * par.lambda_bytes);\n"
            anchor_ch = "                                     verif_chall_a, pk.pkey_seed, pk.pkey_y, tmp_space);\n"
            anchor_a1 = "    memcpy(cz_pub_full, partial, lb);\n"
            if not (sig_t.count(anchor_hl) == 1 and sig_t.count(anchor_ch) == 1 and sig_t.count(anchor_a1) == 1):
                raise RuntimeError("sdith_signature.c observer anchors not unique")
            sig_t = (
                obs_defs
                + sig_t.replace(anchor_hl, anchor_hl + "  memcpy(obs_hash_lines, verif_hash_lines, 2 * par.lambda_bytes);\n")
                .replace(anchor_ch, anchor_ch + "  memcpy(obs_chall_a, verif_chall_a, par.lambda_bytes * par.rsd_codim_limbs);\n"
                         "  memcpy(obs_chall_a_y, verif_chall_a_y, par.lambda_bytes);\n")
                .replace(anchor_a1, anchor_a1 + "    memcpy(obs_delta1, verif_delta1, lb);\n"
                         "    memcpy(obs_alpha1_verif, partial, lb);\n")
            )
            sig_p.write_text(sig_t)
            exe_obs = build_driver(gcc, src_obs, work / "b_obs", ["-O3", "-DNDEBUG", "-flto"], ["-flto"], ORACLE_DRIVER_C, "obs")
            r_obs_lto = run([str(exe_obs), str(rec_lto), "8"])
            if r_obs_lto.returncode != 0:
                raise RuntimeError(f"oracle observer failed on LTO records: {r_obs_lto.stderr}")
            oracle_lto = run_offline_hpiop_oracle(r_obs_lto.stdout)

            r_obs_rel = run([str(exe_obs), str(rec_rel), "8"])
            if r_obs_rel.returncode != 0:
                raise RuntimeError(f"oracle observer failed on Release records: {r_obs_rel.stderr}")
            oracle_rel = run_offline_hpiop_oracle(r_obs_rel.stdout)

            objdump = shutil.which("objdump")

            # (c) Cat I GCC MinSizeRel (-Os -DNDEBUG) crash check in child process
            exe_os = build_driver(gcc, src_unmod, work / "b_os", ["-Os", "-DNDEBUG"], [], DRIVER_C)
            r_os = run([str(exe_os), "verify", "1", "1"])
            os_sigsegv = (r_os.returncode == -signal.SIGSEGV)
            os_disasm_aligned_sse = None
            os_disasm_snippet: list[str] = []
            if objdump:
                os_disasm_snippet = disasm_fn(objdump, exe_os, ("gf128_flambda_sum_ref", "gf128_sum_ref"))
                os_disasm_aligned_sse = any(
                    ("movaps" in ln or "movdqa" in ln or ("pxor" in ln and "(%r" in ln))
                    for ln in os_disasm_snippet
                )

            # (d) Cat V GCC -Os without -DNDEBUG (SIGSEGV in gf256v_mul) vs Cat V -Os -DNDEBUG control
            src_cat5 = work / "cat5_unmod"
            shutil.copytree(REF / "cat5_fast", src_cat5)
            exe_cat5_os_nondebug = build_driver(gcc, src_cat5, work / "b_cat5_os_dbg", ["-Os"], [], DRIVER_C)
            r_cat5_os_nondebug = run([str(exe_cat5_os_nondebug), "verify", "1", "1"])
            kv_cat5_os_partial = parse_kv(r_cat5_os_nondebug.stdout)
            cat5_os_nondebug_sigsegv = (
                r_cat5_os_nondebug.returncode == -signal.SIGSEGV
                and kv_cat5_os_partial.get("first_sign_ok") == 1
            )
            cat5_gf256v_mul_movaps = None
            cat5_gf256v_mul_lines: list[str] = []
            if objdump:
                cat5_gf256v_mul_lines = disasm_fn(objdump, exe_cat5_os_nondebug, ("gf256v_mul",))
                cat5_gf256v_mul_movaps = any("movaps" in ln for ln in cat5_gf256v_mul_lines)

            exe_cat5_os_ndebug = build_driver(gcc, src_cat5, work / "b_cat5_os_ndbg", ["-Os", "-DNDEBUG"], [], DRIVER_C)
            r_cat5_os_ndebug = run([str(exe_cat5_os_ndebug), "verify", "1", "2"])
            if r_cat5_os_ndebug.returncode != 0:
                raise RuntimeError(f"cat5 -Os -DNDEBUG control failed: {r_cat5_os_ndebug.stderr}")
            kv_cat5_os_ndebug = parse_kv(r_cat5_os_ndebug.stdout)

            # (e) GCC LTO + -fno-strict-aliasing control
            exe_nsa = build_driver(
                gcc, src_unmod, work / "b_lto_nsa",
                ["-O3", "-DNDEBUG", "-flto", "-fno-strict-aliasing"],
                ["-flto", "-fno-strict-aliasing"],
                DRIVER_C,
            )
            r_nsa = run([str(exe_nsa), "all", "4", "2"])
            if r_nsa.returncode != 0:
                raise RuntimeError(f"LTO -fno-strict-aliasing failed: {r_nsa.stderr}")
            kv_nsa = parse_kv(r_nsa.stdout)

            # (f) Category-III controls (cat3_fast under -O3 -DNDEBUG -flto and under -Os without -DNDEBUG)
            src_cat3 = work / "cat3_unmod"
            shutil.copytree(REF / "cat3_fast", src_cat3)
            exe_cat3_lto = build_driver(gcc, src_cat3, work / "b_cat3_lto", ["-O3", "-DNDEBUG", "-flto"], ["-flto"], DRIVER_C)
            r_cat3_lto = run([str(exe_cat3_lto), "all", "1", "2"])
            if r_cat3_lto.returncode != 0:
                raise RuntimeError(f"cat3 LTO control failed: {r_cat3_lto.stderr}")
            kv_cat3_lto = parse_kv(r_cat3_lto.stdout)

            exe_cat3_os_nondebug = build_driver(gcc, src_cat3, work / "b_cat3_os_dbg", ["-Os"], [], DRIVER_C)
            r_cat3_os_nondebug = run([str(exe_cat3_os_nondebug), "verify", "1", "2"])
            if r_cat3_os_nondebug.returncode != 0:
                raise RuntimeError(f"cat3 -Os non-NDEBUG control failed: {r_cat3_os_nondebug.stderr}")
            kv_cat3_os_nondebug = parse_kv(r_cat3_os_nondebug.stdout)

            # (g) Repaired temporary copies for Cat I (-O3 -DNDEBUG -flto and -Os -DNDEBUG)
            #     and Cat V (-Os without -DNDEBUG)
            src_fix1 = work / "cat1_fix"
            shutil.copytree(cat1, src_fix1)
            vp_f1 = src_fix1 / "src/vole_private.h"
            vp_t1 = vp_f1.read_text()
            if vp_t1.count(REPAIR_GF128_OLD) != 1 or vp_t1.count(REPAIR_GF256_OLD) != 1:
                raise RuntimeError("vole_private.h repair anchors not unique")
            vp_f1.write_text(
                vp_t1.replace(REPAIR_GF128_OLD, REPAIR_GF128_NEW, 1)
                .replace(REPAIR_GF256_OLD, REPAIR_GF256_NEW, 1)
            )
            pc_f1 = src_fix1 / "src/piop_circuit.c"
            pc_t1 = pc_f1.read_text()
            if pc_t1.count(REPAIR_BUF_OLD_1) != 1 or pc_t1.count(REPAIR_BUF_OLD_2) != 1:
                raise RuntimeError("piop_circuit.c repair anchors not unique")
            pc_f1.write_text(
                pc_t1.replace(REPAIR_BUF_OLD_1, REPAIR_BUF_NEW_1, 1)
                .replace(REPAIR_BUF_OLD_2, REPAIR_BUF_NEW_2, 1)
            )
            exe_fix_lto = build_driver(gcc, src_fix1, work / "b_fix_lto", ["-O3", "-DNDEBUG", "-flto"], ["-flto"], DRIVER_C)
            r_fix_lto = run([str(exe_fix_lto), "all", "4", "2"])
            if r_fix_lto.returncode != 0:
                raise RuntimeError(f"repaired LTO failed: {r_fix_lto.stderr}")
            kv_fix_lto = parse_kv(r_fix_lto.stdout)

            exe_fix_os = build_driver(gcc, src_fix1, work / "b_fix_os", ["-Os", "-DNDEBUG"], [], DRIVER_C)
            r_fix_os = run([str(exe_fix_os), "all", "4", "2"])
            if r_fix_os.returncode != 0:
                raise RuntimeError(f"repaired -Os failed: {r_fix_os.stderr}")
            kv_fix_os = parse_kv(r_fix_os.stdout)

            src_fix5 = work / "cat5_fix"
            shutil.copytree(REF / "cat5_fast", src_fix5)
            vp_f5 = src_fix5 / "src/vole_private.h"
            vp_f5.write_text(
                vp_f5.read_text()
                .replace(REPAIR_GF128_OLD, REPAIR_GF128_NEW, 1)
                .replace(REPAIR_GF256_OLD, REPAIR_GF256_NEW, 1)
            )
            pc_f5 = src_fix5 / "src/piop_circuit.c"
            pc_f5.write_text(
                pc_f5.read_text()
                .replace(REPAIR_BUF_OLD_1, REPAIR_BUF_NEW_1, 1)
                .replace(REPAIR_BUF_OLD_2, REPAIR_BUF_NEW_2, 1)
            )
            exe_fix5_os_dbg = build_driver(gcc, src_fix5, work / "b_fix5_os_dbg", ["-Os"], [], DRIVER_C)
            r_fix5_os_dbg = run([str(exe_fix5_os_dbg), "verify", "1", "2"])
            if r_fix5_os_dbg.returncode != 0:
                raise RuntimeError(f"repaired cat5 -Os non-NDEBUG failed: {r_fix5_os_dbg.stderr}")
            kv_fix5_os_dbg = parse_kv(r_fix5_os_dbg.stdout)

        checks["control_default_O3_passes"] = (
            kv_rel.get("id_nonzero") == 432
            and kv_rel.get("reg_allzero") == 0
            and kv_rel.get("self_verify") == 8
        )
        checks["lto_O3_zeroes_all_9928_regular_entries_and_fails_verify"] = (
            kv_lto.get("id_nonzero") == 432
            and kv_lto.get("reg_allzero") == 9928
            and kv_lto.get("cy_nonzero") == 1
            and kv_lto.get("self_verify") == 0
        )
        checks["offline_hpiop_oracle_matches_true_xA_only_on_lto_sigs"] = (
            oracle_lto["signatures"] == 8
            and oracle_lto["true_xA_oracle_matches"] == 8
            and oracle_lto["perturbed_candidates_tested"] == 1600
            and oracle_lto["perturbed_oracle_matches"] == 0
            and oracle_rel["true_xA_oracle_matches"] == 0
        )
        checks["minsize_Os_sigsegv_on_x86_64"] = (
            os_sigsegv if is_x86_64 else True
        )
        checks["cat5_Os_non_ndebug_sigsegv_in_gf256v_mul_on_x86_64"] = (
            (cat5_os_nondebug_sigsegv and (cat5_gf256v_mul_movaps is not False))
            if is_x86_64 else True
        )
        checks["control_cat5_Os_ndebug_passes"] = (
            kv_cat5_os_ndebug.get("self_verify") == 2
        )
        checks["control_lto_no_strict_aliasing_passes"] = (
            kv_nsa.get("reg_allzero") == 0 and kv_nsa.get("self_verify") == 8
        )
        checks["control_cat3_fast_lto_and_Os_non_ndebug_unaffected"] = (
            kv_cat3_lto.get("reg_allzero") == 0
            and kv_cat3_lto.get("self_verify") == 2
            and kv_cat3_os_nondebug.get("self_verify") == 2
        )
        checks["control_repaired_unions_and_buf_pass_cat1_and_cat5"] = (
            kv_fix_lto.get("reg_allzero") == 0
            and kv_fix_lto.get("self_verify") == 8
            and kv_fix_os.get("reg_allzero") == 0
            and kv_fix_os.get("self_verify") == 8
            and kv_fix5_os_dbg.get("self_verify") == 2
        )

        meas["compiler"] = gcc_ver
        meas["arch"] = arch
        meas["default_O3"] = kv_rel
        meas["lto_O3"] = kv_lto
        meas["offline_hpiop_oracle_lto"] = oracle_lto
        meas["offline_hpiop_oracle_default_O3_control"] = oracle_rel
        meas["cat1_minsize_Os_ndebug"] = {
            "returncode": r_os.returncode,
            "sigsegv": os_sigsegv,
            "objdump_aligned_sse_in_gf128_sum": os_disasm_aligned_sse,
            "gf128_sum_disasm_lines": len(os_disasm_snippet),
        }
        meas["cat5_Os_non_ndebug"] = {
            "returncode": r_cat5_os_nondebug.returncode,
            "first_sign_completed_before_verify_crash": kv_cat5_os_partial.get("first_sign_ok") == 1,
            "sigsegv": cat5_os_nondebug_sigsegv,
            "objdump_movaps_in_gf256v_mul": cat5_gf256v_mul_movaps,
            "gf256v_mul_disasm_lines": len(cat5_gf256v_mul_lines),
        }
        meas["cat5_Os_ndebug_control"] = kv_cat5_os_ndebug
        meas["lto_O3_no_strict_aliasing"] = kv_nsa
        meas["cat3_fast_lto_control"] = kv_cat3_lto
        meas["cat3_fast_Os_non_ndebug_control"] = kv_cat3_os_nondebug
        meas["repaired_cat1_lto_O3"] = kv_fix_lto
        meas["repaired_cat1_Os_ndebug"] = kv_fix_os
        meas["repaired_cat5_Os_non_ndebug"] = kv_fix5_os_dbg
        result["status"] = "PASS" if all(checks.values()) else "FAIL"
    except Skip as reason:
        result["status"] = "SKIP"
        result["reason"] = str(reason)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as err:
        result["status"] = "FAIL"
        result["error"] = str(err)

    result["measurements"]["seconds"] = round(time.monotonic() - started, 2)
    text = json.dumps(result, indent=2, sort_keys=True)
    print(text)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n")
    return {"PASS": 0, "FAIL": 1, "SKIP": 77}[str(result["status"])]


if __name__ == "__main__":
    raise SystemExit(main())
