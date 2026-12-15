#!/usr/bin/env python3
"""Reproduce SDitH-17: misaligned word-pointer casts in GGM verification, Keccak
absorption, and AVX2 consistency checks trip alignment UBSan.

Checks three distinct C11 alignment-UB sites across all 24 Reference and Optimized
directories (distinguishing first-party src/ from upstream XKCP lib/sha3/):
  1. Odd-tau verif_delta0 misalignment (first-party src/sdith_signature.c:528-529,
     585-586 -> src/ggm.c:124): verif_hidden_leaves_idx (4*tau bytes) precedes
     unaligned verif_delta0, placing verif_delta0 at 4 mod 8 for all 8/12 odd-tau
     parameter sets (violating src/vole_private.h:155-156's 8-byte alignment
     contract) and tripping -fsanitize=alignment at src/ggm.c:124 in both Reference
     and Optimized on honest cat3_fast signatures.
  2. Split BAVC commitment absorption in Keccak (upstream XKCP lib/sha3/):
     src/vole_expansion.c:434,493,512 (and prover :176,220,238) absorbs a 1-byte
     HASH_BAVC_PREFIX before 32/48/64-byte commitments, crossing the 168/136-byte
     SHAKE rate at 7 mod 8 and tripping KeccakP-1600-opt64.c:156 (Cat I), :150
     (Cat V), and :160 (Cat III after aligning verif_delta0) in Reference, and
     KeccakP-1600-times4-SIMD256.c:117 in Optimized. Even -DNO_MISALIGNED_ACCESSES
     in Reference still trips KeccakP-1600-opt64.c:535 (KeccakF1600_FastLoop_Absorb).
  3. Optimized AVX2 consistency-matrix row/tail casts (first-party
     Optimized_Implementation/*/src/matrix_vector_products_f2_avx2.c:145-146,159-160):
     cchk dimensions 144x1000 / 208x1456 / 272x1912 give row strides 125 / 182 / 239 B
     (misaligning A_ptr from row 1 onward) and uu + cchk_nrows_bytes (+18 / +26 / +34 B)
     misaligns B_ptr at 2 mod 8 / 2 mod 4 on every row starting at row 0, tripping
     :146 (Cat I/V) or :160 (Cat III) on row 0 and :145,:146,:159,:160 (Cat I/V) /
     :159,:160 (Cat III, n_64 == 0) in recover mode. Reference is unaffected.
  4. Controls: patched 8-byte aligned verif_delta0, memcpy-repaired opt64/times4/AVX2
     consistency-check controls pass -fsanitize=alignment with verify == 1; ordinary
     x86-64 Release builds (-O3 -DNDEBUG across all tested profiles; -Os -DNDEBUG
     across Reference Cat III/V and Optimized Cat I/III/V, noting SDitH-9 is the
     separate Category-I GCC -Os portable gf128 bug) pass cleanly with verify == 1.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C11 compiler or no -fsanitize=alignment runtime).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"
REF_BASE = REF_ROOT / "cat1_fast"
OPT_BASE = OPT_ROOT / "cat1_fast"

CANDIDATE = "SDitH-17"
TIMEOUT = 120

SETS = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_24 = {
    "src/sdith_signature.c":
        "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec",
    "src/sdith_signature_parameters.c":
        "8a851aee6e180a1b775b7b6856b050db974e701551be94f1ee7f7923ebb26f70",
    "src/ggm.c":
        "6a13a70b2bf753f8c0a06921cf4cf7174a1637f6c808b0713f3d234e285a54a3",
    "src/vole_expansion.c":
        "b863e22da0eade81b8184425d9b658fe4afc6dd890766a184ce2d7dfdc33b1f3",
    "src/vole_private.h":
        "8ea8c3dbbe115f68623143ca50dc7d7631a2fa3d74ae00c14620ce63cb500c84",
    "lib/sha3/opt64/KeccakP-1600-opt64.c":
        "b66afacd81e5d1128722f616c690d3b68e16dd72203b248ede940eec563eaa6e",
    "lib/sha3/opt64/KeccakP-1600-SnP.h":
        "33fbb3574de178289f4e9edf87d885ab19886254fcb3da740334103be073ced3",
}

PINNED_OPT12 = {
    "lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c":
        "d6b4fa605aebc47e31c7901c76d84966d3d74b8345dfc5832a2fc30e5e713aa4",
    "src/matrix_vector_products_f2_avx2.c":
        "52b32b1acf1c835684f92a0fb18b6b1f09b6e80d92d587fcde7b4b2d73e66ca0",
}

REF_SRCS = (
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

OPT_COMMON_SRCS = (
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
)

OPT_AVX2_SRCS = (
    "src/ct_utils_avx2.c",
    "src/gf128_avx2.c",
    "src/gf192_avx2.c",
    "src/gf256_avx2.c",
    "src/matrix_vector_products_f2_avx2.c",
    "src/sdith_prng_avx2.c",
    "src/vole_parameters_avx2.c",
    "lib/aes/rijndael256_avx.c",
    "lib/aes/aes128_ctrle_special_avx2.c",
    "lib/aes/rijndael256_ctrle_special_avx2.c",
    "lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c",
    "lib/sha3/avx2/KeccakP-1600-AVX2.s",
)

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sdith_signature.h"

static const signature_parameters* select_params(const char* name) {
  if (strcmp(name, "cat1_fast") == 0) return &CAT1_FAST_PARAMETERS;
  if (strcmp(name, "cat3_fast") == 0) return &CAT3_FAST_PARAMETERS;
  if (strcmp(name, "cat5_fast") == 0) return &CAT5_FAST_PARAMETERS;
  return NULL;
}

static void* zalloc64(size_t n) {
  void* p = NULL;
  if (posix_memalign(&p, 64, n + 64) != 0) abort();
  memset(p, 0, n + 64);
  return p;
}

int main(int argc, char** argv) {
  if (argc < 3) return 2;
  const char* mode = argv[1];
  const signature_parameters* P = select_params(argv[2]);
  if (!P) return 2;

  const uint64_t skb = sdith_secret_key_bytes(P);
  const uint64_t pkb = sdith_public_key_bytes(P);
  const uint64_t sgb = sdith_signature_bytes(P);
  const uint64_t ke = sdith_keygen_entropy_bytes(P);
  const uint64_t se = sdith_signature_entropy_bytes(P);
  const uint64_t kt = sdith_keygen_tmp_bytes(P);
  const uint64_t st = sdith_signature_tmp_bytes(P);
  const uint64_t vt = sdith_verify_tmp_bytes(P);
  uint64_t tb = kt > st ? kt : st;
  if (vt > tb) tb = vt;

  uint8_t* sk = zalloc64(skb);
  uint8_t* pk = zalloc64(pkb);
  uint8_t* sig = zalloc64(sgb);
  uint8_t* ent = zalloc64(ke > se ? ke : se);
  uint8_t* tmp = zalloc64(tb);
  const char msg[] = "SDitH-17 alignment witness message";
  int rc = 2;

  if (strcmp(mode, "gen") == 0 && argc >= 6) {
    for (uint64_t i = 0; i < ke; i++) ent[i] = (uint8_t)(i * 7 + 1);
    sdith_keygen(P, sk, pk, ent, tmp);
    for (uint64_t i = 0; i < se; i++) ent[i] = (uint8_t)(i * 3 + 9);
    sdith_sign(P, sig, msg, sizeof msg, sk, ent, tmp);
    int v = sdith_verify(P, sig, msg, sizeof msg, pk, tmp);
    FILE* fp = fopen(argv[3], "wb");
    FILE* fs = fopen(argv[4], "wb");
    FILE* fk = fopen(argv[5], "wb");
    if (!fp || !fs || !fk) abort();
    fwrite(pk, 1, pkb, fp); fclose(fp);
    fwrite(sig, 1, sgb, fs); fclose(fs);
    fwrite(sk, 1, skb, fk); fclose(fk);
    printf("verify=%d\n", v);
    rc = (v == 1) ? 0 : 1;
  } else if (strcmp(mode, "verify") == 0 && argc >= 5) {
    FILE* fp = fopen(argv[3], "rb");
    FILE* fs = fopen(argv[4], "rb");
    if (!fp || !fs) return 3;
    if (fread(pk, 1, pkb, fp) != pkb || fread(sig, 1, sgb, fs) != sgb) return 4;
    fclose(fp); fclose(fs);
    int v = sdith_verify(P, sig, msg, sizeof msg, pk, tmp);
    printf("verify=%d\n", v);
    rc = (v == 1) ? 0 : 1;
  } else if (strcmp(mode, "sign") == 0 && argc >= 4) {
    FILE* fk = fopen(argv[3], "rb");
    if (!fk) return 3;
    if (fread(sk, 1, skb, fk) != skb) return 4;
    fclose(fk);
    for (uint64_t i = 0; i < se; i++) ent[i] = (uint8_t)(i * 3 + 9);
    sdith_sign(P, sig, msg, sizeof msg, sk, ent, tmp);
    printf("signed=1\n");
    rc = 0;
  } else if (strcmp(mode, "roundtrip") == 0) {
    for (uint64_t i = 0; i < ke; i++) ent[i] = (uint8_t)(i * 7 + 1);
    sdith_keygen(P, sk, pk, ent, tmp);
    for (uint64_t i = 0; i < se; i++) ent[i] = (uint8_t)(i * 3 + 9);
    sdith_sign(P, sig, msg, sizeof msg, sk, ent, tmp);
    int v = sdith_verify(P, sig, msg, sizeof msg, pk, tmp);
    printf("verify=%d\n", v);
    rc = (v == 1) ? 0 : 1;
  }

  free(sk); free(pk); free(sig); free(ent); free(tmp);
  return rc;
}
"""


class Skip(Exception):
    pass


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True, **kwargs)


def find_cc() -> str | None:
    for cand in (os.environ.get("CC"), "gcc", "cc", "clang"):
        if cand and shutil.which(cand):
            return cand
    return None


def probe_alignment_ubsan(cc: str, tmp: Path) -> bool:
    p_c = tmp / "probe_ubsan.c"
    p_b = tmp / "probe_ubsan"
    p_c.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) uint64_t rd(const void* p){return *(const uint64_t*)p;}\n"
        "int main(void){uint8_t buf[16]={1,2,3,4,5,6,7,8,9,10}; return (int)(rd(buf+1)&1);}\n",
        encoding="utf-8",
    )
    comp = run([cc, "-O1", "-g", "-fsanitize=alignment", "-fsanitize-recover=alignment",
                str(p_c), "-o", str(p_b)], timeout=TIMEOUT)
    if comp.returncode != 0:
        return False
    env = {**os.environ, "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=0"}
    r = run([str(p_b)], env=env, timeout=TIMEOUT)
    return r.returncode != 0 and "misaligned address" in r.stderr


def host_has_avx2_aes_pclmul(cc: str, tmp: Path) -> bool:
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        return False
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        low = cpuinfo.read_text(encoding="utf-8", errors="replace").lower()
        if not all(flag in low for flag in ("avx2", "aes", "pclmulqdq")):
            return False
    p_c = tmp / "probe_avx2.c"
    p_b = tmp / "probe_avx2"
    p_c.write_text(
        "#include <immintrin.h>\n"
        "int main(void){\n"
        "  __m256i z = _mm256_setzero_si256();\n"
        "  __m128i a = _mm_setzero_si128();\n"
        "  __m128i b = _mm_aesenc_si128(a, a);\n"
        "  __m128i c = _mm_clmulepi64_si128(b, b, 0);\n"
        "  return _mm256_movemask_epi8(z) ^ (_mm_cvtsi128_si32(c) & 0);\n"
        "}\n",
        encoding="utf-8",
    )
    r = run([cc, "-std=gnu11", "-mavx2", "-maes", "-mpclmul", str(p_c), "-o", str(p_b)], timeout=TIMEOUT)
    return r.returncode == 0 and run([str(p_b)], timeout=TIMEOUT).returncode == 0


def parse_ubsan(stderr: str) -> dict[str, object]:
    pat = re.compile(
        r"([A-Za-z0-9_.-]+\.c):(\d+):\d+: runtime error: "
        r"(load|store) of misaligned address (0x[0-9a-fA-F]+) for type '([^']+)', "
        r"which requires (\d+) byte alignment"
    )
    hits: list[dict[str, object]] = []
    locs: set[str] = set()
    for m in pat.finditer(stderr):
        fname, line_s, op, addr_s, ctype, req_s = m.groups()
        addr = int(addr_s, 16)
        req = int(req_s)
        loc = f"{fname}:{line_s}"
        locs.add(loc)
        hits.append({
            "loc": loc,
            "op": op,
            "addr": addr_s,
            "addr_mod_req": addr % req,
            "type": ctype,
            "req_align": req,
        })
    return {
        "hit_count": len(hits),
        "first": hits[0] if hits else None,
        "unique_locs": sorted(locs),
    }


def make_patched_sig_delta0(src: Path, dst: Path) -> Path:
    txt = src.read_text(encoding="utf-8")
    t1 = "  COMP_SPACE_MAP(uint8_t*, verif_delta0, par.delta0_capacity);"
    r1 = "  COMP_SPACE_MAP_ALIGNED(uint8_t*, verif_delta0, 8, par.delta0_capacity);"
    t2 = "  TMP_SPACE_MAP(uint8_t*, verif_delta0, par.delta0_capacity);"
    r2 = "  TMP_SPACE_MAP_ALIGNED(uint8_t*, verif_delta0, 8, par.delta0_capacity);"
    if txt.count(t1) != 1 or txt.count(t2) != 1:
        raise RuntimeError("unexpected verif_delta0 mapping lines in sdith_signature.c")
    dst.write_text(txt.replace(t1, r1, 1).replace(t2, r2, 1), encoding="utf-8")
    return dst


def make_patched_opt64(src: Path, dst: Path) -> Path:
    txt = src.read_text(encoding="utf-8")
    old_fast = (
        "    uint64_t *stateAsLanes = (uint64_t*)state;\n"
        "    uint64_t *inDataAsLanes = (uint64_t*)data;\n"
        "\n"
        "    copyFromState(A, stateAsLanes)\n"
        "    while(dataByteLen >= laneCount*8) {\n"
        "        addInput(A, inDataAsLanes, laneCount)\n"
        "        rounds24\n"
        "        inDataAsLanes += laneCount;\n"
        "        dataByteLen -= laneCount*8;\n"
        "    }\n"
    )
    new_fast = (
        "    uint64_t *stateAsLanes = (uint64_t*)state;\n"
        "    const unsigned char *curData = data;\n"
        "    uint64_t alignedLanes[25];\n"
        "\n"
        "    copyFromState(A, stateAsLanes)\n"
        "    while(dataByteLen >= laneCount*8) {\n"
        "        memcpy(alignedLanes, curData, laneCount*8);\n"
        "        addInput(A, alignedLanes, laneCount)\n"
        "        rounds24\n"
        "        curData += laneCount*8;\n"
        "        dataByteLen -= laneCount*8;\n"
        "    }\n"
    )
    if txt.count(old_fast) != 1:
        raise RuntimeError("unexpected KeccakF1600_FastLoop_Absorb body in KeccakP-1600-opt64.c")
    dst.write_text("#define NO_MISALIGNED_ACCESSES\n" + txt.replace(old_fast, new_fast, 1), encoding="utf-8")
    return dst


def make_patched_times4(src: Path, dst: Path) -> Path:
    txt = src.read_text(encoding="utf-8")
    old = "        uint64_t lane = *((const uint64_t*)curData);"
    new = "        uint64_t lane; memcpy(&lane, curData, sizeof(lane));"
    if txt.count(old) != 2:
        raise RuntimeError("unexpected curData cast count in KeccakP-1600-times4-SIMD256.c")
    dst.write_text(txt.replace(old, new), encoding="utf-8")
    return dst


def make_patched_mvp_avx2(src: Path, dst: Path) -> Path:
    txt = src.read_text(encoding="utf-8")
    old64 = (
        "            uint64_t A_val = *(const uint64_t*)A_ptr;\n"
        "            uint64_t B_val = *(const uint64_t*)B_ptr;"
    )
    new64 = (
        "            uint64_t A_val, B_val;\n"
        "            memcpy(&A_val, A_ptr, sizeof(A_val));\n"
        "            memcpy(&B_val, B_ptr, sizeof(B_val));"
    )
    old32 = (
        "            uint32_t A_val = *(const uint32_t*)A_ptr;\n"
        "            uint32_t B_val = *(const uint32_t*)B_ptr;"
    )
    new32 = (
        "            uint32_t A_val, B_val;\n"
        "            memcpy(&A_val, A_ptr, sizeof(A_val));\n"
        "            memcpy(&B_val, B_ptr, sizeof(B_val));"
    )
    if txt.count(old64) != 1 or txt.count(old32) != 1:
        raise RuntimeError("unexpected A_val/B_val casts in matrix_vector_products_f2_avx2.c")
    dst.write_text(txt.replace(old64, new64, 1).replace(old32, new32, 1), encoding="utf-8")
    return dst


def run_batch(jobs: list[tuple[list[str], str]], max_workers: int) -> None:
    def one(job: tuple[list[str], str]) -> None:
        cmd, label = job
        r = run(cmd, timeout=TIMEOUT)
        if r.returncode != 0:
            raise RuntimeError(f"build failed ({label}):\n{r.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        list(pool.map(one, jobs))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Pins byte-identical source files across all 24 Reference/Optimized dirs and "
            "all 12 Optimized AVX2 dirs; parses all 12 parameter sets confirming 8/12 "
            "odd-tau (4/12 even-tau) and cchk dimensions 144x1000 / 208x1456 / 272x1912 "
            "(strides 125/182/239 B, uu + 18/26/34 B); verifies live -fsanitize=alignment "
            "diagnostics for Site 1 (verif_delta0 -> src/ggm.c:124 at 4 mod 8 on odd-tau "
            "cat3_fast in Reference and Optimized, absent on even-tau cat1_fast and under "
            "8-byte aligned verif_delta0), Site 2 (KeccakP-1600-opt64.c:156/150/160 at "
            "7 mod 8, KeccakP-1600-opt64.c:535 even under -DNO_MISALIGNED_ACCESSES, and "
            "KeccakP-1600-times4-SIMD256.c:117 in Optimized, resolved by memcpy control), "
            "and Site 3 (matrix_vector_products_f2_avx2.c row-0 B_ptr :146 at 2 mod 8 on "
            "Cat I/V and :160 at 2 mod 4 on Cat III, recover-mode :145,:146,:159,:160 on "
            "Cat I/V and :159,:160 on Cat III, Reference unaffected, memcpy-repaired "
            "control passes roundtrip verify == 1); and confirms ordinary Release builds "
            "(-O3 -DNDEBUG across all tested profiles; -Os -DNDEBUG across Reference Cat "
            "III/V and Optimized Cat I/III/V) pass cleanly with verify == 1."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        cc = find_cc()
        if cc is None:
            raise Skip("no C11 compiler found")

        checks = result["checks"]
        measurements = result["measurements"]
        hashes = result["source_sha256"]
        assert isinstance(checks, dict) and isinstance(measurements, dict) and isinstance(hashes, dict)

        # 1. Pin SHA-256 across all 24 directories and 12 Optimized directories.
        ok24 = True
        for rel, expected in PINNED_24.items():
            ok = all(
                sha256_file(root / s / rel) == expected
                for root in (REF_ROOT, OPT_ROOT)
                for s in SETS
            )
            hashes[f"{{Reference,Optimized}}_Implementation/*/{rel}"] = expected if ok else "MISMATCH"
            if not ok:
                ok24 = False
        ok12 = True
        for rel, expected in PINNED_OPT12.items():
            ok = all(sha256_file(OPT_ROOT / s / rel) == expected for s in SETS)
            hashes[f"Optimized_Implementation/*/{rel}"] = expected if ok else "MISMATCH"
            if not ok:
                ok12 = False
        checks["pinned_sources_identical_across_24_and_12_opt_dirs"] = ok24 and ok12

        # Source anchor checks.
        sig_lines = (REF_BASE / "src/sdith_signature.c").read_text(encoding="utf-8").splitlines()
        vp_lines = (REF_BASE / "src/vole_private.h").read_text(encoding="utf-8").splitlines()
        ggm_lines = (REF_BASE / "src/ggm.c").read_text(encoding="utf-8").splitlines()
        ve_lines = (REF_BASE / "src/vole_expansion.c").read_text(encoding="utf-8").splitlines()
        opt64_lines = (REF_BASE / "lib/sha3/opt64/KeccakP-1600-opt64.c").read_text(encoding="utf-8").splitlines()
        snp_lines = (REF_BASE / "lib/sha3/opt64/KeccakP-1600-SnP.h").read_text(encoding="utf-8").splitlines()
        t4_lines = (OPT_BASE / "lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c").read_text(encoding="utf-8").splitlines()
        mvp_lines = (OPT_BASE / "src/matrix_vector_products_f2_avx2.c").read_text(encoding="utf-8").splitlines()

        checks["source_anchors_confirm_all_3_alignment_ub_sites"] = (
            "data must be 8-byte aligned" in vp_lines[155]
            and "COMP_SPACE_MAP_ALIGNED(uint32_t*, verif_hidden_leaves_idx, 4, par.tau * sizeof(uint32_t));" in sig_lines[527]
            and "COMP_SPACE_MAP(uint8_t*, verif_delta0, par.delta0_capacity);" in sig_lines[528]
            and "TMP_SPACE_MAP_ALIGNED(uint32_t*, verif_hidden_leaves_idx, 4, par.tau * sizeof(uint32_t));" in sig_lines[584]
            and "TMP_SPACE_MAP(uint8_t*, verif_delta0, par.delta0_capacity);" in sig_lines[585]
            and "data[limb_pos]" in ggm_lines[123]
            and "xof_vector.init_and_seed(commit_xofs, TAU, &HASH_BAVC_PREFIX, 1);" in ve_lines[433]
            and "xof_vector.seed(commit_xofs, TAU, commit_ptrs, COMMIT_BYTES);" in ve_lines[492]
            and "xof_seed(&commits_xof, subhashes, 2 * TAU * LAMBDA_BYTES);" in ve_lines[511]
            and "matrix_vector_product_f2(cchk_nrows, cchk_ncols, chk_u, chk_matrix, uu + cchk_nrows_bytes);" in ve_lines[812]
            and "#define KeccakF1600_FastLoop_supported" in snp_lines[29]
            and "((uint64_t*)data)[i+0]" in opt64_lines[149]
            and "((uint64_t*)data)[i+0]" in opt64_lines[155]
            and "((uint64_t*)data)[i+0]" in opt64_lines[159]
            and "addInput(A, inDataAsLanes, laneCount)" in opt64_lines[534]
            and "*((const uint64_t*)curData)" in t4_lines[116]
            and "*(const uint64_t*)A_ptr" in mvp_lines[144]
            and "*(const uint64_t*)B_ptr" in mvp_lines[145]
            and "*(const uint32_t*)A_ptr" in mvp_lines[158]
            and "*(const uint32_t*)B_ptr" in mvp_lines[159]
        )

        # 2. Parse all 12 parameter sets from src/sdith_signature_parameters.c.
        params_src = (REF_BASE / "src/sdith_signature_parameters.c").read_text(encoding="utf-8")
        parsed_sets: dict[str, dict[str, object]] = {}
        odd_tau_sets: list[str] = []
        even_tau_sets: list[str] = []
        for m in re.finditer(
            r"const signature_parameters\s+(CAT\d+_[A-Z_]+)_PARAMETERS\s*=\s*\{(.*?)\};",
            params_src,
            re.S,
        ):
            nm, body = m.group(1).lower(), m.group(2)
            lam = int(re.search(r"\.lambda\s*=\s*(\d+)", body).group(1))
            tau = int(re.search(r"\.tau\s*=\s*(\d+)", body).group(1))
            w = int(re.search(r"\.rsd_w\s*=\s*(\d+)", body).group(1))
            d = int(re.search(r"\.mux_depth\s*=\s*(\d+)", body).group(1))
            ar = [int(x) for x in re.search(r"\.mux_arities\s*=\s*\{([^}]+)\}", body).group(1).split(",")]
            mux_in = sum(a - 1 for a in ar[:d])
            deg = max(d, 2)
            num_in = mux_in * w
            nrows = lam + 16
            num_cz = lam * (deg - 1)
            real_l = num_in + nrows + num_cz
            l_bits = (real_l + 7) & ~7
            ncols = l_bits - nrows
            stride = (ncols + 7) >> 3
            nrows_bytes = nrows >> 3
            rem = ncols & 0xFF
            rem &= 0x7F
            n_64 = rem >> 6
            rem &= 0x3F
            n_32 = rem >> 5
            is_odd = (tau % 2 == 1)
            (odd_tau_sets if is_odd else even_tau_sets).append(nm)
            parsed_sets[nm] = {
                "lambda": lam,
                "tau": tau,
                "tau_odd": is_odd,
                "verif_delta0_mod8": 4 if is_odd else 0,
                "cchk_nrows": nrows,
                "cchk_ncols": ncols,
                "cchk_row_stride_bytes": stride,
                "cchk_nrows_bytes": nrows_bytes,
                "b_ptr_mod8": nrows_bytes % 8,
                "b_ptr_mod4": nrows_bytes % 4,
                "n_64": n_64,
                "n_32": n_32,
            }

        expected_odd = {
            "cat1_short", "cat3_short", "cat5_short", "cat3_fast",
            "cat1_short_cipherpow", "cat3_short_cipherpow", "cat5_short_cipherpow",
            "cat1_fast_cipherpow",
        }
        expected_even = {"cat1_fast", "cat5_fast", "cat3_fast_cipherpow", "cat5_fast_cipherpow"}
        expected_cchk = {
            128: (144, 1000, 125, 18, 1, 1),
            192: (208, 1456, 182, 26, 0, 1),
            256: (272, 1912, 239, 34, 1, 1),
        }
        checks["all_12_sets_odd_tau_8_of_12_and_exact_cchk_strides_and_offsets"] = (
            len(parsed_sets) == 12
            and set(odd_tau_sets) == expected_odd
            and set(even_tau_sets) == expected_even
            and all(
                (v["cchk_nrows"], v["cchk_ncols"], v["cchk_row_stride_bytes"],
                 v["cchk_nrows_bytes"], v["n_64"], v["n_32"]) == expected_cchk[v["lambda"]]
                and v["b_ptr_mod8"] == 2 and v["b_ptr_mod4"] == 2
                for v in parsed_sets.values()
            )
        )
        measurements["parameter_sets"] = {
            "odd_tau_count": len(odd_tau_sets),
            "even_tau_count": len(even_tau_sets),
            "odd_tau_sets": sorted(odd_tau_sets),
            "even_tau_sets": sorted(even_tau_sets),
            "cchk_by_category": {
                "cat1": parsed_sets["cat1_fast"],
                "cat3": parsed_sets["cat3_fast"],
                "cat5": parsed_sets["cat5_fast"],
            },
        }

        with tempfile.TemporaryDirectory(prefix="sdith_17_") as td:
            tmp = Path(td)
            if not probe_alignment_ubsan(cc, tmp):
                raise Skip("compiler or runtime lacks -fsanitize=alignment UBSan support")

            has_avx2 = host_has_avx2_aes_pclmul(cc, tmp)
            workers = min(16, max(4, os.cpu_count() or 8))

            drv_c = tmp / "driver.c"
            drv_c.write_text(DRIVER_C, encoding="utf-8")

            # Prepare patched single-file temporary copies.
            sig_fix = make_patched_sig_delta0(REF_BASE / "src/sdith_signature.c", tmp / "sdith_signature_aligned.c")
            opt64_fix = make_patched_opt64(REF_BASE / "lib/sha3/opt64/KeccakP-1600-opt64.c", tmp / "opt64_memcpy.c")
            t4_fix = make_patched_times4(OPT_BASE / "lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c", tmp / "times4_memcpy.c")
            mvp_fix = make_patched_mvp_avx2(OPT_BASE / "src/matrix_vector_products_f2_avx2.c", tmp / "mvp_avx2_memcpy.c")

            ref_inc = [
                f"-I{REF_BASE / 'src'}", f"-I{REF_BASE / 'lib/aes'}",
                f"-I{REF_BASE / 'lib/sha3'}", f"-I{REF_BASE / 'lib/sha3/opt64'}",
            ]
            opt_inc = [
                f"-I{OPT_BASE / 'src'}", f"-I{OPT_BASE / 'lib/aes'}",
                f"-I{OPT_BASE / 'lib/sha3'}", f"-I{OPT_BASE / 'lib/sha3/avx2'}",
            ]
            ub_flags = ["-O1", "-g", "-DNDEBUG", "-fsanitize=alignment", "-fsanitize-recover=alignment"]
            o3_flags = ["-O3", "-DNDEBUG"]
            os_flags = ["-Os", "-DNDEBUG"]

            compile_jobs: list[tuple[list[str], str]] = []

            def queue_ref_set(tag: str, flags: list[str]) -> dict[str, Path]:
                d = tmp / tag
                d.mkdir()
                objs: dict[str, Path] = {}
                for rel in REF_SRCS:
                    obj = d / (rel.replace("/", "_") + ".o")
                    objs[rel] = obj
                    compile_jobs.append((
                        [cc, "-std=gnu11", "-DONLY_REF_IMPLEMENTATION", *flags, *ref_inc,
                         "-c", str(REF_BASE / rel), "-o", str(obj)],
                        f"{tag}:{rel}",
                    ))
                d_obj = d / "driver.o"
                objs["driver.c"] = d_obj
                compile_jobs.append((
                    [cc, "-std=gnu11", "-DONLY_REF_IMPLEMENTATION", *flags, *ref_inc,
                     "-c", str(drv_c), "-o", str(d_obj)],
                    f"{tag}:driver.c",
                ))
                return objs

            def queue_opt_set(tag: str, flags: list[str]) -> dict[str, Path]:
                d = tmp / tag
                d.mkdir()
                objs: dict[str, Path] = {}
                for rel in OPT_COMMON_SRCS:
                    obj = d / (rel.replace("/", "_") + ".o")
                    objs[rel] = obj
                    compile_jobs.append((
                        [cc, "-std=gnu11", *flags, *opt_inc,
                         "-c", str(OPT_BASE / rel), "-o", str(obj)],
                        f"{tag}:{rel}",
                    ))
                for rel in OPT_AVX2_SRCS:
                    obj = d / (rel.replace("/", "_") + ".o")
                    objs[rel] = obj
                    avx = ["-mpclmul", "-msse2", "-mavx2"] if rel.endswith(".s") else ["-mpclmul", "-msse2", "-mavx2", "-maes"]
                    compile_jobs.append((
                        [cc, "-std=gnu11", *flags, *avx, *opt_inc,
                         "-c", str(OPT_BASE / rel), "-o", str(obj)],
                        f"{tag}:{rel}",
                    ))
                d_obj = d / "driver.o"
                objs["driver.c"] = d_obj
                compile_jobs.append((
                    [cc, "-std=gnu11", *flags, *opt_inc, "-c", str(drv_c), "-o", str(d_obj)],
                    f"{tag}:driver.c",
                ))
                return objs

            ref_ub_objs = queue_ref_set("ref_ub_objs", ub_flags)
            ref_o3_objs = queue_ref_set("ref_o3_objs", o3_flags)
            ref_os_objs = queue_ref_set("ref_os_objs", os_flags)

            # Single-file UBSan overrides for Reference variants (share remaining 26 objects!).
            ov_dir = tmp / "overrides"
            ov_dir.mkdir()
            ref_opt64_nma_o = ov_dir / "ref_opt64_nma.o"
            ref_sig_fix_o = ov_dir / "ref_sig_fix.o"
            ref_opt64_fix_o = ov_dir / "ref_opt64_fix.o"
            compile_jobs.extend([
                ([cc, "-std=gnu11", "-DONLY_REF_IMPLEMENTATION", *ub_flags, "-DNO_MISALIGNED_ACCESSES",
                  *ref_inc, "-c", str(REF_BASE / "lib/sha3/opt64/KeccakP-1600-opt64.c"),
                  "-o", str(ref_opt64_nma_o)], "override:opt64_nma"),
                ([cc, "-std=gnu11", "-DONLY_REF_IMPLEMENTATION", *ub_flags, *ref_inc,
                  "-c", str(sig_fix), "-o", str(ref_sig_fix_o)], "override:ref_sig_fix"),
                ([cc, "-std=gnu11", "-DONLY_REF_IMPLEMENTATION", *ub_flags, *ref_inc,
                  "-c", str(opt64_fix), "-o", str(ref_opt64_fix_o)], "override:ref_opt64_fix"),
            ])

            opt_ub_objs: dict[str, Path] = {}
            opt_o3_objs: dict[str, Path] = {}
            opt_os_objs: dict[str, Path] = {}
            opt_sig_fix_o = ov_dir / "opt_sig_fix.o"
            opt_t4_fix_o = ov_dir / "opt_t4_fix.o"
            opt_mvp_fix_o = ov_dir / "opt_mvp_fix.o"
            if has_avx2:
                opt_ub_objs = queue_opt_set("opt_ub_objs", ub_flags)
                opt_o3_objs = queue_opt_set("opt_o3_objs", o3_flags)
                opt_os_objs = queue_opt_set("opt_os_objs", os_flags)
                compile_jobs.extend([
                    ([cc, "-std=gnu11", *ub_flags, *opt_inc,
                      "-c", str(sig_fix), "-o", str(opt_sig_fix_o)], "override:opt_sig_fix"),
                    ([cc, "-std=gnu11", *ub_flags, "-mpclmul", "-msse2", "-mavx2", "-maes",
                      *opt_inc, "-c", str(t4_fix), "-o", str(opt_t4_fix_o)], "override:opt_t4_fix"),
                    ([cc, "-std=gnu11", *ub_flags, "-mpclmul", "-msse2", "-mavx2", "-maes",
                      *opt_inc, "-c", str(mvp_fix), "-o", str(opt_mvp_fix_o)], "override:opt_mvp_fix"),
                ])

            # Compile all objects in parallel.
            run_batch(compile_jobs, max_workers=workers)

            # Link all executables in parallel.
            bin_dir = tmp / "bins"
            bin_dir.mkdir()
            link_jobs: list[tuple[list[str], str]] = []
            bins: dict[str, Path] = {}

            def queue_link(name: str, base_objs: dict[str, Path], ubsan: bool,
                           replace: dict[str, Path] | None = None) -> Path:
                merged = dict(base_objs)
                if replace:
                    merged.update(replace)
                exe = bin_dir / name
                bins[name] = exe
                extra = ["-fsanitize=alignment", "-fsanitize-recover=alignment"] if ubsan else []
                link_jobs.append(([cc, *map(str, merged.values()), *extra, "-lm", "-o", str(exe)], f"link:{name}"))
                return exe

            queue_link("ref_o3", ref_o3_objs, ubsan=False)
            queue_link("ref_os", ref_os_objs, ubsan=False)
            queue_link("ref_ub", ref_ub_objs, ubsan=True)
            queue_link("ref_ub_nma", ref_ub_objs, ubsan=True,
                       replace={"lib/sha3/opt64/KeccakP-1600-opt64.c": ref_opt64_nma_o})
            queue_link("ref_ub_fix_delta0", ref_ub_objs, ubsan=True,
                       replace={"src/sdith_signature.c": ref_sig_fix_o})
            queue_link("ref_ub_fix_delta0_opt64", ref_ub_objs, ubsan=True,
                       replace={
                           "src/sdith_signature.c": ref_sig_fix_o,
                           "lib/sha3/opt64/KeccakP-1600-opt64.c": ref_opt64_fix_o,
                       })

            if has_avx2:
                queue_link("opt_o3", opt_o3_objs, ubsan=False)
                queue_link("opt_os", opt_os_objs, ubsan=False)
                queue_link("opt_ub", opt_ub_objs, ubsan=True)
                queue_link("opt_ub_fix_delta0", opt_ub_objs, ubsan=True,
                           replace={"src/sdith_signature.c": opt_sig_fix_o})
                queue_link("opt_ub_fix_times4", opt_ub_objs, ubsan=True,
                           replace={"lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c": opt_t4_fix_o})
                queue_link("opt_ub_fix_all", opt_ub_objs, ubsan=True,
                           replace={
                               "src/sdith_signature.c": opt_sig_fix_o,
                               "lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c": opt_t4_fix_o,
                               "src/matrix_vector_products_f2_avx2.c": opt_mvp_fix_o,
                           })

            run_batch(link_jobs, max_workers=workers)

            env_halt = {**os.environ, "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=0"}
            env_rec = {**os.environ, "UBSAN_OPTIONS": "halt_on_error=0:print_stacktrace=0"}

            # Pre-generate honest (pk, sig, sk) artifacts using unmodified Reference -O3 -DNDEBUG.
            fixtures: dict[str, tuple[Path, Path, Path]] = {}
            release_res: dict[str, dict[str, object]] = {}
            for pset in ("cat1_fast", "cat3_fast", "cat5_fast"):
                pk_f = tmp / f"{pset}.pk"
                sig_f = tmp / f"{pset}.sig"
                sk_f = tmp / f"{pset}.sk"
                r = run([str(bins["ref_o3"]), "gen", pset, str(pk_f), str(sig_f), str(sk_f)], timeout=TIMEOUT)
                fixtures[pset] = (pk_f, sig_f, sk_f)
                release_res[f"ref_o3_{pset}"] = {"rc": r.returncode, "verify": "verify=1" in r.stdout}

            # Remaining ordinary Release controls (-Os on Ref Cat III/V; -O3 and -Os on Opt Cat I/III/V).
            for pset in ("cat3_fast", "cat5_fast"):
                r = run([str(bins["ref_os"]), "roundtrip", pset], timeout=TIMEOUT)
                release_res[f"ref_os_{pset}"] = {"rc": r.returncode, "verify": "verify=1" in r.stdout}
            if has_avx2:
                for lbl in ("opt_o3", "opt_os"):
                    for pset in ("cat1_fast", "cat3_fast", "cat5_fast"):
                        r = run([str(bins[lbl]), "roundtrip", pset], timeout=TIMEOUT)
                        release_res[f"{lbl}_{pset}"] = {"rc": r.returncode, "verify": "verify=1" in r.stdout}

            checks["controls_ordinary_release_o3_and_os_builds_pass_verify_1"] = all(
                v["rc"] == 0 and v["verify"] for v in release_res.values()
            )

            # ---- Site 1: Odd-tau verif_delta0 -> src/ggm.c:124 ----
            r_s1_ref = run([str(bins["ref_ub"]), "verify", "cat3_fast",
                            str(fixtures["cat3_fast"][0]), str(fixtures["cat3_fast"][1])],
                           env=env_halt, timeout=TIMEOUT)
            u_s1_ref = parse_ubsan(r_s1_ref.stderr)

            # Even-tau control: ref_ub recover-mode verify cat1_fast has zero ggm.c hits.
            r_s1_even = run([str(bins["ref_ub"]), "verify", "cat1_fast",
                             str(fixtures["cat1_fast"][0]), str(fixtures["cat1_fast"][1])],
                            env=env_rec, timeout=TIMEOUT)
            u_s1_even = parse_ubsan(r_s1_even.stderr)

            # Patched 8-byte aligned verif_delta0 control on Reference cat3_fast:
            # bypasses ggm.c:124 and halts at KeccakP-1600-opt64.c:160 (Site 2 Cat III).
            r_s1_fix_ref = run([str(bins["ref_ub_fix_delta0"]), "verify", "cat3_fast",
                                str(fixtures["cat3_fast"][0]), str(fixtures["cat3_fast"][1])],
                               env=env_halt, timeout=TIMEOUT)
            u_s1_fix_ref = parse_ubsan(r_s1_fix_ref.stderr)

            checks["site1_ref_cat3_fast_trips_ggm_c_124_at_4_mod_8"] = (
                r_s1_ref.returncode != 0
                and u_s1_ref["first"] is not None
                and u_s1_ref["first"]["loc"] == "ggm.c:124"
                and u_s1_ref["first"]["addr_mod_req"] == 4
            )
            checks["site1_control_even_tau_cat1_fast_has_zero_ggm_hits"] = (
                "verify=1" in r_s1_even.stdout
                and all(not loc.startswith("ggm.c:") for loc in u_s1_even["unique_locs"])
            )
            checks["site1_control_aligned_verif_delta0_clears_ggm_and_reaches_opt64_160"] = (
                r_s1_fix_ref.returncode != 0
                and u_s1_fix_ref["first"] is not None
                and u_s1_fix_ref["first"]["loc"] == "KeccakP-1600-opt64.c:160"
                and u_s1_fix_ref["first"]["addr_mod_req"] == 7
            )

            # ---- Site 2: Split BAVC commitment absorption in Keccak ----
            r_s2_c1 = run([str(bins["ref_ub"]), "verify", "cat1_fast",
                           str(fixtures["cat1_fast"][0]), str(fixtures["cat1_fast"][1])],
                          env=env_halt, timeout=TIMEOUT)
            u_s2_c1 = parse_ubsan(r_s2_c1.stderr)

            r_s2_c5 = run([str(bins["ref_ub"]), "verify", "cat5_fast",
                           str(fixtures["cat5_fast"][0]), str(fixtures["cat5_fast"][1])],
                          env=env_halt, timeout=TIMEOUT)
            u_s2_c5 = parse_ubsan(r_s2_c5.stderr)

            r_s2_nma_c1 = run([str(bins["ref_ub_nma"]), "verify", "cat1_fast",
                               str(fixtures["cat1_fast"][0]), str(fixtures["cat1_fast"][1])],
                              env=env_halt, timeout=TIMEOUT)
            u_s2_nma_c1 = parse_ubsan(r_s2_nma_c1.stderr)

            r_s2_nma_c5 = run([str(bins["ref_ub_nma"]), "verify", "cat5_fast",
                               str(fixtures["cat5_fast"][0]), str(fixtures["cat5_fast"][1])],
                              env=env_halt, timeout=TIMEOUT)
            u_s2_nma_c5 = parse_ubsan(r_s2_nma_c5.stderr)

            # memcpy-repaired opt64 (+ aligned verif_delta0) control on Reference:
            # sign passes cleanly for Cat I/III/V (confirming Ref matrix_vector_products_f2.c is
            # clean too!), and full verify passes cleanly for Cat III & Cat V.
            ref_fix_runs: dict[str, dict[str, object]] = {}
            for pset in ("cat1_fast", "cat3_fast", "cat5_fast"):
                rs = run([str(bins["ref_ub_fix_delta0_opt64"]), "sign", pset, str(fixtures[pset][2])],
                         env=env_halt, timeout=TIMEOUT)
                ref_fix_runs[f"sign_{pset}"] = {"rc": rs.returncode, "ubsan": parse_ubsan(rs.stderr)}
            for pset in ("cat3_fast", "cat5_fast"):
                rv = run([str(bins["ref_ub_fix_delta0_opt64"]), "verify", pset,
                          str(fixtures[pset][0]), str(fixtures[pset][1])],
                         env=env_halt, timeout=TIMEOUT)
                ref_fix_runs[f"verify_{pset}"] = {
                    "rc": rv.returncode,
                    "verify": "verify=1" in rv.stdout,
                    "ubsan": parse_ubsan(rv.stderr),
                }

            checks["site2_ref_cat1_and_cat5_trip_opt64_156_and_150_at_7_mod_8"] = (
                r_s2_c1.returncode != 0
                and u_s2_c1["first"] is not None
                and u_s2_c1["first"]["loc"] == "KeccakP-1600-opt64.c:156"
                and u_s2_c1["first"]["addr_mod_req"] == 7
                and r_s2_c5.returncode != 0
                and u_s2_c5["first"] is not None
                and u_s2_c5["first"]["loc"] == "KeccakP-1600-opt64.c:150"
                and u_s2_c5["first"]["addr_mod_req"] == 7
            )
            checks["site2_ref_no_misaligned_accesses_still_trips_opt64_535_fastloop"] = (
                r_s2_nma_c1.returncode != 0
                and u_s2_nma_c1["first"] is not None
                and u_s2_nma_c1["first"]["loc"] == "KeccakP-1600-opt64.c:535"
                and u_s2_nma_c1["first"]["addr_mod_req"] == 7
                and r_s2_nma_c5.returncode != 0
                and u_s2_nma_c5["first"] is not None
                and u_s2_nma_c5["first"]["loc"] == "KeccakP-1600-opt64.c:535"
                and u_s2_nma_c5["first"]["addr_mod_req"] == 7
            )
            checks["site2_control_memcpy_repaired_opt64_and_ref_mvp_pass_ubsan"] = (
                all(ref_fix_runs[f"sign_{p}"]["rc"] == 0 and ref_fix_runs[f"sign_{p}"]["ubsan"]["hit_count"] == 0
                    for p in ("cat1_fast", "cat3_fast", "cat5_fast"))
                and all(ref_fix_runs[f"verify_{p}"]["rc"] == 0 and ref_fix_runs[f"verify_{p}"]["verify"]
                        and ref_fix_runs[f"verify_{p}"]["ubsan"]["hit_count"] == 0
                        for p in ("cat3_fast", "cat5_fast"))
            )

            opt_meas: dict[str, object] = {"avx2_tested": has_avx2}
            if has_avx2:
                # Opt Site 1: cat3_fast verify halts at ggm.c:124 (4 mod 8); fixed delta0 moves to times4:117.
                r_o_s1 = run([str(bins["opt_ub"]), "verify", "cat3_fast",
                              str(fixtures["cat3_fast"][0]), str(fixtures["cat3_fast"][1])],
                             env=env_halt, timeout=TIMEOUT)
                u_o_s1 = parse_ubsan(r_o_s1.stderr)
                r_o_s1_fix = run([str(bins["opt_ub_fix_delta0"]), "verify", "cat3_fast",
                                  str(fixtures["cat3_fast"][0]), str(fixtures["cat3_fast"][1])],
                                 env=env_halt, timeout=TIMEOUT)
                u_o_s1_fix = parse_ubsan(r_o_s1_fix.stderr)

                checks["site1_opt_cat3_fast_trips_ggm_c_124_and_aligned_delta0_reaches_times4_117"] = (
                    r_o_s1.returncode != 0
                    and u_o_s1["first"] is not None
                    and u_o_s1["first"]["loc"] == "ggm.c:124"
                    and u_o_s1["first"]["addr_mod_req"] == 4
                    and r_o_s1_fix.returncode != 0
                    and u_o_s1_fix["first"] is not None
                    and u_o_s1_fix["first"]["loc"] == "KeccakP-1600-times4-SIMD256.c:117"
                    and u_o_s1_fix["first"]["addr_mod_req"] == 7
                )

                # Opt Site 2: cat1_fast and cat5_fast verify halt at times4-SIMD256.c:117 (7 mod 8).
                r_o_s2_c1 = run([str(bins["opt_ub"]), "verify", "cat1_fast",
                                 str(fixtures["cat1_fast"][0]), str(fixtures["cat1_fast"][1])],
                                env=env_halt, timeout=TIMEOUT)
                u_o_s2_c1 = parse_ubsan(r_o_s2_c1.stderr)
                r_o_s2_c5 = run([str(bins["opt_ub"]), "verify", "cat5_fast",
                                 str(fixtures["cat5_fast"][0]), str(fixtures["cat5_fast"][1])],
                                env=env_halt, timeout=TIMEOUT)
                u_o_s2_c5 = parse_ubsan(r_o_s2_c5.stderr)

                checks["site2_opt_cat1_and_cat5_trip_times4_simd256_117_at_7_mod_8"] = (
                    r_o_s2_c1.returncode != 0
                    and u_o_s2_c1["first"] is not None
                    and u_o_s2_c1["first"]["loc"] == "KeccakP-1600-times4-SIMD256.c:117"
                    and u_o_s2_c1["first"]["addr_mod_req"] == 7
                    and r_o_s2_c5.returncode != 0
                    and u_o_s2_c5["first"] is not None
                    and u_o_s2_c5["first"]["loc"] == "KeccakP-1600-times4-SIMD256.c:117"
                    and u_o_s2_c5["first"]["addr_mod_req"] == 7
                )

                # Opt Site 3: halting row-0 B_ptr (:146 on Cat I/V, :160 on Cat III),
                # recover-mode all lines (:145,:146,:159,:160 on Cat I/V; :159,:160 on Cat III),
                # and memcpy-repaired full roundtrip control across all 3 categories.
                s3_halt: dict[str, dict[str, object]] = {}
                s3_rec: dict[str, dict[str, object]] = {}
                s3_fix: dict[str, dict[str, object]] = {}
                for pset in ("cat1_fast", "cat3_fast", "cat5_fast"):
                    rh = run([str(bins["opt_ub_fix_times4"]), "sign", pset, str(fixtures[pset][2])],
                             env=env_halt, timeout=TIMEOUT)
                    s3_halt[pset] = {"rc": rh.returncode, "ubsan": parse_ubsan(rh.stderr)}
                    rr = run([str(bins["opt_ub"]), "sign", pset, str(fixtures[pset][2])],
                             env=env_rec, timeout=TIMEOUT)
                    s3_rec[pset] = {"rc": rr.returncode, "ubsan": parse_ubsan(rr.stderr)}
                    rf = run([str(bins["opt_ub_fix_all"]), "roundtrip", pset],
                             env=env_halt, timeout=TIMEOUT)
                    s3_fix[pset] = {
                        "rc": rf.returncode,
                        "verify": "verify=1" in rf.stdout,
                        "ubsan": parse_ubsan(rf.stderr),
                    }

                checks["site3_opt_halting_row0_b_ptr_146_cat1_cat5_and_160_cat3"] = (
                    s3_halt["cat1_fast"]["rc"] != 0
                    and s3_halt["cat1_fast"]["ubsan"]["first"] is not None
                    and s3_halt["cat1_fast"]["ubsan"]["first"]["loc"] == "matrix_vector_products_f2_avx2.c:146"
                    and s3_halt["cat1_fast"]["ubsan"]["first"]["addr_mod_req"] == 2
                    and s3_halt["cat3_fast"]["rc"] != 0
                    and s3_halt["cat3_fast"]["ubsan"]["first"] is not None
                    and s3_halt["cat3_fast"]["ubsan"]["first"]["loc"] == "matrix_vector_products_f2_avx2.c:160"
                    and s3_halt["cat3_fast"]["ubsan"]["first"]["addr_mod_req"] == 2
                    and s3_halt["cat5_fast"]["rc"] != 0
                    and s3_halt["cat5_fast"]["ubsan"]["first"] is not None
                    and s3_halt["cat5_fast"]["ubsan"]["first"]["loc"] == "matrix_vector_products_f2_avx2.c:146"
                    and s3_halt["cat5_fast"]["ubsan"]["first"]["addr_mod_req"] == 2
                )
                exp_c15 = {
                    "matrix_vector_products_f2_avx2.c:145",
                    "matrix_vector_products_f2_avx2.c:146",
                    "matrix_vector_products_f2_avx2.c:159",
                    "matrix_vector_products_f2_avx2.c:160",
                }
                exp_c3 = {
                    "matrix_vector_products_f2_avx2.c:159",
                    "matrix_vector_products_f2_avx2.c:160",
                }
                c1_mvp = {x for x in s3_rec["cat1_fast"]["ubsan"]["unique_locs"] if x.startswith("matrix_vector_products_f2_avx2.c:")}
                c3_mvp = {x for x in s3_rec["cat3_fast"]["ubsan"]["unique_locs"] if x.startswith("matrix_vector_products_f2_avx2.c:")}
                c5_mvp = {x for x in s3_rec["cat5_fast"]["ubsan"]["unique_locs"] if x.startswith("matrix_vector_products_f2_avx2.c:")}
                checks["site3_opt_recover_mode_hits_exact_line_sets_across_cat1_cat3_cat5"] = (
                    c1_mvp == exp_c15 and c3_mvp == exp_c3 and c5_mvp == exp_c15
                )
                checks["site3_control_opt_memcpy_and_aligned_delta0_passes_full_roundtrip"] = all(
                    s3_fix[p]["rc"] == 0 and s3_fix[p]["verify"] and s3_fix[p]["ubsan"]["hit_count"] == 0
                    for p in ("cat1_fast", "cat3_fast", "cat5_fast")
                )
                opt_meas.update({
                    "site1_cat3_fast": u_o_s1["first"],
                    "site1_cat3_fast_aligned_delta0": u_o_s1_fix["first"],
                    "site2_cat1_fast": u_o_s2_c1["first"],
                    "site2_cat5_fast": u_o_s2_c5["first"],
                    "site3_halting_row0": {p: s3_halt[p]["ubsan"]["first"] for p in ("cat1_fast", "cat3_fast", "cat5_fast")},
                    "site3_recover_locs": {p: s3_rec[p]["ubsan"]["unique_locs"] for p in ("cat1_fast", "cat3_fast", "cat5_fast")},
                    "site3_repaired_roundtrip": {p: {"rc": s3_fix[p]["rc"], "verify": s3_fix[p]["verify"], "hits": s3_fix[p]["ubsan"]["hit_count"]} for p in ("cat1_fast", "cat3_fast", "cat5_fast")},
                })

            measurements["compiler"] = cc
            measurements["release_controls"] = release_res
            measurements["reference_ubsan"] = {
                "site1_cat3_fast": u_s1_ref["first"],
                "site1_even_tau_cat1_fast_locs": u_s1_even["unique_locs"],
                "site1_cat3_fast_aligned_delta0": u_s1_fix_ref["first"],
                "site2_cat1_fast": u_s2_c1["first"],
                "site2_cat5_fast": u_s2_c5["first"],
                "site2_nma_cat1_fast": u_s2_nma_c1["first"],
                "site2_nma_cat5_fast": u_s2_nma_c5["first"],
                "repaired_opt64_and_delta0": {k: {"rc": v["rc"], "hits": v["ubsan"]["hit_count"]} for k, v in ref_fix_runs.items()},
            }
            measurements["optimized_ubsan"] = opt_meas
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
    status = str(result["status"])
    print(f"{status} {CANDIDATE}")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
    return {"PASS": 0, "FAIL": 1, "SKIP": 77}[status]


if __name__ == "__main__":
    raise SystemExit(main())
