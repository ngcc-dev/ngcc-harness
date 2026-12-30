#!/usr/bin/env python3
"""Reproduce MQOM-20: Stale sha3/Makefile libhash.a rebuilds silently corrupt
hashes across KECCAK_PLATFORM switches, arm32_neon lacks its Keccak assembly
file, and parameter headers misstate w_tot.

All-36 pins establish source presence. Live stale-archive/KAT witnesses are
limited to x86-64 mqom3_cat1_gf16_fast_ct; the ARM32 missing-rule check is a
host make failure, not an ARM/AArch64 target build. AArch64 and Python behavior
were not assessed.

Checks:
  1. Pins SHA-256 digests across all 36 C directories (18 Reference_Implementation
     + 18 Optimized_Implementation) for sha3/Makefile,
     generator/PQCgenKAT_check.c, and all 18 mqom3_parameters_*.h headers;
     verifies sha3/arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s is listed at
     sha3/Makefile:83-93 yet absent across all 36 directories, confirms
     `make -C sha3 CC=gcc KECCAK_PLATFORM=arm32_neon` fails with `No rule to
     make target 'arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s'`, and verifies
     the +1-bit `w_tot = -log2(p1*p2)` header comment and exact
     MQOM3_PARAM_GRIND_MEAN_TRIALS == round(2^(MQOM3_PARAM_GRIND_WTOT - 1))
     relation across all 18 parameter headers.
  2. Live clean-checkout sha3/Makefile stale-archive and stamp-collision
     witnesses on mqom3_cat1_gf16_fast_ct (requires x86-64 gcc with AVX2,
     libcrypto, make, and ar, exiting 77 SKIP if absent):
       - Rebuilding KECCAK_PLATFORM=opt64 -> KECCAK_PLATFORM=avx2 in-place
         without `make clean` (and avx2 -> avx512 when host CPU supports
         AVX-512F+VL) leaves stale permutation objects at the front of
         sha3/libhash.a, producing non-SHAKE signatures that disagree with
         official KAT digests and fail bidirectional cross-verification (0/8)
         against a clean build, while self-referential `./kat_gen && ./kat_check`
         (PQCgenKAT_check.c) prints `Everything is fine!` (rc == 0);
       - Confirms unmodified sha3/Makefile produces identical `.build-flags-*`
         stamps under `KECCAK_PLATFORM=opt64` and `KECCAK_PLATFORM=plain32`
         because `CFLAGS_FINGERPRINT` omits `$(HEADERS_INCLUDE)`;
       - Repaired sha3/Makefile control (`rm -f $@` + `$(HEADERS_INCLUDE)` in
         CFLAGS_FINGERPRINT) produces a clean libhash.a matching official KAT
         digests, cross-verifying 8/8 with a clean build, and separating
         `opt64` vs `plain32` stamps.

Exit status: 0 PASS, 1 FAIL, 77 SKIP.
"""

from __future__ import annotations

import os
import sys

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

from concurrent.futures import ThreadPoolExecutor
import hashlib
import platform
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package_v3"
C_REF = PKG / "Reference_Implementation"
C_OPT = PKG / "Optimized_Implementation"
KAT_TSV = HERE / "kat/mqom3_cat1_gf16_fast_ct.tsv"

CANDIDATE = "MQOM-20"

PINNED_36 = {
    "sha3/Makefile": "67b82709c7f5d12b9f6163be2352691276e7ca548766e7f734545f82912f2bc9",
    "generator/PQCgenKAT_check.c": "7594c3bd6ffc737f1b225d6306d561b6b96fd8e291f2854da595a2bb3284fbbd",
}

PINNED_PARAM_HEADERS = {
    "mqom3_parameters_cat1_gf16_fast_ct.h": "dc7418364b44c290ae4d2d35df808616c5c8bbd7a403f0a682a1c606e7b6bdeb",
    "mqom3_parameters_cat1_gf16_fast_ot.h": "c7ee50b17401a0bd302e83a5b80e5f717a53ddae7d38c71e585ecd548328bc8a",
    "mqom3_parameters_cat1_gf16_short_ct.h": "9311cbc1986b2f087d037c3c77cfcd41d17be8776377cd0e93a7ebe783f9af8a",
    "mqom3_parameters_cat1_gf16_short_ot.h": "4d74325fb1052da91dbc73017dc9dd391d4b14d2d2d29bee92a1874148ba84db",
    "mqom3_parameters_cat1_gf2_shorter_ct.h": "3a39c856b16fbb6c64c311ad0eeb5999a0247e1fdcf0e4baeeeb7dee39806281",
    "mqom3_parameters_cat1_gf2_shorter_ot.h": "f9dd49402020203bb5fb54aa44a64410fdba56cb7f8540db81e5d8eaed7d8da1",
    "mqom3_parameters_cat3_gf16_fast_ct.h": "6fa3003147c155f43b35ba1b22bf6cb01ce33840560dc92a97a33706f4c81f9b",
    "mqom3_parameters_cat3_gf16_fast_ot.h": "458101730a518e8b1896a5d9bbbe8abc150f70b83bbd290df44696ca9f01a9c6",
    "mqom3_parameters_cat3_gf16_short_ct.h": "d54e91168ae5bcb903fa03948271701f4cfc0dff479d6bee4d5201d882a9f404",
    "mqom3_parameters_cat3_gf16_short_ot.h": "a0c658e52254c054dc1267a01f5f4cbdaab56316dd26ddc5acee0d4d4c14c87c",
    "mqom3_parameters_cat3_gf2_shorter_ct.h": "37c9e579dd875cbbe79e00a4a5f3fdf3dd3ab5d9f67fc8afcdf7a57ca7aae67a",
    "mqom3_parameters_cat3_gf2_shorter_ot.h": "f7c6549d014eaa01da58f29a231b5d8807adaea94b4c59535e9abb55c8364280",
    "mqom3_parameters_cat5_gf16_fast_ct.h": "b3ca0d0f9cc7923f7650ed49eaa20d9cfbb16323c97c424f7577fc5eddc3ec2b",
    "mqom3_parameters_cat5_gf16_fast_ot.h": "e4c35607ce6d54a68d6ada4e21f8ab2dfae3a6a886751bbd0b537331246d425d",
    "mqom3_parameters_cat5_gf16_short_ct.h": "6f04fff1a052f7cac2e873f7cab731eafa88271d5c34e70e657c1ef2f99f6aca",
    "mqom3_parameters_cat5_gf16_short_ot.h": "a5a486c3e7a7f9042dffc542e206ddbfaf902e0db2bd45868fee0cc57015eeca",
    "mqom3_parameters_cat5_gf2_shorter_ct.h": "0a129fcef1310037b80c62764a6ea46a41ad37624f241e09d33ebf03c876725a",
    "mqom3_parameters_cat5_gf2_shorter_ot.h": "7702beaee0be6a39448b3e9a6c5a82bb49aa2e5495c5cb497131bd142c629a47",
}

# Official KAT count = 0 record for mqom3_cat1_gf16_fast_ct
KAT0_SEED = "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7056a8c266f9ef97ed08541dbd2e1ffa1"
KAT0_MSG = "d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac8"
KAT0_PK_SHA256 = "7df2a2a203e3ee167ad9d796afc5014e37c583cea8cdc76ad82066a8000ff27c"
KAT0_SK_SHA256 = "9a30b280898e68b5e8041a898306046a04ec1194b572b97fafb2854a36b3ef45"
KAT0_SM_SHA256 = "2a26c1a684b9f9e1c980ca3ee100be56d7b3a3eb9ff605f735116032eeeb4145"

CROSS_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "generator/rng.h"

static void hex2bytes(const char *h, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(h + 2 * i, "%02x", &v) != 1) exit(20);
        out[i] = (uint8_t)v;
    }
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *cmd = argv[1];
    const char *path = argv[2];

    if (strcmp(cmd, "gen8") == 0) {
        FILE *f = fopen(path, "wb");
        if (!f) return 3;
        /* Record 0: exact official NIST KAT count = 0 seed & 33-byte message */
        uint8_t seed0[48], msg0[33];
        hex2bytes("061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7056a8c266f9ef97ed08541dbd2e1ffa1", seed0, 48);
        hex2bytes("d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac8", msg0, 33);

        for (int t = 0; t < 8; t++) {
            uint8_t seed[48], msg[33];
            if (t == 0) {
                memcpy(seed, seed0, 48);
                memcpy(msg, msg0, 33);
            } else {
                for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(t * 37 + i * 13 + 1);
                for (int i = 0; i < 33; i++) msg[i] = (uint8_t)(t * 53 + i * 7 + 9);
            }
            randombytes_init(seed, NULL, 256);
            uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
            uint8_t sm[33 + CRYPTO_BYTES], m_out[33 + CRYPTO_BYTES];
            unsigned long long smlen = 0, mlen_out = 0;
            if (crypto_sign_keypair(pk, sk) != 0) return 4;
            if (crypto_sign(sm, &smlen, msg, 33, sk) != 0) return 5;
            if (smlen != 33 + CRYPTO_BYTES) return 6;
            /* Self-verify must pass even on corrupted libhash.a! */
            if (crypto_sign_open(m_out, &mlen_out, sm, smlen, pk) != 0) return 7;
            fwrite(pk, 1, sizeof(pk), f);
            fwrite(sk, 1, sizeof(sk), f);
            fwrite(sm, 1, (size_t)smlen, f);
        }
        fclose(f);
        return 0;
    }

    if (strcmp(cmd, "verify8") == 0) {
        FILE *f = fopen(path, "rb");
        if (!f) return 3;
        int accepted = 0;
        for (int t = 0; t < 8; t++) {
            uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
            uint8_t sm[33 + CRYPTO_BYTES], m_out[33 + CRYPTO_BYTES];
            unsigned long long mlen_out = 0;
            if (fread(pk, 1, sizeof(pk), f) != sizeof(pk)) return 4;
            if (fread(sk, 1, sizeof(sk), f) != sizeof(sk)) return 5;
            if (fread(sm, 1, sizeof(sm), f) != sizeof(sm)) return 6;
            if (crypto_sign_open(m_out, &mlen_out, sm, sizeof(sm), pk) == 0) {
                accepted++;
            }
        }
        fclose(f);
        printf("accepted=%d\n", accepted);
        return 0;
    }
    return 2;
}
"""


def skip(msg: str) -> None:
    print(f"SKIP [{CANDIDATE}]: {msg}")
    sys.exit(77)


def fail(msg: str) -> None:
    print(f"FAIL [{CANDIDATE}]: {msg}")
    sys.exit(1)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_pinned_sources_and_headers() -> None:
    if not C_REF.is_dir() or not C_OPT.is_dir():
        skip("missing Reference_Implementation or Optimized_Implementation tree")

    ref_dirs = sorted(p.name for p in C_REF.iterdir() if p.is_dir())
    opt_dirs = sorted(p.name for p in C_OPT.iterdir() if p.is_dir())
    if len(ref_dirs) != 18 or ref_dirs != opt_dirs:
        fail("expected 18 matching Reference/Optimized directories")

    for base in (C_REF, C_OPT):
        for d in ref_dirs:
            for rel, expected in PINNED_36.items():
                actual = sha256_bytes((base / d / rel).read_bytes())
                if actual != expected:
                    fail(f"{base.name}/{d}/{rel}: SHA-256 {actual} != {expected}")

            variant = d.removeprefix("mqom3_")
            hdr_name = f"mqom3_parameters_{variant}.h"
            hdr_path = base / d / hdr_name
            actual_hdr = sha256_bytes(hdr_path.read_bytes())
            if actual_hdr != PINNED_PARAM_HEADERS[hdr_name]:
                fail(f"{base.name}/{d}/{hdr_name}: SHA-256 mismatch")

            # Verify missing arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s across all 36 dirs
            missing_asm = base / d / "sha3/arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s"
            if missing_asm.exists():
                fail(f"{missing_asm} unexpectedly present")

            if base == C_REF:
                txt = hdr_path.read_text()
                if "w_tot = -log2(p1*p2)" not in txt or "2^(MQOM3_PARAM_GRIND_WTOT - 1)" not in txt:
                    fail(f"{hdr_name}: missing expected w_tot comment anchor")
                w = int(re.search(r"#define MQOM3_PARAM_W (\d+)", txt).group(1))
                wtot = float(re.search(r"#define MQOM3_PARAM_GRIND_WTOT ([0-9.]+)", txt).group(1))
                mean = int(re.search(r"#define MQOM3_PARAM_GRIND_MEAN_TRIALS (\d+)", txt).group(1))
                if mean != round(2.0 ** (wtot - 1.0)):
                    fail(f"{hdr_name}: GRIND_MEAN_TRIALS {mean} != round(2^({wtot}-1))")
                if variant.endswith("_ct") and wtot != float(w):
                    fail(f"{hdr_name}: CT wtot {wtot} != W {w}")

    # Verify sha3/Makefile:83-93 lists arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s
    sha_mk = (C_REF / "mqom3_cat1_gf16_fast_ct/sha3/Makefile").read_text().splitlines()
    if "arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s" not in "\n".join(sha_mk[82:93]):
        fail("sha3/Makefile:83-93 anchor mismatch for arm32_neon assembly")

    # Cross-check pinned KAT0 digests against MQOM/kat/mqom3_cat1_gf16_fast_ct.tsv when available
    if KAT_TSV.is_file():
        for ln in KAT_TSV.read_text().splitlines():
            if ln.startswith("0\t"):
                fields = ln.split("\t")
                if (
                    fields[1] != KAT0_SEED
                    or fields[3] != KAT0_MSG
                    or fields[4] != KAT0_PK_SHA256
                    or fields[5] != KAT0_SK_SHA256
                    or fields[7] != KAT0_SM_SHA256
                ):
                    fail("KAT0 constants disagree with MQOM/kat/mqom3_cat1_gf16_fast_ct.tsv")
                break


def check_host_prereqs() -> bool:
    if platform.machine().lower() not in ("x86_64", "amd64"):
        skip("requires x86-64 host for opt64 -> avx2 Keccak stale-archive witness")
    for tool in ("gcc", "make", "ar"):
        if shutil.which(tool) is None:
            skip(f"missing required tool: {tool}")

    has_avx2 = False
    has_avx512 = False
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        m = re.search(r"(?m)^flags\s*:\s*(.*)$", cpuinfo.read_text())
        if m:
            flags = set(m.group(1).split())
            has_avx2 = "avx2" in flags
            has_avx512 = ("avx512f" in flags) and ("avx512vl" in flags)
    else:
        with tempfile.TemporaryDirectory(prefix="mqom20_cpu_") as tmp:
            c = Path(tmp) / "c.c"
            c.write_text("#include <immintrin.h>\nint main(void){__m256i x=_mm256_setzero_si256();return _mm256_movemask_epi8(x);}\n")
            r = subprocess.run(["gcc", "-mavx2", str(c), "-o", str(Path(tmp) / "c")], capture_output=True)
            if r.returncode == 0 and subprocess.run([str(Path(tmp) / "c")], capture_output=True).returncode == 0:
                has_avx2 = True
    if not has_avx2:
        skip("host CPU/compiler lacks AVX2 support")

    with tempfile.TemporaryDirectory(prefix="mqom20_ssl_") as tmp:
        c = Path(tmp) / "s.c"
        c.write_text("#include <openssl/evp.h>\nint main(void){return EVP_aes_256_ecb()==0;}\n")
        if subprocess.run(["gcc", str(c), "-lcrypto", "-o", str(Path(tmp) / "s")], capture_output=True).returncode != 0:
            skip("missing OpenSSL libcrypto headers/library needed by kat_gen/kat_check")

    return has_avx512


def repair_sha3_makefile(work_dir: Path) -> None:
    p = work_dir / "sha3/Makefile"
    txt = p.read_text()
    old_fp = "CFLAGS_FINGERPRINT := $(if $(FLAGS_HASHER),$(shell printf '%s' '$(CC) $(CFLAGS)' | $(FLAGS_HASHER) 2>/dev/null | cut -d' ' -f1))"
    new_fp = "CFLAGS_FINGERPRINT := $(if $(FLAGS_HASHER),$(shell printf '%s' '$(CC) $(CFLAGS) $(HEADERS_INCLUDE)' | $(FLAGS_HASHER) 2>/dev/null | cut -d' ' -f1))"
    old_ar = "$(SHA3LIB): $(OBJECTS)\n\t$(AR) rcs $@ $^"
    new_ar = "$(SHA3LIB): $(OBJECTS)\n\trm -f $@\n\t$(AR) rcs $@ $^"
    if old_fp not in txt or old_ar not in txt:
        fail("sha3/Makefile expected fingerprint or ar rule anchor missing")
    p.write_text(txt.replace(old_fp, new_fp).replace(old_ar, new_ar))


def build_keccak_scenario(src_ct: Path, work_dir: Path, platforms: tuple[str, ...], repair: bool = False) -> Path:
    shutil.copytree(src_ct, work_dir)
    if repair:
        repair_sha3_makefile(work_dir)
    (work_dir / "cross_20.c").write_text(CROSS_DRIVER_C)
    last_plat = platforms[-1]
    for idx, plat in enumerate(platforms):
        targets = ["kat_gen", "kat_check"] if idx == len(platforms) - 1 else ["all"]
        res = subprocess.run(
            ["make", "-j4", "CC=gcc", f"KECCAK_PLATFORM={plat}", *targets],
            cwd=work_dir,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            fail(f"build {work_dir.name} ({plat}) failed:\n{res.stdout}\n{res.stderr}")

    objs = sorted(
        str(p)
        for p in work_dir.rglob("*.o")
        if not p.is_relative_to(work_dir / "sha3")
    )
    exe = work_dir / "cross_20"
    lres = subprocess.run(
        [
            "gcc",
            "-O3",
            "-I.",
            "-Isha3",
            f"-Isha3/{last_plat}",
            "-Ifields",
            "-Ifields_bitsliced",
            "-Iblc",
            "-Ipiop",
            "-Irijndael",
            "-Iggm_tree",
            "-DMQOM3_PARAM_SECURITY=128",
            "-DMQOM3_PARAM_BASE_FIELD=4",
            "-DMQOM3_PARAM_TRADEOFF=0",
            "-DMQOM3_PARAM_OT_VARIANT=0",
            "cross_20.c",
            "generator/rng.c",
            *objs,
            "sha3/libhash.a",
            "-lcrypto",
            "-o",
            str(exe),
        ],
        cwd=work_dir,
        capture_output=True,
        text=True,
    )
    if lres.returncode != 0:
        fail(f"link {work_dir.name} failed:\n{lres.stderr}")
    return exe


def inspect_gen8_kat0(bin_path: Path) -> tuple[str, str, str]:
    data = bin_path.read_bytes()
    pk_len, sk_len, sm_len = 64, 96, 33 + 3316
    rec_len = pk_len + sk_len + sm_len
    if len(data) != 8 * rec_len:
        fail(f"unexpected gen8 size {len(data)} != {8 * rec_len}")
    pk0 = data[:pk_len]
    sk0 = data[pk_len : pk_len + sk_len]
    sm0 = data[pk_len + sk_len : rec_len]
    return sha256_bytes(pk0), sha256_bytes(sk0), sha256_bytes(sm0)


def check_opt64_plain32_stamp_collision(src_ct: Path, tmp_p: Path) -> None:
    for repair in (False, True):
        w = tmp_p / ("stamp_rep" if repair else "stamp_unmod")
        shutil.copytree(src_ct / "sha3", w / "sha3")
        if repair:
            repair_sha3_makefile(w)
        sha_dir = w / "sha3"
        subprocess.run(
            ["make", "CC=gcc", "KECCAK_PLATFORM=opt64", "KeccakHash.o"],
            cwd=sha_dir,
            check=True,
            capture_output=True,
        )
        s_opt64 = sorted(p.name for p in sha_dir.glob(".build-flags-*"))
        mtime_before = (sha_dir / "KeccakHash.o").stat().st_mtime_ns
        time.sleep(0.02)
        r2 = subprocess.run(
            ["make", "CC=gcc", "KECCAK_PLATFORM=plain32", "KeccakHash.o"],
            cwd=sha_dir,
            check=True,
            capture_output=True,
            text=True,
        )
        s_plain32 = sorted(p.name for p in sha_dir.glob(".build-flags-*"))
        mtime_after = (sha_dir / "KeccakHash.o").stat().st_mtime_ns
        if not s_opt64 or not s_plain32:
            fail("missing .build-flags-* stamp in sha3/")
        if not repair:
            if s_opt64 != s_plain32 or mtime_after != mtime_before:
                fail(f"expected opt64 vs plain32 stamp collision & skipped rebuild, got {s_opt64} vs {s_plain32}")
        else:
            if s_opt64 == s_plain32 or mtime_after == mtime_before:
                fail(f"repaired sha3/Makefile did not separate opt64 vs plain32 stamps or rebuild KeccakHash.o: {r2.stdout}")


def main() -> None:
    t0 = time.monotonic()
    verify_pinned_sources_and_headers()
    has_avx512 = check_host_prereqs()
    print(f"[1/4] 36-directory SHA-256 source + 18-header pin and w_tot comment audit: PASS ({time.monotonic() - t0:.2f}s)")

    with tempfile.TemporaryDirectory(prefix="mqom20_") as tmp:
        tmp_p = Path(tmp)
        src_ct = C_REF / "mqom3_cat1_gf16_fast_ct"

        # Confirm make -C sha3 KECCAK_PLATFORM=arm32_neon fails on missing assembly
        w_arm = tmp_p / "arm32_check"
        shutil.copytree(src_ct, w_arm)
        r_arm = subprocess.run(
            ["make", "-C", "sha3", "CC=gcc", "KECCAK_PLATFORM=arm32_neon"],
            cwd=w_arm,
            capture_output=True,
            text=True,
        )
        expected_err = "No rule to make target 'arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s'"
        if r_arm.returncode == 0 or expected_err not in (r_arm.stderr + r_arm.stdout):
            fail(f"arm32_neon make did not fail with expected missing-.s error: {r_arm.stderr}")
        print("[2/4] Confirmed arm32_neon missing KeccakP-1600-armv7a-le-neon-gcc.s build failure: PASS")

        # Build clean, stale, and repaired KECCAK_PLATFORM scenarios in parallel
        scenarios: dict[str, tuple[tuple[str, ...], bool]] = {
            "clean_avx2": (("avx2",), False),
            "stale_opt64_avx2": (("opt64", "avx2"), False),
            "repaired_opt64_avx2": (("opt64", "avx2"), True),
        }
        if has_avx512:
            scenarios["clean_avx512"] = (("avx512",), False)
            scenarios["stale_avx2_avx512"] = (("avx2", "avx512"), False)

        t_b = time.monotonic()
        with ThreadPoolExecutor(max_workers=len(scenarios)) as pool:
            futs = {
                name: pool.submit(build_keccak_scenario, src_ct, tmp_p / name, plats, rep)
                for name, (plats, rep) in scenarios.items()
            }
            exes = {name: fut.result() for name, fut in futs.items()}

        for name, exe in exes.items():
            subprocess.run([str(exe), "gen8", "sigs8.bin"], cwd=exe.parent, check=True)

        pk_c, sk_c, sm_c = inspect_gen8_kat0(tmp_p / "clean_avx2/sigs8.bin")
        if (pk_c, sk_c, sm_c) != (KAT0_PK_SHA256, KAT0_SK_SHA256, KAT0_SM_SHA256):
            fail("clean_avx2 disagreed with official KAT count=0 digests")

        ar_stale = subprocess.run(
            ["ar", "t", "sha3/libhash.a"], cwd=tmp_p / "stale_opt64_avx2", check=True, capture_output=True, text=True
        ).stdout.split()
        if ar_stale[:6] != [
            "KeccakHash.o",
            "KeccakSponge.o",
            "KeccakSpongetimes4.o",
            "KeccakHashtimes4.o",
            "KeccakP-1600-opt64.o",
            "KeccakP-1600-times4-on1.o",
        ] or "KeccakP-1600-AVX2.o" not in ar_stale[6:]:
            fail(f"unexpected stale opt64->avx2 libhash.a members: {ar_stale}")

        _, _, sm_stale = inspect_gen8_kat0(tmp_p / "stale_opt64_avx2/sigs8.bin")
        if sm_stale == KAT0_SM_SHA256:
            fail("stale opt64->avx2 unexpectedly matched official SHAKE KAT0 sm")

        r_c_on_s = subprocess.run(
            [str(exes["clean_avx2"]), "verify8", str(tmp_p / "stale_opt64_avx2/sigs8.bin")],
            cwd=tmp_p / "clean_avx2",
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        r_s_on_c = subprocess.run(
            [str(exes["stale_opt64_avx2"]), "verify8", str(tmp_p / "clean_avx2/sigs8.bin")],
            cwd=tmp_p / "stale_opt64_avx2",
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if r_c_on_s != "accepted=0" or r_s_on_c != "accepted=0":
            fail(f"expected 0/8 bidirectional cross-verification on opt64->avx2, got {r_c_on_s}, {r_s_on_c}")

        subprocess.run(["./kat_gen"], cwd=tmp_p / "clean_avx2", check=True, capture_output=True)
        subprocess.run(["./kat_gen"], cwd=tmp_p / "stale_opt64_avx2", check=True, capture_output=True)
        r_self = subprocess.run(
            ["./kat_check"], cwd=tmp_p / "stale_opt64_avx2", capture_output=True, text=True
        )
        if r_self.returncode != 0 or "Everything is fine!" not in r_self.stdout:
            fail(f"expected self-referential kat_check pass on stale build, got rc={r_self.returncode}: {r_self.stdout}")
        shutil.copy2(tmp_p / "clean_avx2/PQCsignKAT_96.rsp", tmp_p / "stale_opt64_avx2/PQCsignKAT_96.rsp")
        r_against_clean = subprocess.run(
            ["./kat_check"], cwd=tmp_p / "stale_opt64_avx2", capture_output=True, text=True
        )
        if r_against_clean.returncode == 0:
            fail("stale kat_check unexpectedly passed against clean PQCsignKAT_96.rsp")

        if has_avx512:
            pk5, sk5, sm5 = inspect_gen8_kat0(tmp_p / "clean_avx512/sigs8.bin")
            if (pk5, sk5, sm5) != (KAT0_PK_SHA256, KAT0_SK_SHA256, KAT0_SM_SHA256):
                fail("clean_avx512 disagreed with official KAT count=0 digests")
            ar_512 = subprocess.run(
                ["ar", "t", "sha3/libhash.a"], cwd=tmp_p / "stale_avx2_avx512", check=True, capture_output=True, text=True
            ).stdout.split()
            if "KeccakP-1600-AVX2.o" not in ar_512[:6] or "KeccakP-1600-AVX512.o" not in ar_512[6:]:
                fail(f"unexpected stale avx2->avx512 libhash.a members: {ar_512}")
            _, _, sm_s512 = inspect_gen8_kat0(tmp_p / "stale_avx2_avx512/sigs8.bin")
            if sm_s512 == KAT0_SM_SHA256:
                fail("stale avx2->avx512 unexpectedly matched official KAT0 sm")
            rc1 = subprocess.run(
                [str(exes["clean_avx512"]), "verify8", str(tmp_p / "stale_avx2_avx512/sigs8.bin")],
                cwd=tmp_p / "clean_avx512",
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            rc2 = subprocess.run(
                [str(exes["stale_avx2_avx512"]), "verify8", str(tmp_p / "clean_avx512/sigs8.bin")],
                cwd=tmp_p / "stale_avx2_avx512",
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            if rc1 != "accepted=0" or rc2 != "accepted=0":
                fail(f"expected 0/8 cross-verification on avx2->avx512, got {rc1}, {rc2}")
            subprocess.run(["./kat_gen"], cwd=tmp_p / "stale_avx2_avx512", check=True, capture_output=True)
            rs5 = subprocess.run(["./kat_check"], cwd=tmp_p / "stale_avx2_avx512", capture_output=True, text=True)
            if rs5.returncode != 0 or "Everything is fine!" not in rs5.stdout:
                fail("expected self-referential kat_check pass on stale avx2->avx512")

        ar_rep = subprocess.run(
            ["ar", "t", "sha3/libhash.a"], cwd=tmp_p / "repaired_opt64_avx2", check=True, capture_output=True, text=True
        ).stdout.split()
        if ar_rep != [
            "KeccakHash.o",
            "KeccakSponge.o",
            "KeccakSpongetimes4.o",
            "KeccakHashtimes4.o",
            "KeccakP-1600-AVX2.o",
            "KeccakP-1600-times4-SIMD256.o",
        ]:
            fail(f"repaired libhash.a retained stale members: {ar_rep}")
        pk_r, sk_r, sm_r = inspect_gen8_kat0(tmp_p / "repaired_opt64_avx2/sigs8.bin")
        if (pk_r, sk_r, sm_r) != (KAT0_PK_SHA256, KAT0_SK_SHA256, KAT0_SM_SHA256):
            fail("repaired opt64->avx2 disagreed with official KAT0 digests")
        r_rep_c = subprocess.run(
            [str(exes["clean_avx2"]), "verify8", str(tmp_p / "repaired_opt64_avx2/sigs8.bin")],
            cwd=tmp_p / "clean_avx2",
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        r_c_rep = subprocess.run(
            [str(exes["repaired_opt64_avx2"]), "verify8", str(tmp_p / "clean_avx2/sigs8.bin")],
            cwd=tmp_p / "repaired_opt64_avx2",
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if r_rep_c != "accepted=8" or r_c_rep != "accepted=8":
            fail(f"repaired opt64->avx2 failed bidirectional cross-verify: {r_rep_c}, {r_c_rep}")
        print(
            f"[3/4] Stale libhash.a witnesses (opt64->avx2{' and avx2->avx512' if has_avx512 else ''}), "
            f"kat_check false-pass, and repaired control: PASS ({time.monotonic() - t_b:.2f}s)"
        )

        check_opt64_plain32_stamp_collision(src_ct, tmp_p)
        print("[4/4] Confirmed opt64 vs plain32 CFLAGS_FINGERPRINT stamp collision and repaired separation: PASS")

    print(f"PASS [{CANDIDATE}] all checks passed in {time.monotonic() - t0:.2f}s")


if __name__ == "__main__":
    main()
