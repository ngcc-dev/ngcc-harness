#!/usr/bin/env python3
"""FAEST-11: Clang compiles AVX2/AArch64 VOLE mask multiplication into secret-dependent branches.

Checks:
  1. Pinned SHA-256 hashes of crt_vole_helpers.inc, vole_commit.inc, and
     Makefile across all 24 Additional_Implementations/{avx2,aarch64}
     directories, plus verification across all 24 directories of the masked
     multiplication at crt_vole_helpers.inc:215, its secret caller
     F_lift_row_xor(..., u_mask[m]) at vole_commit.inc:473, and the Linux
     Makefile defaults CC?=gcc and CXX?=g++.
  2. Local AVX2 DWARF-attributed objdump -d -l branch census on
     Additional_Implementations/avx2/faest_128f/vole_commit.cpp (which
     instantiates all 12 v3 parameter sets) at crt_vole_helpers.inc:215:
       - clang++ (-g -O3 -std=c++23 -march=haswell -maes -mpclmul): emits
         conditional branches (19 bt+jae total: 9 signer-reachable covering
         all 12 AVX2 sets + 10 verifier);
       - g++ (same flags): 0 branches;
       - clang++ with __asm__("" : "+r"(mask)) value barrier: 0 branches.
  3. Local AVX2 Valgrind Memcheck taint witness on
     Additional_Implementations/avx2/faest_128f (marking sk undefined via
     VALGRIND_MAKE_MEM_UNDEFINED):
       - clang++: reports secret-dependent branch contexts inside
         matrix_multiply_row_xor (10 contexts for N_MASK = 10 calls in
         compute_v_gate / F_lift_row_xor);
       - g++: 0 contexts in matrix_multiply_row_xor;
       - clang++ with value barrier (all TUs recompiled): 0 contexts in
         matrix_multiply_row_xor, with byte-identical valid signature;
       - positive control: intentional secret branch fires Memcheck.

Scope note:
  Local compilation, objdump branch census (bt+jae), and Valgrind Memcheck
  taint cover AVX2 only. AArch64 is verified locally by pinned source and
  Makefile byte-identity across all 12 AArch64 directories
  (crt_vole_helpers.inc, vole_commit.inc, Makefile); AArch64 tbz static
  object-code disassembly is from the upstream report
  (faest-sign/faest-arch-opt#1) and is not cross-compiled locally.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
SUBMISSION = HERE / "submission/nist_submission_round3"
AVX2_ROOT = SUBMISSION / "Additional_Implementations/avx2"
AARCH64_ROOT = SUBMISSION / "Additional_Implementations/aarch64"
AVX2_128F = AVX2_ROOT / "faest_128f"
CANDIDATE = "FAEST-11"
JOBS = min(24, os.cpu_count() or 8)
TIMEOUT = 180

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

HOST_FLAGS = {
    "avx", "avx2", "bmi1", "bmi2", "fma", "movbe", "abm", "popcnt",
    "f16c", "rdrand", "fsgsbase", "aes", "pclmulqdq",
}

PINNED_SHA256 = {
    "Additional_Implementations/avx2/*/crt_vole_helpers.inc":
        "d7430b8e7bdc7639ce31525c0fd98571f9287466244d83b832f3ea20a1f67c1a",
    "Additional_Implementations/avx2/*/vole_commit.inc":
        "4a235998387c21a32a3a6b306faf128c5a68794cc0aaa2be0dd125d52610e12a",
    "Additional_Implementations/avx2/*/Makefile":
        "5dfa36b6a2b79de3e9723dce6ab4732839ff3d24bd510bce65ce6ed9371f05eb",
    "Additional_Implementations/aarch64/*/crt_vole_helpers.inc":
        "d7430b8e7bdc7639ce31525c0fd98571f9287466244d83b832f3ea20a1f67c1a",
    "Additional_Implementations/aarch64/*/vole_commit.inc":
        "4a235998387c21a32a3a6b306faf128c5a68794cc0aaa2be0dd125d52610e12a",
    "Additional_Implementations/aarch64/*/Makefile":
        "5dfa36b6a2b79de3e9723dce6ab4732839ff3d24bd510bce65ce6ed9371f05eb",
}

MASK_LINE_OLD = (
    "const uint8_t mask = ((row_words[word_idx] >> (j & 0x3f)) & 1) * 0xff;"
)
MASK_LINE_BARRIER = (
    "uint8_t mask = ((row_words[word_idx] >> (j & 0x3f)) & 1) * 0xff;\n"
    '        __asm__("" : "+r"(mask));'
)

OPENSSL_PROBE_C = """\
#include <openssl/evp.h>
int main(void) { return EVP_aes_128_ecb() == NULL; }
"""

CXX23_PROBE = """\
#include <expected>
#include <span>
int main() { [[assume(true)]]; std::expected<int, int> x = 0; return *x; }
"""

VG_DRIVER_C = r"""
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "api.h"

static uint64_t rng_state = UINT64_C(0xFAE5701100000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

static volatile int pos_sink_odd = 0;
static volatile int pos_sink_even = 0;

__attribute__((noinline)) static int positive_control_branch(uint8_t secret_byte) {
  if (secret_byte & 1) {
    pos_sink_odd = 11;
    return 11;
  } else {
    pos_sink_even = 22;
    return 22;
  }
}

int main(int argc, char** argv) {
  unsigned char pk[CRYPTO_PUBLICKEYBYTES];
  unsigned char sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pk, sk) != 0) return 2;

  if (argc > 1 && strcmp(argv[1], "--pos") == 0) {
    uint8_t sb = sk[16];
    VALGRIND_MAKE_MEM_UNDEFINED(&sb, 1);
    int r = positive_control_branch(sb);
    VALGRIND_MAKE_MEM_DEFINED(&r, sizeof(r));
    printf("pos_rc=%d\n", r);
    return 0;
  }

  const unsigned char msg[] = "FAEST-11 valgrind memcheck taint witness";
  unsigned char sm[sizeof(msg) + CRYPTO_BYTES];
  unsigned long long smlen = 0;

  VALGRIND_MAKE_MEM_UNDEFINED(sk, sizeof(sk));
  int sign_rc = crypto_sign(sm, &smlen, msg, sizeof(msg) - 1, sk);
  VALGRIND_MAKE_MEM_DEFINED(sm, sizeof(sm));
  VALGRIND_MAKE_MEM_DEFINED(&smlen, sizeof(smlen));
  VALGRIND_MAKE_MEM_DEFINED(&sign_rc, sizeof(sign_rc));

  unsigned char mout[sizeof(msg) + CRYPTO_BYTES];
  unsigned long long mlen = 0;
  int open_rc = crypto_sign_open(mout, &mlen, sm, smlen, pk);

  unsigned char digest[32];
  EVP_Digest(sm, smlen, digest, NULL, EVP_sha256(), NULL);
  printf("sig_sha256=");
  for (int i = 0; i < 32; i++) printf("%02x", digest[i]);
  printf("\n");
  printf("sign_rc=%d\nopen_rc=%d\n", sign_rc, open_rc);
  return (sign_rc == 0 && open_rc == 0) ? 0 : 3;
}
"""


class Skip(Exception):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True, **kwargs)


def parse_kv(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def host_flags() -> set[str]:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("flags"):
                return set(line.split(":", 1)[1].split())
    except OSError:
        pass
    return set()


def check_sources() -> tuple[dict[str, bool], dict[str, str]]:
    checks: dict[str, bool] = {}
    hashes: dict[str, str] = {}

    pinned_ok = True
    for pattern, expected in PINNED_SHA256.items():
        prefix, rel = pattern.split("/*/")
        seen = set()
        for s in SETS:
            h_val = sha256(SUBMISSION / prefix / s / rel)
            seen.add(h_val)
            if h_val != expected:
                pinned_ok = False
        hashes[pattern] = next(iter(seen)) if len(seen) == 1 else "MISMATCH"
    checks["pinned_sources_and_makefiles_across_24_dirs"] = pinned_ok

    all_24_ok = True
    for root in (AVX2_ROOT, AARCH64_ROOT):
        for s in SETS:
            helpers = (root / s / "crt_vole_helpers.inc").read_text()
            vc_inc = (root / s / "vole_commit.inc").read_text()
            mk = (root / s / "Makefile").read_text()
            if not (
                MASK_LINE_OLD in helpers
                and "F_lift_row_xor<P>(&transposed_xored_hs[m * PADDED_N_MULT_BYTES], u_mask[m]);" in vc_inc
                and "CC?=gcc" in mk
                and "CXX?=g++" in mk
            ):
                all_24_ok = False
    checks["source_all_24_dirs_masked_mul_secret_caller_and_gcc_gxx_defaults"] = all_24_ok
    return checks, hashes


def find_working_clang(tmp: Path, gxx: str) -> tuple[str, str, list[str], str]:
    candidates: list[str] = []
    for p in (shutil.which("clang++"), "/usr/bin/clang++", *sorted(glob.glob("/usr/bin/clang++-*"), reverse=True)):
        if p and Path(p).is_file() and os.access(p, os.X_OK) and p not in candidates:
            candidates.append(p)
    if not candidates:
        raise Skip("clang++ is required")

    gcc_dirs: list[str] = []
    libgcc = run([gxx, "-print-libgcc-file-name"], timeout=30)
    if libgcc.returncode == 0 and libgcc.stdout.strip():
        parent = str(Path(libgcc.stdout.strip()).parent)
        if Path(parent).is_dir():
            gcc_dirs.append(parent)
    for d in sorted(glob.glob("/usr/lib/gcc/*/*"), reverse=True):
        if Path(d).is_dir() and d not in gcc_dirs:
            gcc_dirs.append(d)

    probe_cpp = tmp / "clang_probe.cpp"
    probe_exe = tmp / "clang_probe"
    probe_cpp.write_text(CXX23_PROBE)

    extra_options: list[list[str]] = [[]] + [[f"--gcc-install-dir={d}"] for d in gcc_dirs]
    for cxx in candidates:
        ver_res = run([cxx, "--version"], timeout=30)
        ver_line = ver_res.stdout.splitlines()[0] if ver_res.stdout else ""
        for extra in extra_options:
            cmd = [cxx, *extra, "-std=c++23", "-O2", "-march=haswell", "-maes", "-mpclmul",
                   str(probe_cpp), "-o", str(probe_exe)]
            res = run(cmd, timeout=60)
            if res.returncode == 0:
                # Pair with matching clang C compiler in same directory if available
                cc_path = Path(cxx).with_name(Path(cxx).name.replace("clang++", "clang"))
                cc = str(cc_path) if cc_path.is_file() and os.access(cc_path, os.X_OK) else cxx
                return cxx, cc, extra, ver_line

    raise Skip("no host x86-64 clang++ supporting C++23 and -march=haswell found")


def make_barrier_copy(dst: Path) -> Path:
    shutil.copytree(AVX2_128F, dst)
    h = dst / "crt_vole_helpers.inc"
    txt = h.read_text()
    if MASK_LINE_OLD not in txt:
        raise RuntimeError("expected crt_vole_helpers.inc mask line missing")
    h.write_text(txt.replace(MASK_LINE_OLD, MASK_LINE_BARRIER, 1))
    return dst


def census_obj_branches(objdump: str, obj: Path) -> dict[str, object]:
    od = run([objdump, "-d", "-l", "-C", str(obj)], timeout=TIMEOUT)
    if od.returncode != 0:
        raise RuntimeError(f"objdump failed on {obj}: {od.stderr}")

    cur_fn = ""
    cur_loc = ""
    prev_op = ""
    total = 0
    bt_jae = 0
    signer = 0
    verifier = 0
    samples: list[str] = []

    for ln in od.stdout.splitlines():
        if ln.endswith(">:") and not ln.startswith(" "):
            cur_fn = ln
            cur_loc = ""
            prev_op = ""
        elif re.match(r"^[^\s].*:\d+(\s+\(discriminator \d+\))?$", ln):
            cur_loc = ln.strip()
        elif re.match(r"^\s+[0-9a-f]+:\s+", ln):
            parts = ln.split("\t")
            insn = parts[2].strip() if len(parts) >= 3 else ln.strip()
            op = insn.split()[0] if insn else ""
            if cur_loc.endswith("crt_vole_helpers.inc:215") or "crt_vole_helpers.inc:215 " in cur_loc:
                if op.startswith("j") and op != "jmp":
                    total += 1
                    if prev_op.startswith("bt") and op == "jae":
                        bt_jae += 1
                    is_signer = (
                        "compute_v_gate" in cur_fn
                        or "matrix_multiply_row_xor<(faest::secpar)128, 128ul, 312ul>" in cur_fn
                    )
                    if is_signer:
                        signer += 1
                    else:
                        verifier += 1
                    if len(samples) < 6:
                        fn_short = cur_fn.split("<", 1)[1][:90] if "<" in cur_fn else cur_fn[:90]
                        samples.append(f"{fn_short} :: {prev_op} -> {op}")
            prev_op = op

    return {
        "total_cond_branches": total,
        "bt_jae_pairs": bt_jae,
        "signer_reachable_branches": signer,
        "verifier_branches": verifier,
        "samples": samples,
    }


def run_valgrind_check(valgrind: str, exe: Path, args: list[str]) -> dict[str, object]:
    vg = run([valgrind, "--tool=memcheck", "--track-origins=no", "--error-limit=no", str(exe), *args],
             timeout=TIMEOUT)
    if vg.returncode != 0:
        raise RuntimeError(f"valgrind run failed ({exe.name} {args}): {vg.stderr[-1000:]}")
    kv = parse_kv(vg.stdout)
    blocks = vg.stderr.split("Conditional jump or move depends on uninitialised value(s)")
    mm_blocks = [
        b for b in blocks[1:]
        if "matrix_multiply_row_xor" in b or "crt_vole_helpers.inc" in b
    ]
    pos_blocks = [b for b in blocks[1:] if "positive_control_branch" in b]
    return {
        "stdout": kv,
        "total_cond_contexts": len(blocks) - 1,
        "matrix_multiply_row_xor_contexts": len(mm_blocks),
        "positive_control_contexts": len(pos_blocks),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Verifies pinned SHA-256 hashes of crt_vole_helpers.inc, "
            "vole_commit.inc, and Makefile (including CC?=gcc and CXX?=g++) "
            "across all 24 Additional_Implementations/{avx2,aarch64} "
            "directories. Local compilation, objdump branch census, and "
            "Valgrind Memcheck taint cover AVX2 only: on AVX2 vole_commit.cpp "
            "(all 12 parameter sets) at crt_vole_helpers.inc:215, clang++ "
            "emits 19 bt+jae branches (9 signer-reachable covering all 12 sets "
            "+ 10 verifier), g++ emits 0, and clang++ with an __asm__ value "
            "barrier emits 0; on AVX2 faest_128f under Valgrind Memcheck, "
            "clang++ triggers 10 secret-dependent branch contexts in "
            "matrix_multiply_row_xor, g++ triggers 0, value-barrier clang++ "
            "(all TUs recompiled) triggers 0 with byte-identical signature, and "
            "a positive control fires. AArch64 is verified locally by pinned "
            "source/Makefile byte-identity across all 12 AArch64 directories; "
            "AArch64 tbz static object-code disassembly is from the upstream "
            "report (faest-sign/faest-arch-opt#1) and is not cross-compiled "
            "or disassembled locally."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        gcc = shutil.which("gcc")
        gxx = shutil.which("g++")
        objdump = shutil.which("objdump")
        valgrind = shutil.which("valgrind")
        if not all((gcc, gxx, objdump, valgrind)):
            raise Skip("gcc, g++, objdump, and valgrind are required")
        assert gcc and gxx and objdump and valgrind
        if not Path("/usr/include/valgrind/memcheck.h").exists():
            raise Skip("/usr/include/valgrind/memcheck.h is required")
        missing_flags = sorted(HOST_FLAGS - host_flags())
        if missing_flags:
            raise Skip("host CPU lacks " + " ".join(missing_flags))

        s_checks, hashes = check_sources()
        checks = result["checks"]
        measurements = result["measurements"]
        assert isinstance(checks, dict) and isinstance(measurements, dict)
        checks.update(s_checks)
        result["source_sha256"] = hashes

        with tempfile.TemporaryDirectory(prefix="faest_11_") as td:
            tmp = Path(td)
            (tmp / "op.c").write_text(OPENSSL_PROBE_C)
            if run([gcc, str(tmp / "op.c"), "-o", str(tmp / "op"), "-lcrypto"]).returncode != 0:
                raise Skip("OpenSSL headers or libcrypto unavailable")
            (tmp / "gxx_p.cpp").write_text(CXX23_PROBE)
            if run([gxx, "-std=c++23", "-c", str(tmp / "gxx_p.cpp"),
                    "-o", str(tmp / "gxx_p.o")]).returncode != 0:
                raise Skip("g++ does not support -std=c++23")

            clangxx, clangc, clang_extra, clang_ver = find_working_clang(tmp, gxx)
            gxx_ver_res = run([gxx, "--version"], timeout=30)
            measurements["clang_version"] = clang_ver
            measurements["gxx_version"] = (
                gxx_ver_res.stdout.splitlines()[0] if gxx_ver_res.stdout else ""
            )

            barrier_src = make_barrier_copy(tmp / "avx2_barrier_src")
            drv_c = tmp / "vg_driver.c"
            drv_c.write_text(VG_DRIVER_C)

            common_opt = ["-g", "-O3", "-march=haswell", "-maes", "-mpclmul", "-DNDEBUG", "-DHAVE_OPENSSL"]

            # 1. Branch-census compilations of vole_commit.cpp (covers all 12 v3 sets)
            vc_objs = {
                "clang": tmp / "vc_clang.o",
                "gxx": tmp / "vc_gxx.o",
                "clang_barrier": tmp / "vc_clang_barrier.o",
            }
            vc_cmds = {
                "clang": [
                    clangxx, *clang_extra, *common_opt, "-std=c++23",
                    f"-I{AVX2_128F}", f"-I{AVX2_128F / 'sha3'}",
                    "-c", str(AVX2_128F / "vole_commit.cpp"), "-o", str(vc_objs["clang"]),
                ],
                "gxx": [
                    gxx, *common_opt, "-std=c++23",
                    f"-I{AVX2_128F}", f"-I{AVX2_128F / 'sha3'}",
                    "-c", str(AVX2_128F / "vole_commit.cpp"), "-o", str(vc_objs["gxx"]),
                ],
                "clang_barrier": [
                    clangxx, *clang_extra, *common_opt, "-std=c++23",
                    f"-I{barrier_src}", f"-I{barrier_src / 'sha3'}",
                    "-c", str(barrier_src / "vole_commit.cpp"), "-o", str(vc_objs["clang_barrier"]),
                ],
            }

            # 2. Full faest_128f Valgrind binaries (all TUs compiled cleanly for each variant)
            cxx_names = (
                "api.cpp", "aes.cpp", "crt_constants_128f.cpp",
                "polynomials_constants.cpp", "vector_com.cpp",
            )
            vg_variants = [
                ("clang", clangxx, clangc, clang_extra, AVX2_128F),
                ("gxx", gxx, gcc, [], AVX2_128F),
                ("clang_barrier", clangxx, clangc, clang_extra, barrier_src),
            ]
            vg_compile_cmds: list[list[str]] = []
            link_specs: list[tuple[str, str, list[str], list[Path], Path]] = []
            for vname, cxx, cc, extra, sdir in vg_variants:
                odir = tmp / f"vg_{vname}"
                odir.mkdir(parents=True, exist_ok=True)
                inc = [f"-I{sdir}", f"-I{sdir / 'sha3'}"]
                objs: list[Path] = []
                for fn in cxx_names:
                    s = sdir / fn
                    o = odir / f"cxx_{s.stem}.o"
                    vg_compile_cmds.append([cxx, *extra, *common_opt, "-std=c++23", *inc, "-c", str(s), "-o", str(o)])
                    objs.append(o)
                for s in [sdir / "randomness_randombytes.c", drv_c, *sorted((sdir / "sha3").glob("*.c"))]:
                    o = odir / f"c_{s.stem}.o"
                    vg_compile_cmds.append([cc, *common_opt, "-std=gnu2x", *inc, "-c", str(s), "-o", str(o)])
                    objs.append(o)
                for s in sorted((sdir / "sha3").glob("*.s")):
                    o = odir / f"s_{s.stem}.o"
                    vg_compile_cmds.append([cc, "-c", str(s), "-o", str(o)])
                    objs.append(o)
                link_specs.append((vname, cxx, extra, objs, odir / f"vg_{vname}"))

            def run_cmd(cmd: list[str]) -> None:
                res = run(cmd, timeout=TIMEOUT)
                if res.returncode != 0:
                    raise RuntimeError(f"build failed: {' '.join(cmd[-4:])}\n{res.stderr[-1500:]}")

            def compile_and_census(k: str) -> dict[str, object]:
                run_cmd(vc_cmds[k])
                return census_obj_branches(objdump, vc_objs[k])

            with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
                # Start slow vole_commit.cpp compiles + objdump censuses immediately,
                # overlapping them with the fast faest_128f Valgrind builds and runs.
                f_census = {k: pool.submit(compile_and_census, k) for k in vc_cmds}
                vg_futs = [pool.submit(run_cmd, c) for c in vg_compile_cmds]
                for fut in vg_futs:
                    fut.result()

                link_futs = [
                    pool.submit(run_cmd, [cxx, *extra, *[str(o) for o in objs], "-o", str(exe), "-lcrypto"])
                    for _, cxx, extra, objs, exe in link_specs
                ]
                for fut in link_futs:
                    fut.result()

                exes = {vname: exe for vname, _, _, _, exe in link_specs}
                f_vg = {
                    "clang": pool.submit(run_valgrind_check, valgrind, exes["clang"], []),
                    "gxx": pool.submit(run_valgrind_check, valgrind, exes["gxx"], []),
                    "clang_barrier": pool.submit(run_valgrind_check, valgrind, exes["clang_barrier"], []),
                    "positive_control": pool.submit(run_valgrind_check, valgrind, exes["clang"], ["--pos"]),
                }
                vg_res = {k: fut.result() for k, fut in f_vg.items()}
                census = {k: fut.result() for k, fut in f_census.items()}

        checks["avx2_branch_census_clang_emits_secret_branches_all_12_sets"] = (
            int(census["clang"]["signer_reachable_branches"]) >= 9
            and int(census["clang"]["total_cond_branches"]) >= 19
            and int(census["clang"]["bt_jae_pairs"]) >= 19
        )
        checks["avx2_branch_census_gxx_control_has_zero_branches"] = (
            int(census["gxx"]["total_cond_branches"]) == 0
        )
        checks["avx2_branch_census_clang_barrier_control_has_zero_branches"] = (
            int(census["clang_barrier"]["total_cond_branches"]) == 0
        )

        vg_clang_out = vg_res["clang"]["stdout"]
        vg_gxx_out = vg_res["gxx"]["stdout"]
        vg_fix_out = vg_res["clang_barrier"]["stdout"]
        assert isinstance(vg_clang_out, dict) and isinstance(vg_gxx_out, dict) and isinstance(vg_fix_out, dict)

        checks["avx2_valgrind_clang_detects_secret_branch_in_matrix_multiply_row_xor"] = (
            vg_clang_out.get("sign_rc") == "0"
            and vg_clang_out.get("open_rc") == "0"
            and int(vg_res["clang"]["matrix_multiply_row_xor_contexts"]) >= 1
        )
        checks["avx2_valgrind_gxx_control_has_zero_matrix_multiply_row_xor_contexts"] = (
            vg_gxx_out.get("sign_rc") == "0"
            and vg_gxx_out.get("open_rc") == "0"
            and int(vg_res["gxx"]["matrix_multiply_row_xor_contexts"]) == 0
        )
        checks["avx2_valgrind_clang_barrier_control_has_zero_contexts_and_matches_sig"] = (
            vg_fix_out.get("sign_rc") == "0"
            and vg_fix_out.get("open_rc") == "0"
            and vg_fix_out.get("sig_sha256") == vg_clang_out.get("sig_sha256")
            and int(vg_res["clang_barrier"]["matrix_multiply_row_xor_contexts"]) == 0
        )
        checks["avx2_valgrind_positive_control_fires"] = (
            int(vg_res["positive_control"]["positive_control_contexts"]) >= 1
        )

        measurements["scope"] = {
            "local_binary_witness_arch": "avx2",
            "local_source_and_makefile_pin_arches": ["avx2", "aarch64"],
            "aarch64_tbz_object_census_source": (
                "upstream faest-sign/faest-arch-opt#1 (not cross-compiled/disassembled locally)"
            ),
        }
        measurements["avx2_branch_census"] = census
        measurements["avx2_valgrind"] = vg_res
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
        args.output.write_text(text + "\n")
    return {"PASS": 0, "FAIL": 1, "SKIP": 77}[str(result["status"])]


if __name__ == "__main__":
    raise SystemExit(main())
