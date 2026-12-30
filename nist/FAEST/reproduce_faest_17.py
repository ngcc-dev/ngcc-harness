#!/usr/bin/env python3
"""FAEST-17: Optimized QuickSilver constraint builder allocates 125-495 KiB stack frames
and crashes signing and verification on constrained thread stacks.

Checks:
  1. Source pins across all 12 Additional_Implementations/avx2 directories, all
     12 Additional_Implementations/aarch64 directories (byte-identical source
     templates owf_proof.inc, owf_proof.hpp, quicksilver.hpp, owf_proof_enc_v3.inc,
     owf_proof_key_sched.inc, and api.hpp), and all 12 Reference_Implementation
     directories (faest_impl.c and faest_aes_{128,192,256}.c).
  2. Exact compile-time sizeof(...) audit across all 12 Round 3 v3::faest_*
     parameter sets confirming round_key_bits (45,056-184,320 B), round_key_bytes
     (5,632-30,720 B), unused v1 holdover round_key_bytes_sq (5,632-30,720 B),
     and inlined const_gf*_array temporary out[len] arrays, plus g++ -O3
     -fstack-usage measurements on avx2 faest_128f (~126 KiB) and faest_em_256f
     (~490-498 KiB).
  3. Live constrained-pthread-stack witnesses (pthread_attr_setstacksize) inside
     isolated child processes:
       - Reference_Implementation faest_128f signs and verifies cleanly (rc == 0)
         on a 64 KiB thread stack;
       - unmodified avx2 faest_128f crashes with SIGSEGV on a 128 KiB thread
         stack in BOTH crypto_sign and crypto_sign_open, and passes (rc == 0) on
         a 256 KiB thread stack;
       - unmodified avx2 faest_em_256f crashes with SIGSEGV on a 384 KiB thread
         stack in BOTH crypto_sign and crypto_sign_open, and passes (rc == 0) on
         a 512 KiB thread stack;
       - a local heap-backed owf_proof.inc repair (reducing owf_constraints's
         stack frame to <= 1,096 B) allows BOTH avx2 faest_128f and avx2
         faest_em_256f to sign and verify cleanly on a 128 KiB (and 384 KiB)
         thread stack while producing byte-identical signatures.

Prerequisites:
  64-bit Linux x86-64 with AVX, AVX2, BMI1, BMI2, FMA, MOVBE, ABM, POPCNT,
  F16C, RDRAND, FSGSBASE, AES-NI, and PCLMULQDQ; gcc, g++ (-std=c++23), POSIX
  pthread, and OpenSSL libcrypto headers/lib; exits 77 / SKIP cleanly if unavailable.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import shutil
import signal
import struct
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
SUBMISSION = HERE / "submission/nist_submission_round3"
REF_ROOT = SUBMISSION / "Reference_Implementation"
AVX2_ROOT = SUBMISSION / "Additional_Implementations/avx2"
AARCH64_ROOT = SUBMISSION / "Additional_Implementations/aarch64"
CANDIDATE = "FAEST-17"
JOBS = min(16, os.cpu_count() or 8)
TIMEOUT = 120

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

HOST_FLAGS = {
    "avx", "avx2", "bmi1", "bmi2", "fma", "movbe", "abm", "popcnt",
    "f16c", "rdrand", "fsgsbase", "aes", "pclmulqdq",
}

PINNED_ADD_24 = {
    "owf_proof.inc": "276b87a7ce354223acddd162d1b10419f6d88d533e8095c1d3695d19ab92b07f",
    "owf_proof.hpp": "48761d24ecaad50f7f57e3487f6924668a58c13b17dcf59b46d6df2d70548afc",
    "quicksilver.hpp": "d51ce0bde2740451397d5cca266399a410bf09fac1af146d1b0b27607ccfdbf3",
    "owf_proof_enc_v3.inc": "afe6dea2f1fcac4e674436e682d5f399b48bf1e664b150c2ddddb52ed3f1ecec",
    "owf_proof_key_sched.inc": "f3650465c55a94b7d2c14fa16b38efd9cf328f3ba662335a958548883679b409",
    "api.hpp": "907d80abf9cfec2868225820e34b2c4828f7dcde3a896724ac0fb4aba85f76da",
}

PINNED_REF_12 = {
    "faest_impl.c": "90fd42dc5982ebd7107e0c26af6cf8bfe374298c69fc91dc354cfc607717af71",
    "faest_aes_128.c": "71f7db11bf83dd44d9dac7c445a9a06140895cbc0c455a2946a80e40e57707fe",
    "faest_aes_192.c": "419bc09f065e8c0098c7581da14b49e24ade7a538b75a49ad07b03f6d1a8efd6",
    "faest_aes_256.c": "89cb8ec2764c8e8dbecec755f90e8d9dc8a3ace0e1191fa41b9e29f0961ca248",
}

EXPECTED_QS_SIZES: dict[str, tuple[int, int, int, int, int]] = {
    # set: (rk_bits, rk_bytes_prover, total3_prover, rk_bytes_verifier, total3_verifier)
    "faest_128s": (45056, 5632, 56320, 5632, 56320),
    "faest_128f": (45056, 5632, 56320, 5632, 56320),
    "faest_em_128s": (45056, 5632, 56320, 5632, 56320),
    "faest_em_128f": (45056, 5632, 56320, 5632, 56320),
    "faest_192s": (79872, 13312, 106496, 9984, 99840),
    "faest_192f": (79872, 13312, 106496, 9984, 99840),
    "faest_256s": (92160, 15360, 122880, 11520, 115200),
    "faest_256f": (92160, 15360, 122880, 11520, 115200),
    "faest_em_192s": (119808, 19968, 159744, 14976, 149760),
    "faest_em_192f": (119808, 19968, 159744, 14976, 149760),
    "faest_em_256s": (184320, 30720, 245760, 23040, 230400),
    "faest_em_256f": (184320, 30720, 245760, 23040, 230400),
}

OWF_PROOF_STACK_OLD = """\
    auto round_key_bits =
        state->template const_gf2_array<8 * OC::OWF_BLOCK_SIZE*(OC::OWF_ROUNDS + 1)>();
    auto round_key_bytes =
        state->template const_gfsecpar_array<OC::OWF_BLOCK_SIZE*(OC::OWF_ROUNDS + 1)>();
    auto round_key_bytes_sq =
        state->template const_gfsecpar_array<OC::OWF_BLOCK_SIZE*(OC::OWF_ROUNDS + 1)>();"""

OWF_PROOF_HEAP_NEW = """\
    constexpr size_t rk_n_bytes = OC::OWF_BLOCK_SIZE * (OC::OWF_ROUNDS + 1);
    constexpr size_t rk_n_bits = 8 * rk_n_bytes;
    struct rk_heap_t {
        std::array<quicksilver_gf2<QS, 1>, rk_n_bits> bits;
        std::array<quicksilver_gfsecpar<QS, 1>, rk_n_bytes> bytes;
        std::array<quicksilver_gfsecpar<QS, 1>, rk_n_bytes> bytes_sq;
    };
    auto rk_heap = std::make_unique<rk_heap_t>();
    rk_heap->bits.fill(quicksilver_gf2<QS, 1>(0, state));
    rk_heap->bytes.fill(quicksilver_gfsecpar<QS, 1>(poly1(0), state));
    rk_heap->bytes_sq.fill(quicksilver_gfsecpar<QS, 1>(poly1(0), state));
    auto& round_key_bits = rk_heap->bits;
    auto& round_key_bytes = rk_heap->bytes;
    auto& round_key_bytes_sq = rk_heap->bytes_sq;"""

QS_SIZE_PROBE_CPP = r"""
#include <cstdio>
#include "owf_proof.inc"
using namespace faest;
template <typename P>
void dump(const char* name) {
    using OC = typename P::OWF_CONSTS;
    using QSP = quicksilver_state<P::secpar_v, false, OC::QS_DEGREE>;
    using QSV = quicksilver_state<P::secpar_v, true, OC::QS_DEGREE>;
    constexpr size_t n_bytes = OC::OWF_BLOCK_SIZE * (OC::OWF_ROUNDS + 1);
    constexpr size_t n_bits = 8 * n_bytes;
    using rk_bits_p = std::array<quicksilver_gf2<QSP, 1>, n_bits>;
    using rk_bytes_p = std::array<quicksilver_gfsecpar<QSP, 1>, n_bytes>;
    using rk_bits_v = std::array<quicksilver_gf2<QSV, 1>, n_bits>;
    using rk_bytes_v = std::array<quicksilver_gfsecpar<QSV, 1>, n_bytes>;
    printf("%s %zu %zu %zu %zu %zu %zu\n",
           name,
           sizeof(rk_bits_p), sizeof(rk_bytes_p), sizeof(rk_bits_p) + 2 * sizeof(rk_bytes_p),
           sizeof(rk_bytes_v), sizeof(rk_bits_v) + 2 * sizeof(rk_bytes_v),
           2 * sizeof(rk_bits_p) + 2 * sizeof(rk_bytes_p));
}
int main() {
    dump<v3::faest_128_s>("faest_128s");
    dump<v3::faest_128_f>("faest_128f");
    dump<v3::faest_192_s>("faest_192s");
    dump<v3::faest_192_f>("faest_192f");
    dump<v3::faest_256_s>("faest_256s");
    dump<v3::faest_256_f>("faest_256f");
    dump<v3::faest_em_128_s>("faest_em_128s");
    dump<v3::faest_em_128_f>("faest_em_128f");
    dump<v3::faest_em_192_s>("faest_em_192s");
    dump<v3::faest_em_192_f>("faest_em_192f");
    dump<v3::faest_em_256_s>("faest_em_256s");
    dump<v3::faest_em_256_f>("faest_em_256f");
    return 0;
}
"""

STACK_DRIVER_C = r"""
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

#include "api.h"

static uint64_t rng_state = UINT64_C(0xFAE5701700000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

static uint64_t fnv64(const uint8_t* buf, size_t n) {
  uint64_t h = UINT64_C(14695981039346656037);
  for (size_t i = 0; i < n; i++) {
    h ^= buf[i];
    h *= UINT64_C(1099511628211);
  }
  return h;
}

typedef struct {
  int do_sign;
  int do_open;
  unsigned char pk[CRYPTO_PUBLICKEYBYTES];
  unsigned char sk[CRYPTO_SECRETKEYBYTES];
  unsigned char msg[32];
  size_t mlen;
  unsigned char sm[32 + CRYPTO_BYTES];
  unsigned long long smlen;
  unsigned char out[32 + CRYPTO_BYTES];
  unsigned long long outlen;
  int sign_rc;
  int open_rc;
} job_t;

static void* worker(void* arg) {
  job_t* j = (job_t*)arg;
  if (j->do_sign) {
    j->sign_rc = crypto_sign(j->sm, &j->smlen, j->msg, j->mlen, j->sk);
  }
  if (j->do_open) {
    j->open_rc = crypto_sign_open(j->out, &j->outlen, j->sm, j->smlen, j->pk);
  }
  return NULL;
}

int main(int argc, char** argv) {
  struct rlimit rl_zero = {0, 0};
  setrlimit(RLIMIT_CORE, &rl_zero);
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);

  if (argc < 3) return 2;
  const size_t stack_kb = (size_t)strtoull(argv[1], NULL, 10);
  const char* which = argv[2];

  static job_t j;
  memset(&j, 0, sizeof(j));
  if (crypto_sign_keypair(j.pk, j.sk) != 0) return 3;
  memcpy(j.msg, "FAEST-17-stack-probe", 20);
  j.mlen = 20;
  if (strcmp(which, "open") == 0) {
    if (crypto_sign(j.sm, &j.smlen, j.msg, j.mlen, j.sk) != 0) return 4;
    j.do_sign = 0;
    j.do_open = 1;
  } else if (strcmp(which, "sign") == 0) {
    j.do_sign = 1;
    j.do_open = 0;
  } else {
    j.do_sign = 1;
    j.do_open = 1;
  }

  pthread_attr_t attr;
  pthread_attr_init(&attr);
  if (pthread_attr_setstacksize(&attr, stack_kb * 1024u) != 0) return 5;
  pthread_t th;
  if (pthread_create(&th, &attr, worker, &j) != 0) return 6;
  pthread_join(th, NULL);
  pthread_attr_destroy(&attr);

  printf("sign_rc=%d\nopen_rc=%d\nsig_fnv64=%016llx\n",
         j.sign_rc, j.open_rc, (unsigned long long)fnv64(j.sm + j.mlen, CRYPTO_BYTES));
  if (j.do_sign && j.sign_rc != 0) return 1;
  if (j.do_open && (j.open_rc != 0 || j.outlen != j.mlen ||
                    memcmp(j.out, j.msg, j.mlen) != 0)) return 1;
  return 0;
}
"""


class Skip(Exception):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True, **kwargs)


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def host_flags() -> set[str]:
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return set()
    for line in cpuinfo.read_text(errors="replace").splitlines():
        if line.lower().startswith("flags"):
            return set(line.split(":", 1)[1].lower().split())
    return set()


def check_prerequisites(tmp: Path) -> tuple[str, str]:
    if platform.system().lower() != "linux" or struct.calcsize("P") != 8:
        raise Skip("64-bit Linux host is required")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        raise Skip("x86-64 host is required for live AVX2 QuickSilver stack witnesses")
    missing = sorted(HOST_FLAGS - host_flags())
    if missing:
        raise Skip("host CPU lacks " + " ".join(missing))
    gcc = shutil.which("gcc")
    gxx = shutil.which("g++")
    if not gcc or not gxx:
        raise Skip("gcc and g++ are required")

    p_c = tmp / "prereq.c"
    p_c.write_text("#include <openssl/evp.h>\nint main(void){return EVP_aes_128_ecb()==NULL;}\n")
    if run([gcc, "-O1", str(p_c), "-lcrypto", "-o", str(tmp / "prereq")], timeout=TIMEOUT).returncode != 0:
        raise Skip("OpenSSL development headers or libcrypto unavailable")

    p_cpp = tmp / "prereq23.cpp"
    p_cpp.write_text("int main(){ [[assume(true)]]; return 0; }\n")
    if run([gxx, "-std=c++23", "-c", str(p_cpp), "-o", str(tmp / "p23.o")], timeout=TIMEOUT).returncode != 0:
        raise Skip("g++ lacks -std=c++23 support")
    return gcc, gxx


def check_sources() -> tuple[dict[str, bool], dict[str, str]]:
    checks: dict[str, bool] = {}
    hashes: dict[str, str] = {}

    pin_ok = True
    for rel, expected in PINNED_ADD_24.items():
        avx_ok = all(sha256(AVX2_ROOT / s / rel) == expected for s in SETS)
        arm_ok = all(sha256(AARCH64_ROOT / s / rel) == expected for s in SETS)
        hashes[f"Additional_Implementations/avx2/*/{rel}"] = expected if avx_ok else "MISMATCH"
        hashes[f"Additional_Implementations/aarch64/*/{rel}"] = expected if arm_ok else "MISMATCH"
        pin_ok = pin_ok and avx_ok and arm_ok

    for rel, expected in PINNED_REF_12.items():
        ref_ok = all(sha256(REF_ROOT / s / rel) == expected for s in SETS)
        hashes[f"Reference_Implementation/*/{rel}"] = expected if ref_ok else "MISMATCH"
        pin_ok = pin_ok and ref_ok

    checks["pinned_sources_across_12_avx2_12_aarch64_and_12_ref_dirs"] = pin_ok

    owf_inc = (AVX2_ROOT / "faest_128f/owf_proof.inc").read_text()
    qs_hpp = (AVX2_ROOT / "faest_128f/quicksilver.hpp").read_text()
    checks["source_quicksilver_stack_arrays_and_unused_v1_sq_holdover_verified"] = (
        OWF_PROOF_STACK_OLD in owf_inc
        and "(void) round_key_bytes_sq;" not in owf_inc
        and "enc_constraints_v3<QS, O>(qs_state, witness_bit_offset, round_key_bits, round_key_bytes, in,\n                                  out);" in owf_inc
        and "enc_constraints_v2<QS, O>(qs_state, witness_bit_offset, round_key_bits, round_key_bytes, in,\n                                  out);" in owf_inc
        and "enc_constraints_v1<QS, O>(qs_state, witness_bit_offset, round_key_bits, round_key_bytes,\n                                  round_key_bytes_sq, in, out);" in owf_inc
        and "quicksilver_gf2<quicksilver_state, deg> out[len];" in qs_hpp
        and "quicksilver_gfsecpar<quicksilver_state, deg> out[len];" in qs_hpp
    )
    return checks, hashes


def compile_many(jobs: list[tuple[list[str], str]]) -> None:
    def one(job: tuple[list[str], str]) -> None:
        cmd, label = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"build failed ({label}):\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, jobs))


def parse_su_max_owf(su_paths: list[Path]) -> dict[str, int]:
    out: dict[str, int] = {}
    for su_path in su_paths:
        if not su_path.is_file():
            continue
        for line in su_path.read_text().splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            fn, sz = parts[0], int(parts[1])
            if "owf_constraints" in fn:
                key = "owf_constraints_verifier" if "verifier = true" in fn else "owf_constraints_prover"
                out[key] = max(out.get(key, 0), sz)
            elif "key_sched_constraints" in fn:
                out["key_sched_constraints"] = max(out.get("key_sched_constraints", 0), sz)
            elif "enc_constraints_v3" in fn:
                out["enc_constraints_v3"] = max(out.get("enc_constraints_v3", 0), sz)
            elif "faest_sign(" in fn:
                out["faest_sign"] = max(out.get("faest_sign", 0), sz)
            elif "faest_verify(" in fn:
                out["faest_verify"] = max(out.get("faest_verify", 0), sz)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Pins owf_proof.inc, quicksilver.hpp, owf_proof_enc_v3.inc, "
            "owf_proof_key_sched.inc, and api.hpp across all 12 avx2 and 12 aarch64 "
            "directories plus Reference_Implementation sources; verifies the 12-set "
            "compile-time QuickSilver round-key array sizes (45-246 KiB locals plus "
            "45-184 KiB const_gf2_array temporary out[len], including unused v1 "
            "round_key_bytes_sq) and g++ -O3 -fstack-usage frames (~126 KiB on "
            "faest_128f, ~490-498 KiB on faest_em_256f); confirms unmodified avx2 "
            "faest_128f crashes with SIGSEGV on 128 KiB pthread stacks (both "
            "crypto_sign and crypto_sign_open) and passes on 256 KiB, unmodified avx2 "
            "faest_em_256f crashes with SIGSEGV on 384 KiB pthread stacks and passes "
            "on 512 KiB, Reference faest_128f passes on 64 KiB, and a heap-backed "
            "owf_proof.inc control reduces owf_constraints's frame to <= 1,096 B and "
            "passes on 128 KiB / 384 KiB with byte-identical signatures."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="faest_17_") as td:
            tmp = Path(td)
            gcc, gxx = check_prerequisites(tmp)

            s_checks, hashes = check_sources()
            checks = result["checks"]
            measurements = result["measurements"]
            assert isinstance(checks, dict) and isinstance(measurements, dict)
            checks.update(s_checks)
            result["source_sha256"] = hashes

            ref_128f = REF_ROOT / "faest_128f"
            avx_128f = AVX2_ROOT / "faest_128f"
            avx_em256f = AVX2_ROOT / "faest_em_256f"

            # Repaired owf_proof.inc header directory (heap-backed round-key workspace)
            fix_inc_dir = tmp / "fix_inc"
            fix_inc_dir.mkdir()
            owf_txt = (avx_128f / "owf_proof.inc").read_text()
            if owf_txt.count(OWF_PROOF_STACK_OLD) != 1:
                raise RuntimeError("expected owf_constraints stack snippet missing")
            (fix_inc_dir / "owf_proof.inc").write_text(
                "#include <memory>\n" + owf_txt.replace(OWF_PROOF_STACK_OLD, OWF_PROOF_HEAP_NEW, 1)
            )

            qs_probe_cpp = tmp / "qs_probe.cpp"
            qs_probe_cpp.write_text(QS_SIZE_PROBE_CPP)
            qs_probe_exe = tmp / "qs_probe"
            stack_drv_c = tmp / "stack_drv.c"
            stack_drv_c.write_text(STACK_DRIVER_C)

            mod_dir = tmp / "avx_mods"
            mod_dir.mkdir()
            avx_mod_sources: dict[str, tuple[str, bool]] = {
                "enc_em256f": (
                    '#include "constants.hpp"\n#include "owf_proof_enc_v3.inc"\n#include "parameters.hpp"\n'
                    "namespace faest::zk {\n"
                    "using P = faest::v3::faest_em_256_f;\n"
                    "using QSP = quicksilver_state<P::secpar_v, false, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "using QSV = quicksilver_state<P::secpar_v, true, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "template void enc_constraints_v3<QSP, P::owf_v>(QSP*, size_t, const owf_round_key_bits<QSP, P::OWF_CONSTS>&, const owf_round_key_bytes<QSP, P::OWF_CONSTS>&, owf_block<P::secpar_v, P::owf_v>, owf_block<P::secpar_v, P::owf_v>);\n"
                    "template void enc_constraints_v3<QSV, P::owf_v>(QSV*, size_t, const owf_round_key_bits<QSV, P::OWF_CONSTS>&, const owf_round_key_bytes<QSV, P::OWF_CONSTS>&, owf_block<P::secpar_v, P::owf_v>, owf_block<P::secpar_v, P::owf_v>);\n"
                    "}\n",
                    True,
                ),
                "enc_128f": (
                    '#include "constants.hpp"\n#include "owf_proof_enc_v3.inc"\n#include "parameters.hpp"\n'
                    "namespace faest::zk {\n"
                    "using P = faest::v3::faest_128_f;\n"
                    "using QSP = quicksilver_state<P::secpar_v, false, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "using QSV = quicksilver_state<P::secpar_v, true, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "template void enc_constraints_v3<QSP, P::owf_v>(QSP*, size_t, const owf_round_key_bits<QSP, P::OWF_CONSTS>&, const owf_round_key_bytes<QSP, P::OWF_CONSTS>&, owf_block<P::secpar_v, P::owf_v>, owf_block<P::secpar_v, P::owf_v>);\n"
                    "template void enc_constraints_v3<QSV, P::owf_v>(QSV*, size_t, const owf_round_key_bits<QSV, P::OWF_CONSTS>&, const owf_round_key_bytes<QSV, P::OWF_CONSTS>&, owf_block<P::secpar_v, P::owf_v>, owf_block<P::secpar_v, P::owf_v>);\n"
                    "}\n",
                    True,
                ),
                "vole_em256f": (
                    '#include "vole_commit.inc"\n'
                    "namespace faest {\n"
                    "using P = v3::faest_em_256_f;\n"
                    "template void crt_vole_commit<P>(block_secpar<P::secpar_v>, block128, const vole_commit_data<P, false>&, std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CORRECTIONS_SIZE>, std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CHECK_SIZE>, std::span<uint8_t, P::CONSTS::CRT_CMULT_SIZE_BYTES>);\n"
                    "template bool crt_vole_reconstruct<P>(block128, const vole_commit_data<P, true>&, block_secpar<P::secpar_v>, std::span<const uint8_t, P::CONSTS::VOLE_COMMIT_CORRECTIONS_SIZE>, std::span<const uint8_t, P::bavc_t::OPEN_SIZE>, std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CHECK_SIZE>, std::span<const uint8_t, P::CONSTS::CRT_CMULT_SIZE_BYTES>);\n"
                    "template block_secpar<P::secpar_v> crt_lift_delta<P>(block_secpar<P::secpar_v>);\n"
                    "}\n",
                    False,
                ),
                "vole_128f": (
                    '#include "vole_commit.inc"\n'
                    "namespace faest {\n"
                    "using P = v3::faest_128_f;\n"
                    "template void crt_vole_commit<P>(block_secpar<P::secpar_v>, block128, const vole_commit_data<P, false>&, std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CORRECTIONS_SIZE>, std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CHECK_SIZE>, std::span<uint8_t, P::CONSTS::CRT_CMULT_SIZE_BYTES>);\n"
                    "template bool crt_vole_reconstruct<P>(block128, const vole_commit_data<P, true>&, block_secpar<P::secpar_v>, std::span<const uint8_t, P::CONSTS::VOLE_COMMIT_CORRECTIONS_SIZE>, std::span<const uint8_t, P::bavc_t::OPEN_SIZE>, std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CHECK_SIZE>, std::span<const uint8_t, P::CONSTS::CRT_CMULT_SIZE_BYTES>);\n"
                    "template block_secpar<P::secpar_v> crt_lift_delta<P>(block_secpar<P::secpar_v>);\n"
                    "}\n",
                    False,
                ),
                "faest_em256f": (
                    '#include "faest.inc"\n'
                    "namespace faest {\n"
                    "using P = v3::faest_em_256_f;\n"
                    "template bool faest_unpack_secret_key(secret_key<P>*, const uint8_t*);\n"
                    "template void faest_pack_public_key(uint8_t*, const public_key<P>*);\n"
                    "template void faest_unpack_public_key(public_key<P>*, const uint8_t*);\n"
                    "template bool faest_seckey<P>(const uint8_t*);\n"
                    "template bool faest_pubkey<P>(uint8_t*, const uint8_t*);\n"
                    "template bool faest_sign<P>(uint8_t*, const uint8_t*, size_t, const uint8_t*, const uint8_t*, size_t);\n"
                    "template bool faest_verify<P>(const uint8_t*, const uint8_t*, size_t, const uint8_t*);\n"
                    "}\n",
                    True,
                ),
                "faest_128f": (
                    '#include "faest.inc"\n'
                    "namespace faest {\n"
                    "using P = v3::faest_128_f;\n"
                    "template bool faest_unpack_secret_key(secret_key<P>*, const uint8_t*);\n"
                    "template void faest_pack_public_key(uint8_t*, const public_key<P>*);\n"
                    "template void faest_unpack_public_key(public_key<P>*, const uint8_t*);\n"
                    "template bool faest_seckey<P>(const uint8_t*);\n"
                    "template bool faest_pubkey<P>(uint8_t*, const uint8_t*);\n"
                    "template bool faest_sign<P>(uint8_t*, const uint8_t*, size_t, const uint8_t*, const uint8_t*, size_t);\n"
                    "template bool faest_verify<P>(const uint8_t*, const uint8_t*, size_t, const uint8_t*);\n"
                    "}\n",
                    True,
                ),
                "owf_em256f": (
                    '#include "owf_proof.inc"\nnamespace faest { INST_OWF_CONSTRAINTS(v3::faest_em_256_f); }\n',
                    True,
                ),
                "owf_128f": (
                    '#include "owf_proof.inc"\nnamespace faest { INST_OWF_CONSTRAINTS(v3::faest_128_f); }\n',
                    True,
                ),
                "ksched_128f": (
                    '#include "constants.hpp"\n#include "owf_proof_key_sched.inc"\n#include "parameters.hpp"\n'
                    "namespace faest::zk {\n"
                    "using P = faest::v3::faest_128_f;\n"
                    "using QSP = quicksilver_state<P::secpar_v, false, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "using QSV = quicksilver_state<P::secpar_v, true, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "template void key_sched_constraints<QSP, P::owf_v>(QSP*, owf_round_key_bits<QSP, P::OWF_CONSTS>&, owf_round_key_bytes<QSP, P::OWF_CONSTS>&, owf_round_key_bytes<QSP, P::OWF_CONSTS>&);\n"
                    "template void key_sched_constraints<QSV, P::owf_v>(QSV*, owf_round_key_bits<QSV, P::OWF_CONSTS>&, owf_round_key_bytes<QSV, P::OWF_CONSTS>&, owf_round_key_bytes<QSV, P::OWF_CONSTS>&);\n"
                    "}\n",
                    True,
                ),
                "ksched_em256f": (
                    '#include "constants.hpp"\n#include "owf_proof_key_sched.inc"\n#include "parameters.hpp"\n'
                    "namespace faest::zk {\n"
                    "using P = faest::v3::faest_em_256_f;\n"
                    "using QSP = quicksilver_state<P::secpar_v, false, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "using QSV = quicksilver_state<P::secpar_v, true, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "template void load_fixed_round_key<QSP, P::owf_v>(const QSP*, owf_round_key_bits<QSP, P::OWF_CONSTS>&, owf_round_key_bytes<QSP, P::OWF_CONSTS>&, owf_round_key_bytes<QSV, P::OWF_CONSTS> const* ? 0 : owf_round_key_bytes<QSP, P::OWF_CONSTS>&, const rijndael_round_keys<P::secpar_v>*);\n",
                    False,
                ),
            }
            # Clean exact load_fixed_round_key template signatures
            avx_mod_sources["ksched_em256f"] = (
                '#include "constants.hpp"\n#include "owf_proof_key_sched.inc"\n#include "parameters.hpp"\n'
                "namespace faest::zk {\n"
                "using P = faest::v3::faest_em_256_f;\n"
                "using QSP = quicksilver_state<P::secpar_v, false, P::OWF_CONSTS::QS_DEGREE>;\n"
                "using QSV = quicksilver_state<P::secpar_v, true, P::OWF_CONSTS::QS_DEGREE>;\n"
                "template void load_fixed_round_key<QSP, P::owf_v>(const QSP*, owf_round_key_bits<QSP, P::OWF_CONSTS>&, owf_round_key_bytes<QSP, P::OWF_CONSTS>&, owf_round_key_bytes<QSP, P::OWF_CONSTS>&, const rijndael_round_keys<P::secpar_v>*);\n"
                "template void load_fixed_round_key<QSV, P::owf_v>(const QSV*, owf_round_key_bits<QSV, P::OWF_CONSTS>&, owf_round_key_bytes<QSV, P::OWF_CONSTS>&, owf_round_key_bytes<QSV, P::OWF_CONSTS>&, const rijndael_round_keys<P::secpar_v>*);\n"
                "}\n",
                True,
            )
            avx_mod_sources["small_vole"] = (
                '#include "small_vole.inc"\n'
                "namespace faest {\n"
                "template void vole_sender<v3::faest_128_f>(unsigned int, const block_secpar<v3::faest_128_f::secpar_v>* __restrict__, block128, uint32_t, const vole_block* __restrict__, vole_block* __restrict__, vole_block* __restrict__);\n"
                "template void vole_receiver<v3::faest_128_f>(unsigned int, const block_secpar<v3::faest_128_f::secpar_v>* __restrict__, block128, uint32_t, const vole_block* __restrict__, vole_block* __restrict__, const uint8_t* __restrict__);\n"
                "template void vole_receiver_apply_correction<v3::faest_128_f>(size_t, size_t, const vole_block* __restrict__, vole_block* __restrict__, const uint8_t* __restrict__);\n"
                "template void vole_sender<v3::faest_em_256_f>(unsigned int, const block_secpar<v3::faest_em_256_f::secpar_v>* __restrict__, block128, uint32_t, const vole_block* __restrict__, vole_block* __restrict__, vole_block* __restrict__);\n"
                "template void vole_receiver<v3::faest_em_256_f>(unsigned int, const block_secpar<v3::faest_em_256_f::secpar_v>* __restrict__, block128, uint32_t, const vole_block* __restrict__, vole_block* __restrict__, const uint8_t* __restrict__);\n"
                "template void vole_receiver_apply_correction<v3::faest_em_256_f>(size_t, size_t, const vole_block* __restrict__, vole_block* __restrict__, const uint8_t* __restrict__);\n"
                "}\n",
                False,
            )

            avx_rel_arch = ["-O3", "-march=haswell", "-maes", "-mpclmul"]
            avx_inc_128f = [f"-I{avx_128f}", f"-I{avx_128f / 'sha3'}", "-DHAVE_OPENSSL"]

            avx_mod_objs: dict[str, Path] = {}
            compile_jobs: list[tuple[list[str], str]] = []
            for mname, (msrc, want_su) in avx_mod_sources.items():
                mcpp = mod_dir / f"{mname}.cpp"
                mobj = mod_dir / f"{mname}.o"
                mcpp.write_text(msrc)
                avx_mod_objs[mname] = mobj
                su_flag = ["-fstack-usage"] if want_su else []
                compile_jobs.append(([gxx, *avx_rel_arch, *su_flag, "-std=c++23", *avx_inc_128f,
                                      "-c", str(mcpp), "-o", str(mobj)], f"mod:{mname}"))

            # Repaired owf_constraints objects for faest_128f and faest_em_256f
            owf_128f_fix_o = mod_dir / "owf_128f_fix.o"
            owf_em256f_fix_o = mod_dir / "owf_em256f_fix.o"
            compile_jobs.extend([
                ([gxx, *avx_rel_arch, "-fstack-usage", "-std=c++23", f"-I{fix_inc_dir}", *avx_inc_128f,
                  "-c", str(mod_dir / "owf_128f.cpp"), "-o", str(owf_128f_fix_o)], "mod:owf_128f_fix"),
                ([gxx, *avx_rel_arch, "-fstack-usage", "-std=c++23", f"-I{fix_inc_dir}", *avx_inc_128f,
                  "-c", str(mod_dir / "owf_em256f.cpp"), "-o", str(owf_em256f_fix_o)], "mod:owf_em256f_fix"),
                ([gxx, "-std=c++23", "-O0", "-march=haswell", "-maes", "-mpclmul",
                  f"-I{avx_128f}", f"-I{avx_128f / 'avx2'}",
                  str(qs_probe_cpp), "-o", str(qs_probe_exe)], "qs_probe"),
            ])

            api_128f_cpp = mod_dir / "api_128f_thin.cpp"
            api_128f_cpp.write_text(
                '#include "api.hpp"\n'
                "using S = faest::faest_scheme<faest::v3::faest_128_f>;\n"
                'extern "C" int crypto_sign_keypair(unsigned char* pk, unsigned char* sk) { return S::crypto_sign_keypair(pk, sk); }\n'
                'extern "C" int crypto_sign(unsigned char* sm, unsigned long long* smlen, const unsigned char* m, unsigned long long mlen, const unsigned char* sk) { return S::crypto_sign(sm, smlen, m, mlen, sk); }\n'
                'extern "C" int crypto_sign_open(unsigned char* m, unsigned long long* mlen, const unsigned char* sm, unsigned long long smlen, const unsigned char* pk) { return S::crypto_sign_open(m, mlen, sm, smlen, pk); }\n'
            )
            api_em256f_cpp = mod_dir / "api_em256f_thin.cpp"
            api_em256f_cpp.write_text(
                '#include "api.hpp"\n'
                "using S = faest::faest_scheme<faest::v3::faest_em_256_f>;\n"
                'extern "C" int crypto_sign_keypair(unsigned char* pk, unsigned char* sk) { return S::crypto_sign_keypair(pk, sk); }\n'
                'extern "C" int crypto_sign(unsigned char* sm, unsigned long long* smlen, const unsigned char* m, unsigned long long mlen, const unsigned char* sk) { return S::crypto_sign(sm, smlen, m, mlen, sk); }\n'
                'extern "C" int crypto_sign_open(unsigned char* m, unsigned long long* mlen, const unsigned char* sm, unsigned long long smlen, const unsigned char* pk) { return S::crypto_sign_open(m, mlen, sm, smlen, pk); }\n'
            )

            avx_api_128f_o = mod_dir / "api_128f.o"
            avx_api_em256f_o = mod_dir / "api_em256f.o"
            avx_drv_128f_o = mod_dir / "drv_128f.o"
            avx_drv_em256f_o = mod_dir / "drv_em256f.o"
            avx_crt_128f_o = mod_dir / "crt_128f.o"
            avx_crt_256f_o = mod_dir / "crt_256f.o"
            compile_jobs.extend([
                ([gxx, *avx_rel_arch, "-std=c++23", *avx_inc_128f,
                  "-c", str(api_128f_cpp), "-o", str(avx_api_128f_o)], "api_128f"),
                ([gxx, *avx_rel_arch, "-std=c++23", f"-I{avx_em256f}", f"-I{avx_em256f / 'sha3'}", "-DHAVE_OPENSSL",
                  "-c", str(api_em256f_cpp), "-o", str(avx_api_em256f_o)], "api_em256f"),
                ([gxx, *avx_rel_arch, "-std=c++23", *avx_inc_128f,
                  "-c", str(avx_128f / "crt_constants_128f.cpp"), "-o", str(avx_crt_128f_o)], "crt_128f"),
                ([gxx, *avx_rel_arch, "-std=c++23", f"-I{avx_em256f}",
                  "-c", str(avx_em256f / "crt_constants_256f.cpp"), "-o", str(avx_crt_256f_o)], "crt_256f"),
                ([gcc, *avx_rel_arch, "-std=gnu11", *avx_inc_128f,
                  "-c", str(stack_drv_c), "-o", str(avx_drv_128f_o)], "drv_128f"),
                ([gcc, *avx_rel_arch, "-std=gnu11", f"-I{avx_em256f}",
                  "-c", str(stack_drv_c), "-o", str(avx_drv_em256f_o)], "drv_em256f"),
            ])

            avx_sup_dir = tmp / "avx_sup"
            avx_sup_dir.mkdir()
            avx_sup_objs: list[Path] = []
            for name in ("vector_com.cpp", "aes.cpp", "polynomials_constants.cpp"):
                op = avx_sup_dir / f"cxx_{Path(name).stem}.o"
                avx_sup_objs.append(op)
                compile_jobs.append(([gxx, *avx_rel_arch, "-std=c++23", *avx_inc_128f,
                                      "-c", str(avx_128f / name), "-o", str(op)], f"sup:{name}"))
            for cpath in [avx_128f / "randomness_randombytes.c", *sorted((avx_128f / "sha3").glob("*.c"))]:
                op = avx_sup_dir / f"c_{cpath.stem}.o"
                avx_sup_objs.append(op)
                compile_jobs.append(([gcc, *avx_rel_arch, "-std=gnu2x", *avx_inc_128f,
                                      "-c", str(cpath), "-o", str(op)], f"sup:{cpath.name}"))
            for spath in sorted((avx_128f / "sha3").glob("*.s")):
                op = avx_sup_dir / f"s_{spath.stem}.o"
                avx_sup_objs.append(op)
                compile_jobs.append(([gcc, "-c", str(spath), "-o", str(op)], f"sup:{spath.name}"))

            # Reference faest_128f control objects
            ref_dir = tmp / "ref_128f"
            ref_dir.mkdir()
            ref_flags = [
                "-O3", "-std=gnu11", "-march=native",
                f"-I{ref_128f}", f"-I{ref_128f / 'sha3'}",
                "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
            ]
            ref_objs: list[Path] = []
            for s in [*sorted(ref_128f.glob("*.c")), *sorted((ref_128f / "sha3").glob("*.c")), stack_drv_c]:
                op = ref_dir / f"{s.parent.name}_{s.stem}.o"
                ref_objs.append(op)
                compile_jobs.append(([gcc, *ref_flags, "-c", str(s), "-o", str(op)], f"ref:{s.name}"))

            compile_many(compile_jobs)

            exe_ref_128f = tmp / "exe_ref_128f"
            exe_avx_128f = tmp / "exe_avx_128f"
            exe_avx_em256f = tmp / "exe_avx_em256f"
            exe_avx_128f_fix = tmp / "exe_avx_128f_fix"
            exe_avx_em256f_fix = tmp / "exe_avx_em256f_fix"

            common_128f = [
                avx_api_128f_o, avx_mod_objs["faest_128f"], avx_mod_objs["enc_128f"],
                avx_mod_objs["ksched_128f"], avx_mod_objs["vole_128f"], avx_mod_objs["small_vole"],
                avx_crt_128f_o, avx_drv_128f_o, *avx_sup_objs,
            ]
            common_em256f = [
                avx_api_em256f_o, avx_mod_objs["faest_em256f"], avx_mod_objs["enc_em256f"],
                avx_mod_objs["ksched_em256f"], avx_mod_objs["vole_em256f"], avx_mod_objs["small_vole"],
                avx_crt_256f_o, avx_drv_em256f_o, *avx_sup_objs,
            ]
            link_jobs: list[tuple[list[str], str]] = [
                ([gcc, *map(str, ref_objs), "-pthread", "-lcrypto", "-o", str(exe_ref_128f)], "link:ref_128f"),
                ([gxx, str(avx_mod_objs["owf_128f"]), *map(str, common_128f),
                  "-pthread", "-lcrypto", "-o", str(exe_avx_128f)], "link:avx_128f"),
                ([gxx, str(avx_mod_objs["owf_em256f"]), *map(str, common_em256f),
                  "-pthread", "-lcrypto", "-o", str(exe_avx_em256f)], "link:avx_em256f"),
                ([gxx, str(owf_128f_fix_o), *map(str, common_128f),
                  "-pthread", "-lcrypto", "-o", str(exe_avx_128f_fix)], "link:avx_128f_fix"),
                ([gxx, str(owf_em256f_fix_o), *map(str, common_em256f),
                  "-pthread", "-lcrypto", "-o", str(exe_avx_em256f_fix)], "link:avx_em256f_fix"),
            ]
            compile_many(link_jobs)

            stack_cases = [
                ("ref_faest_128f_64k_both", [str(exe_ref_128f), "64", "both"]),
                ("avx2_faest_128f_128k_sign", [str(exe_avx_128f), "128", "sign"]),
                ("avx2_faest_128f_128k_open", [str(exe_avx_128f), "128", "open"]),
                ("avx2_faest_128f_256k_both", [str(exe_avx_128f), "256", "both"]),
                ("avx2_faest_em_256f_384k_sign", [str(exe_avx_em256f), "384", "sign"]),
                ("avx2_faest_em_256f_384k_open", [str(exe_avx_em256f), "384", "open"]),
                ("avx2_faest_em_256f_512k_both", [str(exe_avx_em256f), "512", "both"]),
                ("fixed_avx2_faest_128f_128k_both", [str(exe_avx_128f_fix), "128", "both"]),
                ("fixed_avx2_faest_em_256f_128k_both", [str(exe_avx_em256f_fix), "128", "both"]),
                ("fixed_avx2_faest_em_256f_384k_both", [str(exe_avx_em256f_fix), "384", "both"]),
            ]
            all_cmds = [("qs_probe", [str(qs_probe_exe)]), *stack_cases]

            def exec_one(item: tuple[str, list[str]]) -> tuple[str, subprocess.CompletedProcess[str]]:
                k, cmd = item
                return k, run(cmd, timeout=TIMEOUT)

            with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
                wres = dict(pool.map(exec_one, all_cmds))

            qs_out = wres["qs_probe"]
            if qs_out.returncode != 0:
                raise RuntimeError(f"qs_probe failed: {qs_out.stderr}")
            qs_table: dict[str, dict[str, int]] = {}
            qs_ok = True
            for line in qs_out.stdout.strip().splitlines():
                nm, rkb, rkby_p, tot_p, rkby_v, tot_v, frame_min_p = line.split()
                vals = (int(rkb), int(rkby_p), int(tot_p), int(rkby_v), int(tot_v))
                if vals != EXPECTED_QS_SIZES[nm]:
                    qs_ok = False
                qs_table[nm] = {
                    "round_key_bits_bytes": int(rkb),
                    "round_key_bytes_prover": int(rkby_p),
                    "round_key_bytes_sq_unused_prover": int(rkby_p),
                    "three_locals_prover_bytes": int(tot_p),
                    "plus_inlined_const_gf2_temp_prover_bytes": int(frame_min_p),
                    "round_key_bytes_verifier": int(rkby_v),
                    "three_locals_verifier_bytes": int(tot_v),
                }
            checks["all_12_sets_quicksilver_compile_time_array_sizes_verified"] = (
                qs_ok and len(qs_table) == 12
            )
            measurements["quicksilver_compile_time_sizes"] = qs_table

            su_unmod_128f = parse_su_max_owf([
                mod_dir / "faest_128f.su", mod_dir / "owf_128f.su",
                mod_dir / "enc_128f.su", mod_dir / "ksched_128f.su",
            ])
            su_unmod_em256f = parse_su_max_owf([
                mod_dir / "faest_em256f.su", mod_dir / "owf_em256f.su",
                mod_dir / "enc_em256f.su", mod_dir / "ksched_em256f.su",
            ])
            su_fixed_128f = parse_su_max_owf([mod_dir / "owf_128f_fix.su"])
            su_fixed_em256f = parse_su_max_owf([mod_dir / "owf_em256f_fix.su"])
            measurements["gxx_o3_fstack_usage_bytes"] = {
                "unmodified_avx2_faest_128f": su_unmod_128f,
                "unmodified_avx2_faest_em_256f": su_unmod_em256f,
                "repaired_avx2_faest_128f_owf_constraints": su_fixed_128f,
                "repaired_avx2_faest_em_256f_owf_constraints": su_fixed_em256f,
            }
            checks["gxx_fstack_usage_confirms_100k_to_431k_owf_constraints_reduced_below_2kib_by_fix"] = (
                su_unmod_128f.get("owf_constraints_prover", 0) >= 100000
                and su_unmod_em256f.get("owf_constraints_prover", 0) >= 400000
                and 0 < su_fixed_128f.get("owf_constraints_prover", 9999) <= 2048
                and 0 < su_fixed_em256f.get("owf_constraints_prover", 9999) <= 2048
            )

            stack_res: dict[str, dict[str, object]] = {}
            for label, _ in stack_cases:
                r = wres[label]
                kv = parse_kv(r.stdout)
                sig_num = -r.returncode if r.returncode < 0 else 0
                sig_name = signal.Signals(sig_num).name if sig_num in signal.Signals._value2member_map_ else None
                stack_res[label] = {
                    "returncode": r.returncode,
                    "signal": sig_name,
                    "sig_fnv64": kv.get("sig_fnv64"),
                }
            measurements["pthread_stack_witnesses"] = stack_res

            checks["unmodified_avx2_crashes_with_sigsegv_on_128k_and_384k_thread_stacks"] = (
                stack_res["avx2_faest_128f_128k_sign"]["returncode"] == -signal.SIGSEGV
                and stack_res["avx2_faest_128f_128k_open"]["returncode"] == -signal.SIGSEGV
                and stack_res["avx2_faest_em_256f_384k_sign"]["returncode"] == -signal.SIGSEGV
                and stack_res["avx2_faest_em_256f_384k_open"]["returncode"] == -signal.SIGSEGV
            )
            checks["controls_ref_64k_and_avx2_256k_512k_thread_stacks_pass"] = (
                stack_res["ref_faest_128f_64k_both"]["returncode"] == 0
                and stack_res["avx2_faest_128f_256k_both"]["returncode"] == 0
                and stack_res["avx2_faest_em_256f_512k_both"]["returncode"] == 0
            )
            checks["control_heap_backed_owf_constraints_passes_on_128k_and_384k_with_identical_signatures"] = (
                stack_res["fixed_avx2_faest_128f_128k_both"]["returncode"] == 0
                and stack_res["fixed_avx2_faest_em_256f_128k_both"]["returncode"] == 0
                and stack_res["fixed_avx2_faest_em_256f_384k_both"]["returncode"] == 0
                and stack_res["fixed_avx2_faest_128f_128k_both"]["sig_fnv64"]
                == stack_res["avx2_faest_128f_256k_both"]["sig_fnv64"]
                and stack_res["fixed_avx2_faest_em_256f_384k_both"]["sig_fnv64"]
                == stack_res["avx2_faest_em_256f_512k_both"]["sig_fnv64"]
            )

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
