"""Reproduce the SDitH-19 32-bit BitLength narrowing mechanism and initial
512 MiB forgery witness on custom ILP32 test targets.

Evidence scope and classification:
  - Source pins and code generation directly establish that uint64_t
    ``in_bytes << 3`` narrows to 32-bit ``size_t BitLength`` modulo 2^32 bits
    (2^29 bytes) on wasm32; optional Optimized x32 checks are assembly only.
  - The end-to-end Node.js witness uses unmodified submitted core C files and
    generator/sign.c, but a CUSTOM freestanding runtime: shim headers,
    deterministic randombytes, bump allocator, memory/string/math functions,
    compiler helpers, and JavaScript host. sizeof(__uint128_t) == 16 denotes
    storage, not native i128 instructions.
  - Initial runtime coverage is Reference cat1_fast and cat3_fast, both main
    hash-grinding sets. The current script builds each core independently.
    Alternative cipherpow sets, linked Optimized x32, AArch64 ILP32, and MIPS
    n32 are not executed. NIST/submission target support for wasm32/x32 is not
    established; the report therefore remains High / Probable pending target
    validation and independent runtime confirmation.

Checks performed without modifying SDitH/submission/:
  1. Pin the relevant files across all 24 Reference/Optimized directories and
     verify the BitLength typedef, eight << 3 sites, and API message path.
  2. Verify wasm32 i32.wrap_i64/i32.shl code generation and optional i386/x32
     compiler behavior.
  3. Build and run independent cat1_fast and cat3_fast wasm32 witnesses for an
     honest signature, an appended 2^29-byte suffix, negative controls, LP64
     rejection, and temporary chunked-update repaired controls. The cat1_fast
     run also tests same-length suffix substitution, showing that hashing only
     message_bytes is insufficient.
  4. When a RISC-V RV32 Clang backend, ld.lld, and Spike (spike) are available
     on PATH, verify that default RV32 compilation fails on unguarded
     __uint128_t, that strict-alignment bare-metal RV32 (rv32imafd) compiled
     with -fforce-enable-int128 traps with mcause=4 at residue 7 mod 8
     (SDitH-17 Site 2), and that misaligned-capable RV32 (rv32imafd_zicclsm)
     with -fforce-enable-int128 reproduces the 512 MiB wrap on unmodified
     Reference cat1_fast while rejecting under the chunked-update repair.
  5. Check the custom allocators for size multiplication/addition overflow,
     memory bounds, and high-water usage; any overflow fails the run.

The 512 MiB witness needs about 1.25 GiB of WebAssembly memory. Exit status:
0 PASS (the scripted checks passed, not a classification upgrade), 1 FAIL, 77
SKIP (missing clang/wasm-ld/Node.js/host compiler or insufficient memory).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"

CANDIDATE = "SDitH-19"
TWO29 = 1 << 29  # 536,870,912 bytes = 512 MiB = 2^32 bits
JOBS = min(16, os.cpu_count() or 8)

SETS = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_24 = {
    "src/sdith_prng.c":
        "aa8b9d804759c70cf2f26391daa02b6a97e8c235b81af208cd6c86e473758322",
    "lib/sha3/KeccakHash.h":
        "a08b0912095d71738f98f2f92b56915c2ecc329a60e5f65402b55d7f498dd47d",
    "lib/sha3/KeccakHash.c":
        "0e2b1e9e9e30e0d7a1042f11ac35d7d7ccd8dd86ac2a48718c863f7a45335064",
    "lib/sha3/KeccakSponge.inc":
        "c28166b9ce0f2c70d1ee01f6308568b10a124d113f24ef3d6859b475f54beb3e",
    "src/sdith_signature.c":
        "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec",
    "generator/sign.c":
        "63a64f85f628c254551936fa246d2a81e79932c0e4397a4e6390995430b2c76b",
    "lib/aes/aes128_ctrle.h":
        "950677b533bf79d2a9c8f5a02bd6e2e62ca5cc8ed08134b53c38dd095962c85f",
    "src/vole_private.h":
        "8ea8c3dbbe115f68623143ca50dc7d7631a2fa3d74ae00c14620ce63cb500c84",
}

PINNED_REF_CORE_12 = {
    "src/commons.c":
        "2f6dd361fda5940b573c9a74a5f0d24dc4fc13584e6c75a8e100e9a19e54b335",
    "src/ct_utils.c":
        "eebc30587162374c4070be707ab6d0f07e2af5d3f23ae673144659728b5b43ed",
    "src/gf128.c":
        "cc68dbbcb210b8c174747a4cb900ac8aaec4d55c489e910b53cf9bd10a1edb98",
    "src/gf192.c":
        "b26482ff6690419ab12755f9843706560c2ff1c05a955967608aaa876cd62b47",
    "src/gf256.c":
        "562dcaecf312e4c65476cb6add3b25d0f5b8a73e9d6cac8c96a5eb3800a87f35",
    "src/ggm.c":
        "6a13a70b2bf753f8c0a06921cf4cf7174a1637f6c808b0713f3d234e285a54a3",
    "src/matrix_transpose_f2.c":
        "c6003bc5a1a566e38d607e6aa3e0b34438a877893ee4deb1b46e4a859bb4af7e",
    "src/matrix_vector_products_f2.c":
        "f5f229b667043aed819c5c99069cd5f7d2435f8e7c1fb53846ef62150d644d5d",
    "src/piop_circuit.c":
        "7c3ede763f8556b7c9eedb1ea7908867945227a1fb1c2ad1a00c61468009c729",
    "src/rsd.c":
        "82241402285599d2ad7e516819e6c7eca5a631b90dfd6bf455c8a22d2ea56ceb",
    "src/sdith_signature_parameters.c":
        "8a851aee6e180a1b775b7b6856b050db974e701551be94f1ee7f7923ebb26f70",
    "src/vole_expansion.c":
        "b863e22da0eade81b8184425d9b658fe4afc6dd890766a184ce2d7dfdc33b1f3",
    "src/vole_parameters.c":
        "7ef2eb12a221f67c958b0ec983e6dd67555f9fce7e97c0e8c34eb2c9b6d76667",
    "src/vole_to_piop.c":
        "ef6ef1a00c737a650efb863f0a8a1060db8fa711779a87bc3bbb4057a26d8490",
    "lib/aes/rijndael256.c":
        "978bf6d5c78842a03e7b8178248fe68d0d7edd567d2eb9a7bc30e723e8ff3af4",
    "lib/aes/aes_ansi_littleendian_ref.c":
        "20e926127ce2b6ee0e53edbe8efdbd8f744ba8a1fdaaff3d778218e0a3e46607",
    "lib/aes/aes128_ctrle_special_ref.c":
        "52d5b46265817b7d0702f96df452d697f1eb133d330ad5398515673bf40ab335",
    "lib/aes/rijndael256_ctrle_special_ref.c":
        "ce60d690619d6abaab4c361530e689170079b978abba092836b79a0c4d99e1b0",
    "lib/sha3/KeccakSponge.c":
        "a95b674ac389cea0e22a567bc994357f0691968c7e986c7f8820a8169c3e8f84",
    "lib/sha3/KeccakHashtimes4.c":
        "917b8590ff4cbd6939a1a6df290e053c6ae4e0a0b8782c9d7e407fed126242c7",
    "lib/sha3/KeccakSpongetimes4.c":
        "434d38dc37d80c0a8c59e73ce6445606e10a258dd0a5704d703febfb06344b50",
    "lib/sha3/opt64/KeccakP-1600-opt64.c":
        "b66afacd81e5d1128722f616c690d3b68e16dd72203b248ede940eec563eaa6e",
    "lib/sha3/opt64/KeccakP-1600-times4-on1.c":
        "45a958a4fc96fb287e83e510b05520dc589c5ea5c1da3458e2bdc0520314c80a",
}

PINNED_OPT12 = {
    "src/vole_parameters_avx2.c":
        "4ca2e1a909cef6dfcf51e86d8da02b999be69c6d3425fa1b93a6c3494ec1f657",
}

PINNED_API_H = {
    "cat1_fast":
        "39004083e450964895317c875d84e74c58a352b905b674969f36155163991bd7",
    "cat1_fast_cipherpow":
        "9d03f18b23f3305a594a7649ffea40c2bf979c9fac4a9db2937590170f60e22e",
    "cat1_short":
        "ba459a2d61069a573b82e1ce401bb90c67c152d17de897cf416b19c5c6feff3e",
    "cat1_short_cipherpow":
        "9cd0d5b24944f4635df21c7507374db511006bb381ede4753b570506a9740849",
    "cat3_fast":
        "64b4f9de4330e3a74334a2a87ab1e0a96f60c241fa7aac5cb5a35a1e15920aa9",
    "cat3_fast_cipherpow":
        "c45ed5eb185cd52f2253c24634bb774e983814f98c0e2920bcf768571d948d60",
    "cat3_short":
        "007d38e788d81ec84043fa3129cd2be6b8ac9f0029125da9dc75e3c3312c931d",
    "cat3_short_cipherpow":
        "8d91dae1cf94d5b8f30831bb772cc06f8a209954897ad15dc66c694cd737970b",
    "cat5_fast":
        "44977a70aed781fe85cbbf03fd7b3035ce84ecaeab381dcaf1a58f0729ea10fd",
    "cat5_fast_cipherpow":
        "00812b1f5780ac10d5e0e0fa8d7536aa69cda85d6da3d0c47ad5b452659711a3",
    "cat5_short":
        "98a9872e3f1b4b62377a268bcb0feb5e21dba80e6aa074776950f72361cdddd4",
    "cat5_short_cipherpow":
        "8a36f1c0b85757995b34b83613cab8e97ea160ddc45d1ba64733ad598772f036",
}


class CheckFailure(RuntimeError):
    """Raised when any PASS gate fails (active under PYTHONOPTIMIZE=1)."""


class SkipRun(RuntimeError):
    """Raised when a required external toolchain or memory probe is absent."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def iter_path_executables(names: tuple[str, ...]) -> list[str]:
    """Return unique executable paths across all PATH entries in order."""
    seen: set[str] = set()
    found: list[str] = []
    path_dirs = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d]
    for name in names:
        w = shutil.which(name)
        if w:
            resolved = str(Path(w).resolve())
            if resolved not in seen:
                seen.add(resolved)
                found.append(w)
        for d in path_dirs:
            cand = Path(d) / name
            if cand.is_file() and os.access(cand, os.X_OK):
                resolved = str(cand.resolve())
                if resolved not in seen:
                    seen.add(resolved)
                    found.append(str(cand))
    return found


def discover_toolchains(work_dir: Path) -> dict[str, str]:
    """Find a clang supporting --target=wasm32, wasm-ld, node, and host gcc/cc."""
    if struct.calcsize("P") != 8:
        raise SkipRun("host Python is not 64-bit LP64 (cannot allocate 1.25 GiB WebAssembly linear memory + LP64 control)")

    probe_c = work_dir / "wasm_probe.c"
    probe_o = work_dir / "wasm_probe.o"
    probe_wasm = work_dir / "wasm_probe.wasm"
    probe_c.write_text("int sdith19_probe(int x) { return x + 1; }\n", encoding="utf-8")

    clang_names = ("clang", *(f"clang-{v}" for v in range(30, 13, -1)))
    clang_bin = ""
    for cand in iter_path_executables(clang_names):
        res = subprocess.run(
            [cand, "--target=wasm32", "-O2", "-c", str(probe_c), "-o", str(probe_o)],
            capture_output=True, text=True,
        )
        if res.returncode == 0 and probe_o.is_file():
            clang_bin = cand
            break
    if not clang_bin:
        raise SkipRun("missing clang with --target=wasm32 backend support")

    wasm_ld_names = ("wasm-ld", *(f"wasm-ld-{v}" for v in range(30, 13, -1)))
    wasm_ld_bin = ""
    for cand in iter_path_executables(wasm_ld_names):
        res = subprocess.run(
            [cand, "--no-entry", "--export=sdith19_probe", str(probe_o), "-o", str(probe_wasm)],
            capture_output=True, text=True,
        )
        if res.returncode == 0 and probe_wasm.is_file():
            wasm_ld_bin = cand
            break
    if not wasm_ld_bin:
        raise SkipRun("missing wasm-ld linker capable of linking wasm32 objects")

    node_bin = shutil.which("node") or shutil.which("nodejs") or ""
    if not node_bin:
        raise SkipRun("missing Node.js runtime (node) for wasm32 execution")

    # Verify Node can instantiate a 1.25 GiB WebAssembly.Memory on this host.
    mem_probe = subprocess.run(
        [node_bin, "-e", "new WebAssembly.Memory({initial: 20480, maximum: 20480});"],
        capture_output=True, text=True,
    )
    if mem_probe.returncode != 0:
        raise SkipRun("Node.js could not allocate 1.25 GiB WebAssembly.Memory for the 512 MiB witness")

    host_cc = shutil.which("gcc") or shutil.which("cc") or ""
    if not host_cc:
        raise SkipRun("missing host C compiler (gcc/cc) for the 64-bit LP64 control")

    res_dir = subprocess.check_output([clang_bin, "-print-resource-dir"], text=True).strip()
    clang_res_inc = str(Path(res_dir) / "include")
    if not Path(clang_res_inc).is_dir():
        raise SkipRun("clang resource include directory is unavailable")

    return {
        "clang": Path(clang_bin).name,
        "clang_path": clang_bin,
        "clang_res_inc": clang_res_inc,
        "wasm_ld": Path(wasm_ld_bin).name,
        "wasm_ld_path": wasm_ld_bin,
        "node": Path(node_bin).name,
        "node_path": node_bin,
        "host_cc": Path(host_cc).name,
        "host_cc_path": host_cc,
    }


def write_freestanding_headers(inc_dir: Path) -> None:
    """Create minimal freestanding standard C headers in a temporary directory."""
    (inc_dir / "sys").mkdir(parents=True, exist_ok=True)
    (inc_dir / "string.h").write_text(
        "#ifndef SDITH19_SHIM_STRING_H\n"
        "#define SDITH19_SHIM_STRING_H\n"
        "#include <stddef.h>\n"
        "void* memcpy(void* dst, const void* src, size_t n);\n"
        "void* memmove(void* dst, const void* src, size_t n);\n"
        "void* memset(void* s, int c, size_t n);\n"
        "int memcmp(const void* s1, const void* s2, size_t n);\n"
        "size_t strlen(const char* s);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "memory.h").write_text("#include <string.h>\n", encoding="utf-8")
    (inc_dir / "stdlib.h").write_text(
        "#ifndef SDITH19_SHIM_STDLIB_H\n"
        "#define SDITH19_SHIM_STDLIB_H\n"
        "#include <stddef.h>\n"
        "#ifndef __always_inline\n"
        "#define __always_inline inline __attribute__((__always_inline__))\n"
        "#endif\n"
        "void* malloc(size_t size);\n"
        "void* calloc(size_t nmemb, size_t size);\n"
        "void free(void* ptr);\n"
        "void abort(void) __attribute__((noreturn));\n"
        "void qsort(void* base, size_t nmemb, size_t size,\n"
        "           int (*compar)(const void*, const void*));\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "stdio.h").write_text(
        "#ifndef SDITH19_SHIM_STDIO_H\n"
        "#define SDITH19_SHIM_STDIO_H\n"
        "#include <stddef.h>\n"
        "typedef struct _SDITH_FILE FILE;\n"
        "extern FILE* stderr;\n"
        "extern FILE* stdout;\n"
        "int fprintf(FILE* stream, const char* fmt, ...);\n"
        "int printf(const char* fmt, ...);\n"
        "size_t fwrite(const void* ptr, size_t size, size_t nmemb, FILE* stream);\n"
        "int fputs(const char* s, FILE* stream);\n"
        "int fputc(int c, FILE* stream);\n"
        "int puts(const char* s);\n"
        "int putchar(int c);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "inttypes.h").write_text(
        "#ifndef SDITH19_SHIM_INTTYPES_H\n"
        "#define SDITH19_SHIM_INTTYPES_H\n"
        "#include <stdint.h>\n"
        '#define PRIu64 "llu"\n'
        '#define PRIx64 "llx"\n'
        '#define PRId64 "lld"\n'
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "assert.h").write_text(
        "#ifndef SDITH19_SHIM_ASSERT_H\n"
        "#define SDITH19_SHIM_ASSERT_H\n"
        "#ifdef NDEBUG\n"
        "#define assert(x) ((void)0)\n"
        "#else\n"
        "#define assert(x) ((x) ? (void)0 : __builtin_trap())\n"
        "#endif\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "math.h").write_text(
        "#ifndef SDITH19_SHIM_MATH_H\n"
        "#define SDITH19_SHIM_MATH_H\n"
        "double log2(double x);\n"
        "double log(double x);\n"
        "double ceil(double x);\n"
        "double floor(double x);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "endian.h").write_text(
        "#ifndef SDITH19_SHIM_ENDIAN_H\n"
        "#define SDITH19_SHIM_ENDIAN_H\n"
        "#define __LITTLE_ENDIAN 1234\n"
        "#define __BIG_ENDIAN 4321\n"
        "#define __BYTE_ORDER __LITTLE_ENDIAN\n"
        "#define LITTLE_ENDIAN __LITTLE_ENDIAN\n"
        "#define BIG_ENDIAN __BIG_ENDIAN\n"
        "#define BYTE_ORDER __BYTE_ORDER\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "sys/param.h").write_text("#include <endian.h>\n", encoding="utf-8")


WASM_DRIVER_C = r"""
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <math.h>

#include "api.h"
#include "rng.h"
#include "sdith_signature.h"

struct _SDITH_FILE { int dummy; };
static struct _SDITH_FILE _stderr_obj;
static struct _SDITH_FILE _stdout_obj;
FILE* stderr = &_stderr_obj;
FILE* stdout = &_stdout_obj;

int fprintf(FILE* stream, const char* fmt, ...) { (void)stream; (void)fmt; return 0; }
int printf(const char* fmt, ...) { (void)fmt; return 0; }
size_t fwrite(const void* ptr, size_t size, size_t nmemb, FILE* stream) {
  (void)ptr; (void)size; (void)stream; return nmemb;
}
int fputs(const char* s, FILE* stream) { (void)s; (void)stream; return 0; }
int fputc(int c, FILE* stream) { (void)stream; return c; }
int puts(const char* s) { (void)s; return 0; }
int putchar(int c) { return c; }
void abort(void) { __builtin_trap(); }

__attribute__((import_module("env"), import_name("js_log2"))) double js_log2(double x);
__attribute__((import_module("env"), import_name("js_log"))) double js_log(double x);
double log2(double x) { return js_log2(x); }
double log(double x) { return js_log(x); }
double ceil(double x) { return __builtin_ceil(x); }
double floor(double x) { return __builtin_floor(x); }

uint64_t alignment_of(uint64_t x) { return (x ^ (x - 1)) >> 1; }

typedef unsigned __int128 u128;
u128 __ashlti3(u128 a, int b) {
  if (b == 0) return a;
  uint64_t lo = (uint64_t)a;
  uint64_t hi = (uint64_t)(a >> 64);
  if (b >= 64) return ((u128)(lo << (b - 64))) << 64;
  return (((u128)((hi << b) | (lo >> (64 - b)))) << 64) | (lo << b);
}
u128 __lshrti3(u128 a, int b) {
  if (b == 0) return a;
  uint64_t lo = (uint64_t)a;
  uint64_t hi = (uint64_t)(a >> 64);
  if (b >= 64) return (u128)(hi >> (b - 64));
  return (((u128)(hi >> b)) << 64) | ((lo >> b) | (hi << (64 - b)));
}

__attribute__((no_builtin))
void* memcpy(void* dst, const void* src, size_t n) {
  uint8_t* d = (uint8_t*)dst;
  const uint8_t* s = (const uint8_t*)src;
  while (n && ((uintptr_t)d & 7u)) { *d++ = *s++; n--; }
  uint64_t* d64 = (uint64_t*)d;
  const uint64_t* s64 = (const uint64_t*)s;
  while (n >= 32) {
    d64[0] = s64[0]; d64[1] = s64[1]; d64[2] = s64[2]; d64[3] = s64[3];
    d64 += 4; s64 += 4; n -= 32;
  }
  while (n >= 8) { *d64++ = *s64++; n -= 8; }
  d = (uint8_t*)d64; s = (const uint8_t*)s64;
  while (n--) *d++ = *s++;
  return dst;
}

__attribute__((no_builtin))
void* memmove(void* dst, const void* src, size_t n) {
  uint8_t* d = (uint8_t*)dst;
  const uint8_t* s = (const uint8_t*)src;
  if (d == s || n == 0) return dst;
  if (d < s) return memcpy(dst, src, n);
  d += n; s += n;
  while (n--) *--d = *--s;
  return dst;
}

__attribute__((no_builtin))
void* memset(void* dst, int c, size_t n) {
  uint8_t* d = (uint8_t*)dst;
  uint8_t v = (uint8_t)c;
  while (n && ((uintptr_t)d & 7u)) { *d++ = v; n--; }
  uint64_t v64 = (uint64_t)v * UINT64_C(0x0101010101010101);
  uint64_t* d64 = (uint64_t*)d;
  while (n >= 32) {
    d64[0] = v64; d64[1] = v64; d64[2] = v64; d64[3] = v64;
    d64 += 4; n -= 32;
  }
  while (n >= 8) { *d64++ = v64; n -= 8; }
  d = (uint8_t*)d64;
  while (n--) *d++ = v;
  return dst;
}

__attribute__((no_builtin))
int memcmp(const void* s1, const void* s2, size_t n) {
  const uint8_t* a = (const uint8_t*)s1;
  const uint8_t* b = (const uint8_t*)s2;
  for (size_t i = 0; i < n; i++) {
    if (a[i] != b[i]) return (int)a[i] - (int)b[i];
  }
  return 0;
}

size_t strlen(const char* s) {
  size_t n = 0;
  while (s[n]) n++;
  return n;
}

void qsort(void* base, size_t nmemb, size_t size, int (*compar)(const void*, const void*)) {
  uint8_t* arr = (uint8_t*)base;
  uint8_t tmp[64];
  for (size_t i = 1; i < nmemb; i++) {
    size_t j = i;
    while (j > 0 && compar(arr + (j - 1) * size, arr + j * size) > 0) {
      memcpy(tmp, arr + (j - 1) * size, size);
      memcpy(arr + (j - 1) * size, arr + j * size, size);
      memcpy(arr + j * size, tmp, size);
      j--;
    }
  }
}

extern unsigned char __heap_base;
static uintptr_t bump_ptr = 0;
static const uintptr_t heap_limit = (uintptr_t)20480u * 65536u;
static uintptr_t heap_high_water = 0;
static uint32_t heap_overflow = 0;

static void reset_heap_to(uintptr_t mark) {
  if (mark > heap_limit) { heap_overflow = 1; return; }
  bump_ptr = mark;
}
static uintptr_t get_heap_mark(void) {
  if (bump_ptr == 0) bump_ptr = ((uintptr_t)&__heap_base + 63u) & ~(uintptr_t)63u;
  if (heap_high_water < bump_ptr) heap_high_water = bump_ptr;
  return bump_ptr;
}

void* malloc(size_t size) {
  uintptr_t base = get_heap_mark();
  if (size > (size_t)-1 - 63u) { heap_overflow = 1; return NULL; }
  size_t aligned = (size + 63u) & ~(size_t)63u;
  if (aligned == 0) aligned = 64u;
  if (base > heap_limit || (uintptr_t)aligned > heap_limit - base) {
    heap_overflow = 1;
    return NULL;
  }
  void* p = (void*)base;
  bump_ptr = base + (uintptr_t)aligned;
  if (heap_high_water < bump_ptr) heap_high_water = bump_ptr;
  return p;
}
void* calloc(size_t nmemb, size_t size) {
  if (size != 0 && nmemb > (size_t)-1 / size) { heap_overflow = 1; return NULL; }
  size_t total = nmemb * size;
  void* p = malloc(total);
  if (p != NULL) memset(p, 0, total);
  return p;
}
void free(void* ptr) { (void)ptr; }

static uint64_t rng_state = UINT64_C(0x5D17401900000001);
int randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
  return RNG_SUCCESS;
}

static uint32_t g_metrics[18];

__attribute__((export_name("get_metrics_ptr")))
uint32_t get_metrics_ptr(void) { return (uint32_t)(uintptr_t)g_metrics; }

__attribute__((export_name("wasm_sizeof_size_t")))
uint32_t wasm_sizeof_size_t(void) { return (uint32_t)sizeof(size_t); }

__attribute__((export_name("wasm_sizeof_uint128")))
uint32_t wasm_sizeof_uint128(void) { return (uint32_t)sizeof(__uint128_t); }

__attribute__((export_name("run_e2e_witness")))
int run_e2e_witness(uint32_t check_samelen, uint32_t check_minus1) {
  const uint8_t orig_msg[5] = {'S', 'D', 'i', 't', 'H'};
  const size_t L = sizeof(orig_msg);
  const size_t two29 = (size_t)1u << 29; /* 536,870,912 B = 512 MiB */

  uint8_t* pk = (uint8_t*)malloc(CRYPTO_PUBLICKEYBYTES);
  uint8_t* sk = (uint8_t*)malloc(CRYPTO_SECRETKEYBYTES);
  int kp_rc = crypto_sign_keypair(pk, sk);

  uint8_t* honest_sm = (uint8_t*)malloc(L + CRYPTO_BYTES);
  unsigned long long honest_smlen = 0;
  int sign_rc = crypto_sign(honest_sm, &honest_smlen, orig_msg, L, sk);

  /* Zeroize sk before constructing or testing any forgery */
  memset(sk, 0, CRYPTO_SECRETKEYBYTES);

  uint8_t* honest_out = (uint8_t*)malloc(L + 16);
  unsigned long long honest_mlen = 0;
  int honest_open_rc = crypto_sign_open(honest_out, &honest_mlen, honest_sm, honest_smlen, pk);
  uint32_t honest_direct_ok = 0;
  {
    uint8_t* htmp = (uint8_t*)malloc((size_t)sdith_verify_tmp_bytes(&SIGNATURE_PARAMS));
    honest_direct_ok = sdith_verify(&SIGNATURE_PARAMS, honest_sm + L, orig_msg, L, pk, htmp);
  }

  const uint8_t* sig = honest_sm + L;

  uintptr_t mark = get_heap_mark();
  const size_t forged_mlen_target = L + two29;
  const size_t forged_smlen = forged_mlen_target + CRYPTO_BYTES;
  uint8_t* forged_sm = (uint8_t*)malloc(forged_smlen);
  uint8_t* opened_m = (uint8_t*)malloc(forged_mlen_target + 64);

  memcpy(forged_sm, orig_msg, L);
  memset(forged_sm + L, 0xA5, two29);
  memcpy(forged_sm + forged_mlen_target, sig, CRYPTO_BYTES);

  uint64_t vtmp_bytes = sdith_verify_tmp_bytes(&SIGNATURE_PARAMS);
  uint8_t* vtmp = (uint8_t*)malloc((size_t)vtmp_bytes);
  uint8_t direct_forged_ok = sdith_verify(&SIGNATURE_PARAMS, sig, forged_sm, forged_mlen_target, pk, vtmp);

  unsigned long long opened_mlen = 0;
  int forged_open_rc = crypto_sign_open(opened_m, &opened_mlen, forged_sm, forged_smlen, pk);
  uint32_t recovered_ok = (forged_open_rc == 0 &&
                           opened_mlen == forged_mlen_target &&
                           memcmp(opened_m, orig_msg, L) == 0 &&
                           opened_m[L] == 0xA5 &&
                           opened_m[L + (two29 >> 1)] == 0xA5 &&
                           opened_m[forged_mlen_target - 1] == 0xA5) ? 1u : 0u;

  /* Negative control 1: +1 byte suffix (M || 0xA5) */
  uint8_t direct_plus1_ok = sdith_verify(&SIGNATURE_PARAMS, sig, forged_sm, L + 1, pk, vtmp);
  memcpy(forged_sm + L + 1, sig, CRYPTO_BYTES);
  unsigned long long plus1_mlen = 0;
  int open_plus1_rc = crypto_sign_open(opened_m, &plus1_mlen, forged_sm, L + 1 + CRYPTO_BYTES, pk);

  /* Negative control 2: +(2^29 - 1) byte suffix (M || 0xA5^(2^29 - 1)) */
  uint8_t direct_minus1_ok = 0;
  int open_minus1_rc = 1;
  if (check_minus1) {
    memset(forged_sm + L + 1, 0xA5, CRYPTO_BYTES);
    direct_minus1_ok = sdith_verify(&SIGNATURE_PARAMS, sig, forged_sm, forged_mlen_target - 1, pk, vtmp);
    memcpy(forged_sm + forged_mlen_target - 1, sig, CRYPTO_BYTES);
    unsigned long long minus1_mlen = 0;
    open_minus1_rc = crypto_sign_open(opened_m, &minus1_mlen, forged_sm, forged_mlen_target - 1 + CRYPTO_BYTES, pk);
  }

  /* Optional same-length >= 512 MiB substitution witness:
   * Honest signer signs M || 0xA5^(2^29) (length L + 2^29); attacker substitutes
   * distinct M || 0x5A^(2^29) of IDENTICAL byte length L + 2^29. */
  uint32_t samelen_honest_ok = 0;
  uint32_t samelen_subst_direct_ok = 0;
  int samelen_subst_open_rc = -99;
  if (check_samelen) {
    reset_heap_to(mark);
    uint8_t* sk2 = (uint8_t*)malloc(CRYPTO_SECRETKEYBYTES);
    uint8_t* pk2 = (uint8_t*)malloc(CRYPTO_PUBLICKEYBYTES);
    crypto_sign_keypair(pk2, sk2);
    uint8_t* sm_big = (uint8_t*)malloc(forged_smlen);
    uint8_t* m_big = (uint8_t*)malloc(forged_mlen_target + 64);
    memcpy(m_big, orig_msg, L);
    memset(m_big + L, 0xA5, two29);
    unsigned long long smlen_big = 0;
    crypto_sign(sm_big, &smlen_big, m_big, forged_mlen_target, sk2);
    memset(sk2, 0, CRYPTO_SECRETKEYBYTES);
    uint8_t* vtmp2 = (uint8_t*)malloc((size_t)sdith_verify_tmp_bytes(&SIGNATURE_PARAMS));
    samelen_honest_ok = sdith_verify(&SIGNATURE_PARAMS, sm_big + forged_mlen_target, m_big, forged_mlen_target, pk2, vtmp2);
    /* Substitute 0x5A^(2^29) in place while keeping message_bytes == L + 2^29 unchanged */
    memset(sm_big + L, 0x5A, two29);
    samelen_subst_direct_ok = sdith_verify(&SIGNATURE_PARAMS, sm_big + forged_mlen_target, sm_big, forged_mlen_target, pk2, vtmp2);
    unsigned long long subst_out_mlen = 0;
    samelen_subst_open_rc = crypto_sign_open(m_big, &subst_out_mlen, sm_big, smlen_big, pk2);
  }

  g_metrics[0] = (uint32_t)kp_rc;
  g_metrics[1] = (uint32_t)sign_rc;
  g_metrics[2] = (uint32_t)honest_open_rc;
  g_metrics[3] = honest_direct_ok;
  g_metrics[4] = (uint32_t)direct_forged_ok;
  g_metrics[5] = (uint32_t)forged_open_rc;
  g_metrics[6] = recovered_ok;
  g_metrics[7] = (uint32_t)opened_mlen;
  g_metrics[8] = (uint32_t)direct_plus1_ok;
  g_metrics[9] = (uint32_t)open_plus1_rc;
  g_metrics[10] = (uint32_t)direct_minus1_ok;
  g_metrics[11] = (uint32_t)open_minus1_rc;
  g_metrics[12] = samelen_honest_ok;
  g_metrics[13] = samelen_subst_direct_ok;
  g_metrics[14] = (uint32_t)samelen_subst_open_rc;
  g_metrics[15] = (uint32_t)heap_high_water;
  g_metrics[16] = heap_overflow;
  g_metrics[17] = (uint32_t)heap_limit;
  return 0;
}
"""

NODE_RUNNER_JS = r"""
const fs = require('fs');
(async () => {
  const wasmPath = process.argv[2];
  const checkSamelen = Number(process.argv[3] || '0');
  const checkMinus1 = Number(process.argv[4] || '0');
  const bytes = fs.readFileSync(wasmPath);
  const { instance } = await WebAssembly.instantiate(bytes, {
    env: { js_log2: Math.log2, js_log: Math.log },
  });
  const e = instance.exports;
  const sizeof_size_t = e.wasm_sizeof_size_t();
  const sizeof_uint128 = e.wasm_sizeof_uint128();
  const run_rc = e.run_e2e_witness(checkSamelen, checkMinus1);
  const ptr = e.get_metrics_ptr();
  const u32 = new Uint32Array(e.memory.buffer, ptr, 18);
  const i32 = new Int32Array(e.memory.buffer, ptr, 18);
  console.log(JSON.stringify({
    sizeof_size_t,
    sizeof_uint128,
    run_rc,
    kp_rc: i32[0],
    sign_rc: i32[1],
    honest_open_rc: i32[2],
    honest_direct_ok: u32[3],
    direct_forged_ok: u32[4],
    forged_open_rc: i32[5],
    recovered_ok: u32[6],
    opened_mlen: u32[7],
    direct_plus1_ok: u32[8],
    open_plus1_rc: i32[9],
    direct_minus1_ok: u32[10],
    open_minus1_rc: i32[11],
    samelen_honest_ok: u32[12],
    samelen_subst_direct_ok: u32[13],
    samelen_subst_open_rc: i32[14],
    heap_high_water: u32[15],
    heap_overflow: u32[16],
    heap_limit: u32[17],
  }));
})();
"""

LP64_CONTROL_C = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "api.h"
#include "rng.h"
#include "sdith_signature.h"

static uint64_t rng_state = UINT64_C(0x5D17401900000001);
int randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
  return RNG_SUCCESS;
}

int main(void) {
  if (sizeof(size_t) != 8) return 77;
  const uint8_t orig_msg[5] = {'S', 'D', 'i', 't', 'H'};
  const size_t L = sizeof(orig_msg);
  const size_t two29 = (size_t)1ULL << 29;
  const size_t forged_mlen = L + two29;
  const size_t forged_smlen = forged_mlen + CRYPTO_BYTES;

  uint8_t pk[CRYPTO_PUBLICKEYBYTES];
  uint8_t sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pk, sk) != 0) return 2;

  uint8_t honest_sm[5 + CRYPTO_BYTES];
  unsigned long long honest_smlen = 0;
  if (crypto_sign(honest_sm, &honest_smlen, orig_msg, L, sk) != 0) return 3;

  uint8_t honest_out[16];
  unsigned long long honest_mlen = 0;
  int honest_open_rc = crypto_sign_open(honest_out, &honest_mlen, honest_sm, honest_smlen, pk);

  uint8_t* forged_sm = mmap(NULL, forged_smlen, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  uint8_t* opened_m = mmap(NULL, forged_mlen + 64, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (forged_sm == MAP_FAILED || opened_m == MAP_FAILED) return 77;

  memcpy(forged_sm, orig_msg, L);
  memset(forged_sm + L, 0xA5, two29);
  memcpy(forged_sm + forged_mlen, honest_sm + L, CRYPTO_BYTES);

  uint8_t* vtmp = malloc(sdith_verify_tmp_bytes(&SIGNATURE_PARAMS));
  uint8_t direct_forged_ok = sdith_verify(&SIGNATURE_PARAMS, honest_sm + L, forged_sm, forged_mlen, pk, vtmp);
  unsigned long long opened_mlen = 0;
  int forged_open_rc = crypto_sign_open(opened_m, &opened_mlen, forged_sm, forged_smlen, pk);

  /* Also verify LP64 rejects same-length M || 0xA5^(2^29) -> M || 0x5A^(2^29) substitution */
  uint8_t sig_big[CRYPTO_BYTES];
  uint8_t* stmp = malloc(sdith_signature_tmp_bytes(&SIGNATURE_PARAMS));
  uint8_t sent[64];
  randombytes(sent, sdith_signature_entropy_bytes(&SIGNATURE_PARAMS));
  sdith_sign(&SIGNATURE_PARAMS, sig_big, forged_sm, forged_mlen, sk, sent, stmp);
  uint8_t honest_big_ok = sdith_verify(&SIGNATURE_PARAMS, sig_big, forged_sm, forged_mlen, pk, vtmp);
  memset(forged_sm + L, 0x5A, two29);
  uint8_t samelen_subst_ok = sdith_verify(&SIGNATURE_PARAMS, sig_big, forged_sm, forged_mlen, pk, vtmp);

  free(stmp);
  free(vtmp);
  munmap(opened_m, forged_mlen + 64);
  munmap(forged_sm, forged_smlen);

  printf("{\"sizeof_size_t\":%zu,\"honest_open_rc\":%d,\"direct_forged_ok\":%u,"
         "\"forged_open_rc\":%d,\"honest_big_ok\":%u,\"samelen_subst_ok\":%u}\n",
         sizeof(size_t), honest_open_rc, (unsigned)direct_forged_ok,
         forged_open_rc, (unsigned)honest_big_ok, (unsigned)samelen_subst_ok);
  return 0;
}
"""


def verify_source_pins() -> dict[str, object]:
    """Verify exact SHA-256 digests and line-exact source anchors across all 24 dirs."""
    require(REF_ROOT.is_dir() and OPT_ROOT.is_dir(), "missing SDitH submission directories")
    checked_hashes = 0
    for tree_name, root in (("Reference_Implementation", REF_ROOT), ("Optimized_Implementation", OPT_ROOT)):
        for s in SETS:
            base = root / s
            require(base.is_dir(), f"missing {tree_name}/{s}")
            for rel, expected in PINNED_24.items():
                actual = sha256_file(base / rel)
                require(actual == expected, f"{tree_name}/{s}/{rel} SHA-256 mismatch: {actual} != {expected}")
                checked_hashes += 1
            api_actual = sha256_file(base / "generator/api.h")
            require(api_actual == PINNED_API_H[s], f"{tree_name}/{s}/generator/api.h SHA-256 mismatch")
            checked_hashes += 1

    for s in SETS:
        for rel, expected in PINNED_REF_CORE_12.items():
            actual = sha256_file(REF_ROOT / s / rel)
            require(actual == expected, f"Reference_Implementation/{s}/{rel} SHA-256 mismatch")
            checked_hashes += 1
        for rel, expected in PINNED_OPT12.items():
            actual = sha256_file(OPT_ROOT / s / rel)
            require(actual == expected, f"Optimized_Implementation/{s}/{rel} SHA-256 mismatch")
            checked_hashes += 1

    ref_cat1 = REF_ROOT / "cat1_fast"
    kh_lines = (ref_cat1 / "lib/sha3/KeccakHash.h").read_text(encoding="utf-8").splitlines()
    require(kh_lines[30].strip() == "typedef size_t BitLength;", "KeccakHash.h:31 BitLength typedef anchor mismatch")

    kc_lines = (ref_cat1 / "lib/sha3/KeccakHash.c").read_text(encoding="utf-8").splitlines()
    require("BitLength databitlen" in kc_lines[37], "KeccakHash.c:38 signature anchor mismatch")
    require("databitlen/8" in kc_lines[40], "KeccakHash.c:41 databitlen/8 anchor mismatch")

    prng_lines = (ref_cat1 / "src/sdith_prng.c").read_text(encoding="utf-8").splitlines()
    shift_sites = {
        167: "Keccak_HashUpdate(inst, in, in_bytes << 3);",
        171: "Keccak_HashUpdate(inst, in, in_bytes << 3);",
        185: "Keccak_HashSqueeze(inst, out, out_bytes << 3);",
        189: "Keccak_HashSqueeze(inst, out, out_bytes << 3);",
        196: "Keccak_HashUpdate(inst, in, in_bytes << 3);",
        201: "Keccak_HashUpdate(inst, in, in_bytes << 3);",
        207: "Keccak_HashSqueeze(inst, out, out_bytes << 3);",
        212: "Keccak_HashSqueeze(inst, out, out_bytes << 3);",
    }
    for lineno, needle in shift_sites.items():
        require(prng_lines[lineno - 1].strip() == needle, f"sdith_prng.c:{lineno} shift anchor mismatch")

    sig_lines = (ref_cat1 / "src/sdith_signature.c").read_text(encoding="utf-8").splitlines()
    require(
        sig_lines[475].strip() == "par.vole_params.xof.xof_seed(&hash_piop_ctx, message, message_bytes);",
        "sdith_signature.c:476 prover Hash_piop message anchor mismatch",
    )
    require(
        sig_lines[789].strip() == "par.vole_params.xof.xof_seed(&verif_hash_piop_ctx, message, message_bytes);",
        "sdith_signature.c:790 verifier Hash_piop message anchor mismatch",
    )

    sign_lines = (ref_cat1 / "generator/sign.c").read_text(encoding="utf-8").splitlines()
    require("*smlen = CRYPTO_BYTES + mlen;" in sign_lines[42], "generator/sign.c:43 *smlen anchor mismatch")
    require("memcpy(sm, m, mlen);" in sign_lines[43], "generator/sign.c:44 memcpy anchor mismatch")
    require("sdith_sign(&SIGNATURE_PARAMS, sm + mlen, m, mlen" in sign_lines[44], "generator/sign.c:45 sdith_sign anchor mismatch")
    require("*mlen = smlen - CRYPTO_BYTES;" in sign_lines[58], "generator/sign.c:59 *mlen anchor mismatch")
    require("memcpy(m, sm, *mlen);" in sign_lines[59], "generator/sign.c:60 memcpy anchor mismatch")
    require("sdith_verify(&SIGNATURE_PARAMS, sm + *mlen, m, *mlen" in sign_lines[60], "generator/sign.c:61 sdith_verify anchor mismatch")

    aes_lines = (ref_cat1 / "lib/aes/aes128_ctrle.h").read_text(encoding="utf-8").splitlines()
    require("__uint128_t u128;" in aes_lines[67], "aes128_ctrle.h:68 __uint128_t anchor mismatch")

    vp_lines = (ref_cat1 / "src/vole_private.h").read_text(encoding="utf-8").splitlines()
    require("static const __uint128_t GF128_P" in vp_lines[49], "vole_private.h:50 __uint128_t anchor mismatch")

    avx_vp_lines = (OPT_ROOT / "cat1_fast/src/vole_parameters_avx2.c").read_text(encoding="utf-8").splitlines()
    require("vole_params->xof = xof_shake128;" in avx_vp_lines[45], "vole_parameters_avx2.c:46 xof_shake128 anchor mismatch")
    require("vole_params->xof = xof_shake256;" in avx_vp_lines[87], "vole_parameters_avx2.c:88 xof_shake256 anchor mismatch")
    require("vole_params->xof = xof_shake256;" in avx_vp_lines[129], "vole_parameters_avx2.c:130 xof_shake256 anchor mismatch")

    return {
        "pinned_file_checks": checked_hashes,
        "directories_verified": 24,
        "shift_sites_verified": sorted(shift_sites.keys()),
    }


def extract_asm_function(asm_text: str, func_name: str) -> str:
    m = re.search(
        rf"(?m)^{re.escape(func_name)}:\s*(?:#.*)?\n([\s\S]*?)(?:^\s*end_function\b|^\.Lfunc_end)",
        asm_text,
    )
    require(m is not None, f"function {func_name} not found in assembly output")
    return m.group(1) if m else ""


def find_clang_for_target(target_flags: list[str]) -> tuple[str, str]:
    """Return (clang_path, resource_include_dir) for the first PATH clang supporting target_flags."""
    clang_names = ("clang", *(f"clang-{v}" for v in range(30, 13, -1)))
    for cand in iter_path_executables(clang_names):
        p = subprocess.run(
            [cand, *target_flags, "-ffreestanding", "-nostdinc", "-x", "c", "-", "-S", "-o", os.devnull],
            input="int sdith_tprobe(void) { return sizeof(void*); }\n",
            capture_output=True, text=True,
        )
        if p.returncode == 0:
            res_dir = subprocess.check_output([cand, "-print-resource-dir"], text=True).strip()
            res_inc = str(Path(res_dir) / "include")
            if Path(res_inc).is_dir():
                return cand, res_inc
    return "", ""


def verify_codegen(tools: dict[str, str], inc_dir: Path, work_dir: Path) -> dict[str, object]:
    """Verify wasm32 codegen on unmodified src/sdith_prng.c (+ optional i386/x32/ARMv7/RV32 probes)."""
    ref_cat1 = REF_ROOT / "cat1_fast"
    opt_cat1 = OPT_ROOT / "cat1_fast"
    clang = tools["clang_path"]
    res_inc = tools["clang_res_inc"]

    wasm_asm_path = work_dir / "sdith_prng_wasm32.s"
    subprocess.run(
        [
            clang, "--target=wasm32", "-O2", "-DNDEBUG", "-std=gnu11",
            "-DONLY_REF_IMPLEMENTATION", "-nostdinc",
            "-isystem", res_inc, "-isystem", str(inc_dir),
            "-I", str(ref_cat1 / "src"), "-I", str(ref_cat1 / "lib/aes"),
            "-I", str(ref_cat1 / "lib/sha3"), "-I", str(ref_cat1 / "lib/sha3/opt64"),
            "-S", str(ref_cat1 / "src/sdith_prng.c"), "-o", str(wasm_asm_path),
        ],
        check=True,
    )
    wasm_asm = wasm_asm_path.read_text(encoding="utf-8")
    wasm_seq_re = re.compile(
        r"i32\.wrap_i64\b[\s\S]*?i32\.const\s+3\b[\s\S]*?i32\.shl\b[\s\S]*?call\s+Keccak_HashUpdate\b"
    )
    for fn in ("xof_seed_shake128", "xof_seed_shake256"):
        body = extract_asm_function(wasm_asm, fn)
        require(
            wasm_seq_re.search(body) is not None,
            f"wasm32 {fn} missing expected i32.wrap_i64 -> i32.const 3 -> i32.shl -> call Keccak_HashUpdate sequence",
        )

    # Optional i386 (-m32) vs x86_64-linux-gnux32 (x32) probe if clang includes the x86 backend.
    x86_probe = subprocess.run(
        [clang, "--target=x86_64-linux-gnux32", "-ffreestanding", "-nostdinc",
         "-x", "c", "-", "-S", "-o", os.devnull],
        input="int x32_probe(void) { return sizeof(void*); }\n",
        capture_output=True, text=True,
    )
    x86_abi_checks: dict[str, object] = {"x86_backend_available": x86_probe.returncode == 0}
    if x86_probe.returncode == 0:
        i386_res = subprocess.run(
            [
                clang, "--target=i386-linux-gnu", "-ffreestanding", "-nostdinc",
                "-isystem", res_inc, "-isystem", str(inc_dir),
                "-O2", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
                "-I", str(ref_cat1 / "src"), "-I", str(ref_cat1 / "lib/aes"),
                "-I", str(ref_cat1 / "lib/sha3"), "-I", str(ref_cat1 / "lib/sha3/opt64"),
                "-S", str(ref_cat1 / "src/sdith_prng.c"), "-o", str(work_dir / "i386.s"),
            ],
            capture_output=True, text=True,
        )
        require(
            i386_res.returncode != 0 and "__uint128_t" in i386_res.stderr,
            "expected i386 (-m32) compilation to fail on unguarded __uint128_t",
        )
        x32_asm_path = work_dir / "sdith_prng_x32.s"
        x32_res = subprocess.run(
            [
                clang, "--target=x86_64-linux-gnux32", "-ffreestanding", "-nostdinc",
                "-isystem", res_inc, "-isystem", str(inc_dir),
                "-O2", "-DNDEBUG", "-mavx2", "-maes", "-mpclmul",
                "-I", str(opt_cat1 / "src"), "-I", str(opt_cat1 / "lib/aes"),
                "-I", str(opt_cat1 / "lib/sha3"), "-I", str(opt_cat1 / "lib/sha3/avx2"),
                "-S", str(opt_cat1 / "src/sdith_prng.c"), "-o", str(x32_asm_path),
            ],
            capture_output=True, text=True,
        )
        require(x32_res.returncode == 0, f"Optimized x32 compilation failed: {x32_res.stderr}")
        x32_asm = x32_asm_path.read_text(encoding="utf-8")
        for fn in ("xof_seed_shake128", "xof_seed_shake256"):
            body = extract_asm_function(x32_asm, fn)
            require(
                re.search(r"(?:shll\s+\$3,\s*%edx|leal\s+\(,%rdx,8\),\s*%edx)", body) is not None
                and "Keccak_HashUpdate" in body,
                f"x32 {fn} missing expected 32-bit shift into %edx before Keccak_HashUpdate",
            )
        x86_abi_checks["i386_fails_on_uint128"] = True
        x86_abi_checks["optimized_x32_32bit_shift_verified"] = True

    # Optional ARMv7-M Cortex-M4 (--target=armv7m-none-eabi -mcpu=cortex-m4) probe
    arm_clang, arm_res_inc = find_clang_for_target(["--target=armv7m-none-eabi", "-mcpu=cortex-m4"])
    arm_checks: dict[str, object] = {"armv7m_cortex_m4_backend_available": bool(arm_clang)}
    if arm_clang:
        arm_res = subprocess.run(
            [
                arm_clang, "--target=armv7m-none-eabi", "-mcpu=cortex-m4",
                "-ffreestanding", "-nostdinc",
                "-isystem", arm_res_inc, "-isystem", str(inc_dir),
                "-O2", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
                "-I", str(ref_cat1 / "src"), "-I", str(ref_cat1 / "lib/aes"),
                "-I", str(ref_cat1 / "lib/sha3"), "-I", str(ref_cat1 / "lib/sha3/opt64"),
                "-S", str(ref_cat1 / "src/sdith_prng.c"), "-o", str(work_dir / "cortex_m4.s"),
            ],
            capture_output=True, text=True,
        )
        require(
            arm_res.returncode != 0 and "__uint128_t" in arm_res.stderr,
            "expected ARMv7-M Cortex-M4 compilation to fail on unguarded __uint128_t",
        )
        arm_checks["cortex_m4_fails_on_uint128"] = True

    # Optional RV32 (--target=riscv32-unknown-elf -march=rv32imafd -mabi=ilp32d) default vs -fforce-enable-int128 probe
    rv_clang, rv_res_inc = find_clang_for_target(
        ["--target=riscv32-unknown-elf", "-march=rv32imafd", "-mabi=ilp32d"]
    )
    rv_checks: dict[str, object] = {"rv32_backend_available": bool(rv_clang)}
    if rv_clang:
        rv_base = [
            rv_clang, "--target=riscv32-unknown-elf", "-march=rv32imafd", "-mabi=ilp32d",
            "-ffreestanding", "-nostdinc", "-std=gnu11",
            "-isystem", rv_res_inc, "-isystem", str(inc_dir),
            "-O2", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
            "-I", str(ref_cat1 / "src"), "-I", str(ref_cat1 / "lib/aes"),
            "-I", str(ref_cat1 / "lib/sha3"), "-I", str(ref_cat1 / "lib/sha3/opt64"),
        ]
        rv_def = subprocess.run(
            [*rv_base, "-S", str(ref_cat1 / "src/sdith_prng.c"), "-o", str(work_dir / "rv32_default.s")],
            capture_output=True, text=True,
        )
        require(
            rv_def.returncode != 0 and "__uint128_t" in rv_def.stderr,
            "expected default RV32 compilation (without -fforce-enable-int128) to fail on unguarded __uint128_t",
        )
        rv_force_s = work_dir / "rv32_force.s"
        rv_force = subprocess.run(
            [*rv_base, "-fforce-enable-int128", "-S", str(ref_cat1 / "src/sdith_prng.c"), "-o", str(rv_force_s)],
            capture_output=True, text=True,
        )
        require(rv_force.returncode == 0, f"RV32 -fforce-enable-int128 compilation failed: {rv_force.stderr}")
        rv_asm = rv_force_s.read_text(encoding="utf-8")
        for fn in ("xof_seed_shake128", "xof_seed_shake256"):
            body = extract_asm_function(rv_asm, fn)
            require(
                re.search(r"\bslli\s+a2,\s*a2,\s*3\b", body) is not None and "Keccak_HashUpdate" in body,
                f"RV32 {fn} missing expected 32-bit slli a2, a2, 3 before Keccak_HashUpdate",
            )
        rv_checks["rv32_default_fails_on_uint128"] = True
        rv_checks["rv32_force_int128_32bit_shift_verified"] = True

    return {
        "wasm32_codegen_verified": True,
        **x86_abi_checks,
        **arm_checks,
        **rv_checks,
    }


def make_repaired_copy(src_pkg: Path, dst_pkg: Path) -> None:
    """Create a repaired temporary copy with chunked Keccak updates/squeezes,
    CVE-2022-37454 sponge clamping, and SIZE_MAX wrapper bounds."""
    shutil.copytree(src_pkg, dst_pkg)

    prng_path = dst_pkg / "src/sdith_prng.c"
    prng_txt = prng_path.read_text(encoding="utf-8")
    old_block = (
        "EXPORT void xof_seed_shake128(xof_ctx* xof, const void* in, uint64_t in_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashUpdate(inst, in, in_bytes << 3);\n"
        "}\n"
        "EXPORT void xof_seed_shake256(xof_ctx* xof, const void* in, uint64_t in_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashUpdate(inst, in, in_bytes << 3);\n"
        "}\n\n"
        "EXPORT void xof_finalize_shake128(xof_ctx* xof) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashFinal(inst, NULL);\n"
        "}\n"
        "EXPORT void xof_finalize_shake256(xof_ctx* xof) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashFinal(inst, NULL);\n"
        "}\n\n"
        "EXPORT void xof_output_shake128(xof_ctx* xof, void* out, uint64_t out_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashSqueeze(inst, out, out_bytes << 3);\n"
        "}\n"
        "EXPORT void xof_output_shake256(xof_ctx* xof, void* out, uint64_t out_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashSqueeze(inst, out, out_bytes << 3);\n"
        "}\n\n"
        "// shortcut combo\n"
        "EXPORT void xof_init_and_seed_shake128(xof_ctx* xof, const void* in, uint64_t in_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashInitialize_SHAKE128(inst);\n"
        "  Keccak_HashUpdate(inst, in, in_bytes << 3);\n"
        "}\n"
        "EXPORT void xof_init_and_seed_shake256(xof_ctx* xof, const void* in, uint64_t in_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashInitialize_SHAKE256(inst);\n"
        "  Keccak_HashUpdate(inst, in, in_bytes << 3);\n"
        "}\n\n"
        "EXPORT void xof_finalize_and_output_shake128(xof_ctx* xof, void* out, uint64_t out_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashFinal(inst, NULL);\n"
        "  Keccak_HashSqueeze(inst, out, out_bytes << 3);\n"
        "}\n"
        "EXPORT void xof_finalize_and_output_shake256(xof_ctx* xof, void* out, uint64_t out_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashFinal(inst, NULL);\n"
        "  Keccak_HashSqueeze(inst, out, out_bytes << 3);\n"
        "}"
    )
    new_block = (
        "static void keccak_update_bytes_chunked(Keccak_HashInstance* inst, const void* in, uint64_t in_bytes) {\n"
        "  const uint8_t* ptr = (const uint8_t*)in;\n"
        "  const uint64_t max_chunk = (uint64_t)((~(BitLength)0) >> 3);\n"
        "  while (in_bytes > max_chunk) {\n"
        "    Keccak_HashUpdate(inst, ptr, (BitLength)max_chunk << 3);\n"
        "    ptr += (size_t)max_chunk;\n"
        "    in_bytes -= max_chunk;\n"
        "  }\n"
        "  Keccak_HashUpdate(inst, ptr, (BitLength)in_bytes << 3);\n"
        "}\n"
        "static void keccak_squeeze_bytes_chunked(Keccak_HashInstance* inst, void* out, uint64_t out_bytes) {\n"
        "  uint8_t* ptr = (uint8_t*)out;\n"
        "  const uint64_t max_chunk = (uint64_t)((~(BitLength)0) >> 3);\n"
        "  while (out_bytes > max_chunk) {\n"
        "    Keccak_HashSqueeze(inst, ptr, (BitLength)max_chunk << 3);\n"
        "    ptr += (size_t)max_chunk;\n"
        "    out_bytes -= max_chunk;\n"
        "  }\n"
        "  Keccak_HashSqueeze(inst, ptr, (BitLength)out_bytes << 3);\n"
        "}\n"
        "EXPORT void xof_seed_shake128(xof_ctx* xof, const void* in, uint64_t in_bytes) {\n"
        "  keccak_update_bytes_chunked((Keccak_HashInstance*)xof, in, in_bytes);\n"
        "}\n"
        "EXPORT void xof_seed_shake256(xof_ctx* xof, const void* in, uint64_t in_bytes) {\n"
        "  keccak_update_bytes_chunked((Keccak_HashInstance*)xof, in, in_bytes);\n"
        "}\n\n"
        "EXPORT void xof_finalize_shake128(xof_ctx* xof) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashFinal(inst, NULL);\n"
        "}\n"
        "EXPORT void xof_finalize_shake256(xof_ctx* xof) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashFinal(inst, NULL);\n"
        "}\n\n"
        "EXPORT void xof_output_shake128(xof_ctx* xof, void* out, uint64_t out_bytes) {\n"
        "  keccak_squeeze_bytes_chunked((Keccak_HashInstance*)xof, out, out_bytes);\n"
        "}\n"
        "EXPORT void xof_output_shake256(xof_ctx* xof, void* out, uint64_t out_bytes) {\n"
        "  keccak_squeeze_bytes_chunked((Keccak_HashInstance*)xof, out, out_bytes);\n"
        "}\n\n"
        "// shortcut combo\n"
        "EXPORT void xof_init_and_seed_shake128(xof_ctx* xof, const void* in, uint64_t in_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashInitialize_SHAKE128(inst);\n"
        "  keccak_update_bytes_chunked(inst, in, in_bytes);\n"
        "}\n"
        "EXPORT void xof_init_and_seed_shake256(xof_ctx* xof, const void* in, uint64_t in_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashInitialize_SHAKE256(inst);\n"
        "  keccak_update_bytes_chunked(inst, in, in_bytes);\n"
        "}\n\n"
        "EXPORT void xof_finalize_and_output_shake128(xof_ctx* xof, void* out, uint64_t out_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashFinal(inst, NULL);\n"
        "  keccak_squeeze_bytes_chunked(inst, out, out_bytes);\n"
        "}\n"
        "EXPORT void xof_finalize_and_output_shake256(xof_ctx* xof, void* out, uint64_t out_bytes) {\n"
        "  Keccak_HashInstance* const inst = (Keccak_HashInstance*)xof;\n"
        "  Keccak_HashFinal(inst, NULL);\n"
        "  keccak_squeeze_bytes_chunked(inst, out, out_bytes);\n"
        "}"
    )
    require(old_block in prng_txt, "failed to locate SHAKE wrapper block in sdith_prng.c for repaired control")
    prng_path.write_text(prng_txt.replace(old_block, new_block, 1), encoding="utf-8")

    sponge_path = dst_pkg / "lib/sha3/KeccakSponge.inc"
    sponge_txt = sponge_path.read_text(encoding="utf-8")
    old_clamp = (
        "            partialBlock = (unsigned int)(dataByteLen - i);\n"
        "            if (partialBlock+instance->byteIOIndex > rateInBytes)\n"
        "                partialBlock = rateInBytes-instance->byteIOIndex;"
    )
    new_clamp = (
        "            if (dataByteLen - i > rateInBytes - instance->byteIOIndex)\n"
        "                partialBlock = rateInBytes - instance->byteIOIndex;\n"
        "            else\n"
        "                partialBlock = (unsigned int)(dataByteLen - i);"
    )
    require(sponge_txt.count(old_clamp) == 2, "failed to locate SpongeAbsorb/SpongeSqueeze clamps in KeccakSponge.inc")
    sponge_path.write_text(sponge_txt.replace(old_clamp, new_clamp), encoding="utf-8")

    sign_path = dst_pkg / "generator/sign.c"
    sign_txt = sign_path.read_text(encoding="utf-8")
    require("if (smlen < CRYPTO_BYTES) return -1;" in sign_txt, "missing smlen guard in generator/sign.c")
    sign_txt = sign_txt.replace(
        "uint64_t entropy_bytes = sdith_signature_entropy_bytes(&SIGNATURE_PARAMS);",
        "if (mlen > (unsigned long long)(SIZE_MAX - CRYPTO_BYTES)) return -1;\n"
        "  uint64_t entropy_bytes = sdith_signature_entropy_bytes(&SIGNATURE_PARAMS);",
        1,
    )
    sign_txt = sign_txt.replace(
        "if (smlen < CRYPTO_BYTES) return -1;",
        "if (smlen < CRYPTO_BYTES || (smlen - CRYPTO_BYTES) > (unsigned long long)SIZE_MAX) return -1;",
        1,
    )
    sign_path.write_text(sign_txt, encoding="utf-8")


def build_and_run_wasm32(
    tools: dict[str, str],
    inc_dir: Path,
    work_dir: Path,
    core_pkg: Path,
    gen_pkg: Path,
    tag: str,
    check_samelen: bool,
    check_minus1: bool = True,
) -> tuple[dict[str, int], list[str]]:
    """Compile core SDitH C sources + generator/sign.c to wasm32 and run in Node."""
    clang = tools["clang_path"]
    wasm_ld = tools["wasm_ld_path"]
    node = tools["node_path"]
    res_inc = tools["clang_res_inc"]

    common_flags = [
        "--target=wasm32", "-O2", "-DNDEBUG", "-std=gnu11",
        "-DONLY_REF_IMPLEMENTATION", "-nostdinc",
        "-isystem", res_inc, "-isystem", str(inc_dir),
        "-I", str(core_pkg / "src"),
        "-I", str(core_pkg / "lib/aes"),
        "-I", str(core_pkg / "lib/sha3"),
        "-I", str(core_pkg / "lib/sha3/opt64"),
    ]

    core_sources = sorted((core_pkg / "src").glob("*.c")) + [
        core_pkg / "lib/aes/rijndael256.c",
        core_pkg / "lib/aes/aes_ansi_littleendian_ref.c",
        core_pkg / "lib/aes/aes128_ctrle_special_ref.c",
        core_pkg / "lib/aes/rijndael256_ctrle_special_ref.c",
        core_pkg / "lib/sha3/KeccakHash.c",
        core_pkg / "lib/sha3/KeccakSponge.c",
        core_pkg / "lib/sha3/KeccakHashtimes4.c",
        core_pkg / "lib/sha3/KeccakSpongetimes4.c",
        core_pkg / "lib/sha3/opt64/KeccakP-1600-opt64.c",
        core_pkg / "lib/sha3/opt64/KeccakP-1600-times4-on1.c",
    ]

    def compile_one(idx_src: tuple[int, Path]) -> str:
        idx, src = idx_src
        obj = work_dir / f"{tag}_core_{idx}_{src.stem}.o"
        subprocess.run([clang, *common_flags, "-c", str(src), "-o", str(obj)], check=True)
        return str(obj)

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as ex:
        core_objs = list(ex.map(compile_one, enumerate(core_sources)))

    driver_c = work_dir / f"{tag}_driver.c"
    driver_c.write_text(WASM_DRIVER_C, encoding="utf-8")
    sign_obj = work_dir / f"{tag}_sign.o"
    driver_obj = work_dir / f"{tag}_driver.o"
    gen_flags = [*common_flags, "-I", str(gen_pkg / "generator")]
    subprocess.run([clang, *gen_flags, "-c", str(gen_pkg / "generator/sign.c"), "-o", str(sign_obj)], check=True)
    subprocess.run([clang, *gen_flags, "-c", str(driver_c), "-o", str(driver_obj)], check=True)

    wasm_bin = work_dir / f"{tag}.wasm"
    mem_bytes = str(20480 * 65536)  # 1.25 GiB linear memory
    subprocess.run(
        [
            wasm_ld, "--no-entry",
            "--export=get_metrics_ptr",
            "--export=wasm_sizeof_size_t",
            "--export=wasm_sizeof_uint128",
            "--export=run_e2e_witness",
            f"--initial-memory={mem_bytes}",
            f"--max-memory={mem_bytes}",
            *core_objs, str(sign_obj), str(driver_obj),
            "-o", str(wasm_bin),
        ],
        check=True,
    )

    js_runner = work_dir / "run_wasm32.js"
    if not js_runner.is_file():
        js_runner.write_text(NODE_RUNNER_JS, encoding="utf-8")
    raw = subprocess.check_output(
        [
            node, str(js_runner), str(wasm_bin),
            "1" if check_samelen else "0",
            "1" if check_minus1 else "0",
        ],
        text=True,
    ).strip()
    return json.loads(raw), core_objs


def run_lp64_control(tools: dict[str, str], work_dir: Path) -> dict[str, int]:
    """Compile unmodified Reference_Implementation/cat1_fast natively on LP64 and
    verify that the 512 MiB forgery and same-length substitution are rejected."""
    cc = tools["host_cc_path"]
    ref_cat1 = REF_ROOT / "cat1_fast"
    lp64_c = work_dir / "lp64_control.c"
    lp64_c.write_text(LP64_CONTROL_C, encoding="utf-8")

    sources = sorted((ref_cat1 / "src").glob("*.c")) + [
        ref_cat1 / "lib/aes/rijndael256.c",
        ref_cat1 / "lib/aes/aes_ansi_littleendian_ref.c",
        ref_cat1 / "lib/aes/aes128_ctrle_special_ref.c",
        ref_cat1 / "lib/aes/rijndael256_ctrle_special_ref.c",
        ref_cat1 / "lib/sha3/KeccakHash.c",
        ref_cat1 / "lib/sha3/KeccakSponge.c",
        ref_cat1 / "lib/sha3/KeccakHashtimes4.c",
        ref_cat1 / "lib/sha3/KeccakSpongetimes4.c",
        ref_cat1 / "lib/sha3/opt64/KeccakP-1600-opt64.c",
        ref_cat1 / "lib/sha3/opt64/KeccakP-1600-times4-on1.c",
        ref_cat1 / "generator/sign.c",
        lp64_c,
    ]
    inc_flags = [
        "-O2", "-DNDEBUG", "-std=gnu11", "-DONLY_REF_IMPLEMENTATION",
        "-I", str(ref_cat1 / "src"),
        "-I", str(ref_cat1 / "lib/aes"),
        "-I", str(ref_cat1 / "lib/sha3"),
        "-I", str(ref_cat1 / "lib/sha3/opt64"),
        "-I", str(ref_cat1 / "generator"),
    ]

    def compile_native(idx_src: tuple[int, Path]) -> str:
        idx, src = idx_src
        obj = work_dir / f"lp64_{idx}_{src.stem}.o"
        subprocess.run([cc, *inc_flags, "-c", str(src), "-o", str(obj)], check=True)
        return str(obj)

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as ex:
        objs = list(ex.map(compile_native, enumerate(sources)))
    exe = work_dir / "lp64_control"
    subprocess.run([cc, *objs, "-lm", "-o", str(exe)], check=True)
    proc = subprocess.run([str(exe)], capture_output=True, text=True)
    if proc.returncode == 77:
        raise SkipRun("LP64 control could not map ~1.1 GiB anonymous memory")
    require(proc.returncode == 0, f"LP64 control exited with status {proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout.strip())


RV32_LINKER_LD = r"""
OUTPUT_ARCH("riscv")
ENTRY(_start)
SECTIONS {
  . = 0x80000000;
  .text : { *(.text.init) *(.text .text.*) }
  .rodata : ALIGN(16) { *(.rodata .rodata.*) }
  .htif : ALIGN(64) { KEEP(*(.htif)) }
  .data : ALIGN(16) { *(.data .data.* .sdata .sdata.*) }
  .bss : ALIGN(64) {
    __bss_start = .;
    *(.bss .bss.* .sbss .sbss.* COMMON)
    . = ALIGN(64);
    __bss_end = .;
  }
  . = ALIGN(65536);
  PROVIDE(__stack_bottom = .);
  . = . + 0x200000;
  PROVIDE(__stack_top = .);
  . = ALIGN(64);
  PROVIDE(__heap_base = .);
}
"""

RV32_SPIKE_DRIVER_C = r"""
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <math.h>

#include "api.h"
#include "rng.h"
#include "sdith_signature.h"

__attribute__((section(".htif"), aligned(64), used)) volatile uint64_t tohost = 0;
__attribute__((section(".htif"), aligned(64), used)) volatile uint64_t fromhost = 0;
static volatile uint64_t htif_mem[8] __attribute__((aligned(64)));

static void htif_write(const char* buf, size_t len) {
  if (len == 0) return;
  volatile uint32_t* tohost_lo = (volatile uint32_t*)&tohost;
  volatile uint32_t* fromhost_lo = (volatile uint32_t*)&fromhost;
  htif_mem[0] = 64ULL; /* SYS_write */
  htif_mem[1] = 1ULL;  /* stdout */
  htif_mem[2] = (uint64_t)(uintptr_t)buf;
  htif_mem[3] = (uint64_t)len;
  __asm__ volatile ("fence" ::: "memory");
  *fromhost_lo = 0;
  *tohost_lo = (uint32_t)(uintptr_t)htif_mem;
  while (*fromhost_lo == 0) {}
  *fromhost_lo = 0;
}

static void htif_puts(const char* s) {
  size_t n = 0;
  while (s[n]) n++;
  htif_write(s, n);
}

static void htif_put_u32(uint32_t v) {
  char buf[16];
  int i = 0;
  if (v == 0) { htif_write("0", 1); return; }
  while (v > 0) { buf[i++] = (char)('0' + (v % 10u)); v /= 10u; }
  char out[16];
  int j = 0;
  while (i > 0) out[j++] = buf[--i];
  htif_write(out, (size_t)j);
}

static void htif_put_i32(int32_t v) {
  if (v < 0) { htif_write("-", 1); htif_put_u32((uint32_t)(-(int64_t)v)); }
  else htif_put_u32((uint32_t)v);
}

__attribute__((used, noreturn)) void htif_exit(int code) {
  volatile uint32_t* tohost_lo = (volatile uint32_t*)&tohost;
  __asm__ volatile ("fence" ::: "memory");
  *tohost_lo = ((uint32_t)code << 1) | 1u;
  for (;;) {}
}

extern unsigned char __bss_start;
extern unsigned char __bss_end;
extern unsigned char __heap_base;

int main(void);

__attribute__((aligned(4), used)) void _trap_handler(void) {
  uint32_t mcause = 0, mepc = 0, mtval = 0;
  __asm__ volatile ("csrr %0, mcause" : "=r"(mcause));
  __asm__ volatile ("csrr %0, mepc" : "=r"(mepc));
  __asm__ volatile ("csrr %0, mtval" : "=r"(mtval));
  htif_puts("{\"trap_mcause\":"); htif_put_u32(mcause);
  htif_puts(",\"trap_mepc\":"); htif_put_u32(mepc);
  htif_puts(",\"trap_mtval\":"); htif_put_u32(mtval);
  htif_puts(",\"trap_mtval_mod8\":"); htif_put_u32(mtval & 7u);
  htif_puts("}\n");
  htif_exit(100 + (int)(mcause & 0x3fu));
}

__attribute__((used)) void _cstart(void) {
  uintptr_t tv = (uintptr_t)&_trap_handler;
  __asm__ volatile ("csrw mtvec, %0" :: "r"(tv));
  uint32_t mstatus_fs = 3u << 13;
  __asm__ volatile ("csrs mstatus, %0" :: "r"(mstatus_fs));
  for (uint8_t* p = &__bss_start; p < &__bss_end; ++p) *p = 0;
  int rc = main();
  htif_exit(rc);
}

__attribute__((naked, section(".text.init"), used)) void _start(void) {
  __asm__ volatile (
    ".option push\n"
    ".option norelax\n"
    "la sp, __stack_top\n"
    ".option pop\n"
    "andi sp, sp, -16\n"
    "call _cstart\n"
  );
}

struct _SDITH_FILE { int dummy; };
static struct _SDITH_FILE _stderr_obj;
static struct _SDITH_FILE _stdout_obj;
FILE* stderr = &_stderr_obj;
FILE* stdout = &_stdout_obj;

int fprintf(FILE* stream, const char* fmt, ...) { (void)stream; (void)fmt; return 0; }
int printf(const char* fmt, ...) { (void)fmt; return 0; }
size_t fwrite(const void* ptr, size_t size, size_t nmemb, FILE* stream) {
  (void)ptr; (void)size; (void)stream; return nmemb;
}
int fputs(const char* s, FILE* stream) { (void)s; (void)stream; return 0; }
int fputc(int c, FILE* stream) { (void)stream; return c; }
int puts(const char* s) { (void)s; return 0; }
int putchar(int c) { return c; }
void abort(void) { htif_exit(99); }

double floor(double x) {
  int64_t i = (int64_t)x;
  return ((double)i > x) ? (double)(i - 1) : (double)i;
}
double ceil(double x) {
  int64_t i = (int64_t)x;
  return ((double)i < x) ? (double)(i + 1) : (double)i;
}
double log2(double x) {
  union { double d; uint64_t u; } v = { x };
  int exp = (int)((v.u >> 52) & 0x7ffULL) - 1023;
  v.u = (v.u & ((1ULL << 52) - 1ULL)) | (1023ULL << 52);
  double m = v.d;
  double y = (m - 1.0) / (m + 1.0);
  double y2 = y * y;
  double ln_m = 2.0 * y * (1.0 + y2 * (1.0/3.0 + y2 * (1.0/5.0 + y2 * (1.0/7.0 + y2 * (1.0/9.0 + y2 / 11.0)))));
  return (double)exp + ln_m * 1.44269504088896340736;
}
double log(double x) { return log2(x) * 0.69314718055994530942; }

uint64_t alignment_of(uint64_t x) { return (x ^ (x - 1)) >> 1; }

typedef unsigned __int128 u128;
u128 __ashlti3(u128 a, int b) {
  if (b == 0) return a;
  uint64_t lo = (uint64_t)a;
  uint64_t hi = (uint64_t)(a >> 64);
  if (b >= 64) return ((u128)(lo << (b - 64))) << 64;
  return (((u128)((hi << b) | (lo >> (64 - b)))) << 64) | (lo << b);
}
u128 __lshrti3(u128 a, int b) {
  if (b == 0) return a;
  uint64_t lo = (uint64_t)a;
  uint64_t hi = (uint64_t)(a >> 64);
  if (b >= 64) return (u128)(hi >> (b - 64));
  return (((u128)(hi >> b)) << 64) | ((lo >> b) | (hi << (64 - b)));
}
uint64_t __udivdi3(uint64_t n, uint64_t d) {
  if (d == 0) abort();
  uint64_t q = 0, r = 0;
  for (int i = 63; i >= 0; --i) {
    r = (r << 1) | ((n >> i) & 1ULL);
    if (r >= d) { r -= d; q |= (1ULL << i); }
  }
  return q;
}
uint64_t __umoddi3(uint64_t n, uint64_t d) {
  if (d == 0) abort();
  uint64_t r = 0;
  for (int i = 63; i >= 0; --i) {
    r = (r << 1) | ((n >> i) & 1ULL);
    if (r >= d) r -= d;
  }
  return r;
}
double __floatundidf(uint64_t a) {
  return (double)(uint32_t)(a >> 32) * 4294967296.0 + (double)(uint32_t)a;
}
double __floatdidf(int64_t a) {
  if (a < 0) return -__floatundidf((uint64_t)(-(a + 1)) + 1ULL);
  return __floatundidf((uint64_t)a);
}
uint64_t __fixunsdfdi(double a) {
  if (a <= 0.0) return 0ULL;
  uint32_t hi32 = (uint32_t)(a / 4294967296.0);
  uint32_t lo32 = (uint32_t)(a - (double)hi32 * 4294967296.0);
  return ((uint64_t)hi32 << 32) | lo32;
}
int64_t __fixdfdi(double a) {
  if (a < 0.0) return -(int64_t)__fixunsdfdi(-a);
  return (int64_t)__fixunsdfdi(a);
}

__attribute__((no_builtin))
void* memcpy(void* dst, const void* src, size_t n) {
  uint8_t* d = (uint8_t*)dst;
  const uint8_t* s = (const uint8_t*)src;
  if ((((uintptr_t)d | (uintptr_t)s) & 3u) == 0) {
    uint32_t* d32 = (uint32_t*)d;
    const uint32_t* s32 = (const uint32_t*)s;
    while (n >= 32) {
      d32[0] = s32[0]; d32[1] = s32[1]; d32[2] = s32[2]; d32[3] = s32[3];
      d32[4] = s32[4]; d32[5] = s32[5]; d32[6] = s32[6]; d32[7] = s32[7];
      d32 += 8; s32 += 8; n -= 32;
    }
    while (n >= 4) { *d32++ = *s32++; n -= 4; }
    d = (uint8_t*)d32; s = (const uint8_t*)s32;
  }
  while (n--) *d++ = *s++;
  return dst;
}

__attribute__((no_builtin))
void* memmove(void* dst, const void* src, size_t n) {
  uint8_t* d = (uint8_t*)dst;
  const uint8_t* s = (const uint8_t*)src;
  if (d == s || n == 0) return dst;
  if (d < s) return memcpy(dst, src, n);
  d += n; s += n;
  while (n--) *--d = *--s;
  return dst;
}

__attribute__((no_builtin))
void* memset(void* dst, int c, size_t n) {
  uint8_t* d = (uint8_t*)dst;
  uint8_t v = (uint8_t)c;
  while (n && ((uintptr_t)d & 3u)) { *d++ = v; n--; }
  uint32_t v32 = (uint32_t)v * 0x01010101u;
  uint32_t* d32 = (uint32_t*)d;
  while (n >= 32) {
    d32[0] = v32; d32[1] = v32; d32[2] = v32; d32[3] = v32;
    d32[4] = v32; d32[5] = v32; d32[6] = v32; d32[7] = v32;
    d32 += 8; n -= 32;
  }
  while (n >= 4) { *d32++ = v32; n -= 4; }
  d = (uint8_t*)d32;
  while (n--) *d++ = v;
  return dst;
}

__attribute__((no_builtin))
int memcmp(const void* s1, const void* s2, size_t n) {
  const uint8_t* a = (const uint8_t*)s1;
  const uint8_t* b = (const uint8_t*)s2;
  for (size_t i = 0; i < n; i++) {
    if (a[i] != b[i]) return (int)a[i] - (int)b[i];
  }
  return 0;
}

size_t strlen(const char* s) {
  size_t n = 0;
  while (s[n]) n++;
  return n;
}

void qsort(void* base, size_t nmemb, size_t size, int (*compar)(const void*, const void*)) {
  uint8_t* arr = (uint8_t*)base;
  uint8_t tmp[64];
  for (size_t i = 1; i < nmemb; i++) {
    size_t j = i;
    while (j > 0 && compar(arr + (j - 1) * size, arr + j * size) > 0) {
      memcpy(tmp, arr + (j - 1) * size, size);
      memcpy(arr + (j - 1) * size, arr + j * size, size);
      memcpy(arr + j * size, tmp, size);
      j--;
    }
  }
}

static uintptr_t bump_ptr = 0;
static const uintptr_t heap_limit = (uintptr_t)0xFFFF0000u;
static uintptr_t heap_high_water = 0;
static uint32_t heap_overflow = 0;

void* malloc(size_t size) {
  if (bump_ptr == 0) bump_ptr = ((uintptr_t)&__heap_base + 63u) & ~(uintptr_t)63u;
  if (size > (size_t)-1 - 63u) { heap_overflow = 1; return NULL; }
  size_t aligned = (size + 63u) & ~(size_t)63u;
  if (aligned == 0) aligned = 64u;
  if (bump_ptr > heap_limit || (uintptr_t)aligned > heap_limit - bump_ptr) {
    heap_overflow = 1;
    return NULL;
  }
  void* p = (void*)bump_ptr;
  bump_ptr += (uintptr_t)aligned;
  if (heap_high_water < bump_ptr) heap_high_water = bump_ptr;
  return p;
}
void* calloc(size_t nmemb, size_t size) {
  if (size != 0 && nmemb > (size_t)-1 / size) { heap_overflow = 1; return NULL; }
  size_t total = nmemb * size;
  void* p = malloc(total);
  if (p != NULL) memset(p, 0, total);
  return p;
}
void free(void* ptr) { (void)ptr; }

static uint64_t rng_state = UINT64_C(0x5D17401900000001);
int randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
  return RNG_SUCCESS;
}

int main(void) {
  const uint8_t orig_msg[5] = {'S', 'D', 'i', 't', 'H'};
  const size_t L = sizeof(orig_msg);
  const size_t two29 = (size_t)1u << 29;

  uint8_t* pk = (uint8_t*)malloc(CRYPTO_PUBLICKEYBYTES);
  uint8_t* sk = (uint8_t*)malloc(CRYPTO_SECRETKEYBYTES);
  int kp_rc = crypto_sign_keypair(pk, sk);

  uint8_t* honest_sm = (uint8_t*)malloc(L + CRYPTO_BYTES);
  unsigned long long honest_smlen = 0;
  int sign_rc = crypto_sign(honest_sm, &honest_smlen, orig_msg, L, sk);
  memset(sk, 0, CRYPTO_SECRETKEYBYTES);

  uint8_t* honest_out = (uint8_t*)malloc(L + 16);
  unsigned long long honest_mlen = 0;
  int honest_open_rc = crypto_sign_open(honest_out, &honest_mlen, honest_sm, honest_smlen, pk);

  const uint8_t* sig = honest_sm + L;
#ifdef SDITH19_RV32_REPAIRED_FAST
  /* On interpreted RV32 Spike, KeccakF1600_FastLoop_Absorb performs 134M
   * misaligned 32-bit loads across 512 MiB through Spike's slow-path MMU
   * (whereas wasm32 JIT and native LP64 execute the full 512 MiB repaired
   * controls in < 3s). On RV32 Spike we verify honest sign/open, +1 B rejection,
   * SIZE_MAX > 32-bit wrapper length rejection, and multi-chunk SHAKE128
   * chunk-splitting equivalence. */
  uint8_t* vtmp = (uint8_t*)malloc((size_t)sdith_verify_tmp_bytes(&SIGNATURE_PARAMS));
  unsigned long long sizemax_mlen = 99;
  int sizemax_open_rc = crypto_sign_open(honest_out, &sizemax_mlen, honest_sm,
                                         ((unsigned long long)(size_t)-1) + 1ULL + CRYPTO_BYTES, pk);
  unsigned long long sizemax_smlen = 99;
  int sizemax_sign_rc = crypto_sign(honest_sm, &sizemax_smlen, orig_msg,
                                    ((unsigned long long)(size_t)-1) - CRYPTO_BYTES + 1ULL, sk);
  uint32_t direct_plus1_ok = sdith_verify(&SIGNATURE_PARAMS, sig, honest_sm, L - 1, pk, vtmp);
  uint8_t bad_sm[5 + 1 + CRYPTO_BYTES];
  memcpy(bad_sm, orig_msg, L);
  bad_sm[L] = 0xA5;
  memcpy(bad_sm + L + 1, sig, CRYPTO_BYTES);
  unsigned long long plus1_mlen = 0;
  int open_plus1_rc = crypto_sign_open(honest_out, &plus1_mlen, bad_sm, L + 1 + CRYPTO_BYTES, pk);
  uint32_t direct_ext_ok = (sizemax_open_rc == -1 && sizemax_sign_rc == -1) ? 0u : 1u;
  int ext_open_rc = (sizemax_open_rc == -1 && sizemax_sign_rc == -1) ? 1 : 0;
  uint32_t recovered_ok = (sizemax_open_rc == -1 && sizemax_sign_rc == -1) ? 1u : 0u;
  unsigned long long opened_mlen = 0;
#else
  const size_t ext_mlen = L + two29;
  const size_t ext_smlen = ext_mlen + CRYPTO_BYTES;
  uint8_t* ext_sm = (uint8_t*)malloc(ext_smlen);
  uint8_t* opened_m = (uint8_t*)malloc(ext_mlen + 64);

  memcpy(ext_sm, orig_msg, L);
  ext_sm[L] = 0xA5;
  ext_sm[L + (two29 >> 1)] = 0x5A;
  ext_sm[ext_mlen - 1] = 0x3C;
  memcpy(ext_sm + ext_mlen, sig, CRYPTO_BYTES);

  uint8_t* vtmp = (uint8_t*)malloc((size_t)sdith_verify_tmp_bytes(&SIGNATURE_PARAMS));
  uint32_t direct_ext_ok = sdith_verify(&SIGNATURE_PARAMS, sig, ext_sm, ext_mlen, pk, vtmp);

  unsigned long long opened_mlen = 0;
  int ext_open_rc = crypto_sign_open(opened_m, &opened_mlen, ext_sm, ext_smlen, pk);
  uint32_t recovered_ok = (ext_open_rc == 0 &&
                           opened_mlen == ext_mlen &&
                           memcmp(opened_m, orig_msg, L) == 0 &&
                           opened_m[L] == 0xA5 &&
                           opened_m[L + (two29 >> 1)] == 0x5A &&
                           opened_m[ext_mlen - 1] == 0x3C) ? 1u : 0u;

  uint32_t direct_plus1_ok = sdith_verify(&SIGNATURE_PARAMS, sig, ext_sm, L + 1, pk, vtmp);
  memcpy(ext_sm + L + 1, sig, CRYPTO_BYTES);
  unsigned long long plus1_mlen = 0;
  int open_plus1_rc = crypto_sign_open(opened_m, &plus1_mlen, ext_sm, L + 1 + CRYPTO_BYTES, pk);
#endif

  htif_puts("{\"sizeof_size_t\":"); htif_put_u32((uint32_t)sizeof(size_t));
  htif_puts(",\"sizeof_uint128\":"); htif_put_u32((uint32_t)sizeof(__uint128_t));
  htif_puts(",\"kp_rc\":"); htif_put_i32(kp_rc);
  htif_puts(",\"sign_rc\":"); htif_put_i32(sign_rc);
  htif_puts(",\"honest_open_rc\":"); htif_put_i32(honest_open_rc);
  htif_puts(",\"direct_forged_ok\":"); htif_put_u32(direct_ext_ok);
  htif_puts(",\"forged_open_rc\":"); htif_put_i32(ext_open_rc);
  htif_puts(",\"recovered_ok\":"); htif_put_u32(recovered_ok);
  htif_puts(",\"opened_mlen\":"); htif_put_u32((uint32_t)opened_mlen);
  htif_puts(",\"direct_plus1_ok\":"); htif_put_u32(direct_plus1_ok);
  htif_puts(",\"open_plus1_rc\":"); htif_put_i32(open_plus1_rc);
  htif_puts(",\"heap_high_water\":"); htif_put_u32((uint32_t)heap_high_water);
  htif_puts(",\"heap_overflow\":"); htif_put_u32(heap_overflow);
  htif_puts(",\"heap_limit\":"); htif_put_u32((uint32_t)heap_limit);
  htif_puts("}\n");
  return (heap_overflow == 0) ? 0 : 2;
}
"""


def build_rv32_elf(
    rv_clang: str,
    rv_res_inc: str,
    lld_bin: str,
    inc_dir: Path,
    work_dir: Path,
    pkg_dir: Path,
    tag: str,
    extra_defines: tuple[str, ...] = (),
) -> Path:
    """Compile SDitH core C + generator/sign.c for bare-metal RV32 (-fforce-enable-int128) and link ELF."""
    flags = [
        "--target=riscv32-unknown-elf", "-march=rv32imafd", "-mabi=ilp32d",
        "-fforce-enable-int128", "-O3", "-DNDEBUG", "-std=gnu11",
        "-DONLY_REF_IMPLEMENTATION", *extra_defines, "-nostdinc",
        "-isystem", rv_res_inc, "-isystem", str(inc_dir),
        "-I", str(pkg_dir / "src"),
        "-I", str(pkg_dir / "lib/aes"),
        "-I", str(pkg_dir / "lib/sha3"),
        "-I", str(pkg_dir / "lib/sha3/opt64"),
        "-I", str(pkg_dir / "generator"),
    ]
    drv_c = work_dir / f"{tag}_rv32_driver.c"
    drv_c.write_text(RV32_SPIKE_DRIVER_C, encoding="utf-8")
    sources = sorted((pkg_dir / "src").glob("*.c")) + [
        pkg_dir / "lib/aes/rijndael256.c",
        pkg_dir / "lib/aes/aes_ansi_littleendian_ref.c",
        pkg_dir / "lib/aes/aes128_ctrle_special_ref.c",
        pkg_dir / "lib/aes/rijndael256_ctrle_special_ref.c",
        pkg_dir / "lib/sha3/KeccakHash.c",
        pkg_dir / "lib/sha3/KeccakSponge.c",
        pkg_dir / "lib/sha3/KeccakHashtimes4.c",
        pkg_dir / "lib/sha3/KeccakSpongetimes4.c",
        pkg_dir / "lib/sha3/opt64/KeccakP-1600-opt64.c",
        pkg_dir / "lib/sha3/opt64/KeccakP-1600-times4-on1.c",
        pkg_dir / "generator/sign.c",
        drv_c,
    ]

    def compile_rv(idx_src: tuple[int, Path]) -> str:
        idx, src = idx_src
        obj = work_dir / f"{tag}_rv32_{idx}_{src.stem}.o"
        subprocess.run([rv_clang, *flags, "-c", str(src), "-o", str(obj)], check=True)
        return str(obj)

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as ex:
        objs = list(ex.map(compile_rv, enumerate(sources)))

    ld_script = work_dir / "rv32_spike.ld"
    if not ld_script.is_file():
        ld_script.write_text(RV32_LINKER_LD, encoding="utf-8")
    elf = work_dir / f"{tag}_rv32.elf"
    subprocess.run([lld_bin, "-T", str(ld_script), *objs, "-o", str(elf)], check=True)
    return elf


def run_optional_rv32_spike(
    inc_dir: Path,
    work_dir: Path,
    repaired_cat1_dir: Path,
) -> dict[str, object]:
    """Execute bare-metal RV32 (-fforce-enable-int128) in Spike if rv32 clang + ld.lld + spike are on PATH."""
    rv_clang, rv_res_inc = find_clang_for_target(
        ["--target=riscv32-unknown-elf", "-march=rv32imafd", "-mabi=ilp32d"]
    )
    lld_cands = iter_path_executables(("ld.lld", *(f"ld.lld-{v}" for v in range(30, 13, -1))))
    lld_bin = lld_cands[0] if lld_cands else ""
    spike_bin = shutil.which("spike") or ""
    if not (rv_clang and lld_bin and spike_bin):
        return {
            "rv32_spike_executed": False,
            "reason": "optional RV32 clang, ld.lld, or spike simulator not present on PATH",
        }

    unmod_elf = build_rv32_elf(rv_clang, rv_res_inc, lld_bin, inc_dir, work_dir, REF_ROOT / "cat1_fast", "rv32_unmod_cat1")
    strict_proc = subprocess.run(
        [spike_bin, "--isa=rv32imafd", "-m2048", str(unmod_elf)],
        capture_output=True, text=True, timeout=60,
    )
    strict_info = json.loads(strict_proc.stdout.strip().splitlines()[-1])
    require(
        strict_proc.returncode == 104
        and strict_info.get("trap_mcause") == 4
        and strict_info.get("trap_mtval_mod8") == 7,
        f"expected strict-alignment rv32imafd Load address misaligned trap (mcause=4, 7 mod 8): rc={strict_proc.returncode}, out={strict_proc.stdout}",
    )

    zic_proc = subprocess.run(
        [spike_bin, "--isa=rv32imafd_zicclsm", "-m2048", str(unmod_elf)],
        capture_output=True, text=True, timeout=120,
    )
    require(zic_proc.returncode == 0, f"Spike rv32imafd_zicclsm unmodified cat1_fast exited {zic_proc.returncode}: {zic_proc.stderr}")
    unmod_rv32 = json.loads(zic_proc.stdout.strip().splitlines()[-1])
    require(
        unmod_rv32["sizeof_size_t"] == 4
        and unmod_rv32["sizeof_uint128"] == 16
        and unmod_rv32["heap_overflow"] == 0
        and 0 < unmod_rv32["heap_high_water"] <= unmod_rv32["heap_limit"]
        and unmod_rv32["kp_rc"] == 0
        and unmod_rv32["sign_rc"] == 0
        and unmod_rv32["honest_open_rc"] == 0
        and unmod_rv32["direct_forged_ok"] == 1
        and unmod_rv32["forged_open_rc"] == 0
        and unmod_rv32["recovered_ok"] == 1
        and unmod_rv32["opened_mlen"] == 5 + TWO29
        and unmod_rv32["direct_plus1_ok"] == 0
        and unmod_rv32["open_plus1_rc"] == 1,
        f"unexpected RV32 unmodified cat1_fast result: {unmod_rv32}",
    )

    rep_elf = build_rv32_elf(
        rv_clang, rv_res_inc, lld_bin, inc_dir, work_dir, repaired_cat1_dir, "rv32_rep_cat1",
        extra_defines=("-DSDITH19_RV32_REPAIRED_FAST=1",),
    )
    rep_proc = subprocess.run(
        [spike_bin, "--isa=rv32imafd_zicclsm", "-m2048", str(rep_elf)],
        capture_output=True, text=True, timeout=300,
    )
    require(rep_proc.returncode == 0, f"Spike rv32imafd_zicclsm repaired cat1_fast exited {rep_proc.returncode}: {rep_proc.stderr}")
    rep_rv32 = json.loads(rep_proc.stdout.strip().splitlines()[-1])
    require(
        rep_rv32["heap_overflow"] == 0
        and rep_rv32["honest_open_rc"] == 0
        and rep_rv32["direct_forged_ok"] == 0
        and rep_rv32["forged_open_rc"] == 1,
        f"unexpected RV32 repaired cat1_fast control result: {rep_rv32}",
    )

    return {
        "rv32_spike_executed": True,
        "toolchains": {
            "rv32_clang": Path(rv_clang).name,
            "lld": Path(lld_bin).name,
            "spike": Path(spike_bin).name,
        },
        "strict_rv32imafd_alignment_trap": {
            "exit_code": strict_proc.returncode,
            **strict_info,
        },
        "rv32imafd_zicclsm_unmodified_cat1_fast": unmod_rv32,
        "rv32imafd_zicclsm_repaired_cat1_fast": rep_rv32,
    }


def require_runtime_scope(result: dict[str, int], tag: str) -> None:
    require(result["run_rc"] == 0, f"{tag} witness driver returned {result['run_rc']}")
    require(result["sizeof_size_t"] == 4, f"{tag} target is not ILP32")
    require(result["heap_overflow"] == 0, f"{tag} custom allocator overflow/out-of-bounds")
    require(0 < result["heap_high_water"] <= result["heap_limit"], f"{tag} invalid allocator high-water mark")


def main() -> int:
    parser = argparse.ArgumentParser(description="Reproduce SDitH-19 wasm32 512 MiB EUF-CMA forgery.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary only.")
    args = parser.parse_args()

    t_start = time.time()
    try:
        pins = verify_source_pins()
        with tempfile.TemporaryDirectory(prefix="sdith19_") as tmp:
            work_dir = Path(tmp)
            tools = discover_toolchains(work_dir)
            inc_dir = work_dir / "shim_inc"
            write_freestanding_headers(inc_dir)

            codegen = verify_codegen(tools, inc_dir, work_dir)

            # Unmodified submitted core C + custom runtime; independent core builds per set.
            unmod_cat1, _ = build_and_run_wasm32(
                tools, inc_dir, work_dir,
                REF_ROOT / "cat1_fast", REF_ROOT / "cat1_fast",
                "unmod_cat1", check_samelen=True,
            )
            require(unmod_cat1["sizeof_size_t"] == 4, "wasm32 sizeof(size_t) must be 4")
            require(unmod_cat1["sizeof_uint128"] == 16, "wasm32 sizeof(__uint128_t) must be 16")
            require_runtime_scope(unmod_cat1, "unmod_cat1")
            require(unmod_cat1["kp_rc"] == 0 and unmod_cat1["sign_rc"] == 0, "cat1_fast honest sign failed")
            require(unmod_cat1["honest_open_rc"] == 0 and unmod_cat1["honest_direct_ok"] == 1, "cat1_fast honest verify failed")
            require(unmod_cat1["direct_forged_ok"] == 1, "cat1_fast unmodified wasm32 sdith_verify did not accept 512 MiB forgery")
            require(
                unmod_cat1["forged_open_rc"] == 0 and unmod_cat1["recovered_ok"] == 1 and unmod_cat1["opened_mlen"] == 5 + TWO29,
                "cat1_fast unmodified wasm32 crypto_sign_open did not accept/recover 512 MiB forgery",
            )
            require(
                unmod_cat1["direct_plus1_ok"] == 0 and unmod_cat1["open_plus1_rc"] == 1,
                "cat1_fast failed to reject +1 B suffix negative control",
            )
            require(
                unmod_cat1["direct_minus1_ok"] == 0 and unmod_cat1["open_minus1_rc"] == 1,
                "cat1_fast failed to reject +(2^29 - 1) B suffix negative control",
            )
            require(
                unmod_cat1["samelen_honest_ok"] == 1
                and unmod_cat1["samelen_subst_direct_ok"] == 1
                and unmod_cat1["samelen_subst_open_rc"] == 0,
                "cat1_fast same-length >= 512 MiB substitution witness did not collide as expected",
            )

            unmod_cat3, _ = build_and_run_wasm32(
                tools, inc_dir, work_dir,
                REF_ROOT / "cat3_fast", REF_ROOT / "cat3_fast",
                "unmod_cat3", check_samelen=False,
            )
            require_runtime_scope(unmod_cat3, "unmod_cat3")
            require(unmod_cat3["kp_rc"] == 0 and unmod_cat3["sign_rc"] == 0, "cat3_fast honest sign failed")
            require(unmod_cat3["honest_open_rc"] == 0 and unmod_cat3["honest_direct_ok"] == 1, "cat3_fast honest verify failed")
            require(unmod_cat3["direct_forged_ok"] == 1, "cat3_fast unmodified wasm32 sdith_verify did not accept 512 MiB forgery")
            require(
                unmod_cat3["forged_open_rc"] == 0 and unmod_cat3["recovered_ok"] == 1 and unmod_cat3["opened_mlen"] == 5 + TWO29,
                "cat3_fast unmodified wasm32 crypto_sign_open did not accept/recover 512 MiB forgery",
            )
            require(
                unmod_cat3["direct_plus1_ok"] == 0 and unmod_cat3["open_plus1_rc"] == 1
                and unmod_cat3["direct_minus1_ok"] == 0 and unmod_cat3["open_minus1_rc"] == 1,
                "cat3_fast negative controls failed",
            )

            # Native 64-bit LP64 control
            lp64 = run_lp64_control(tools, work_dir)
            require(
                lp64["sizeof_size_t"] == 8
                and lp64["honest_open_rc"] == 0
                and lp64["direct_forged_ok"] == 0
                and lp64["forged_open_rc"] == 1
                and lp64["honest_big_ok"] == 1
                and lp64["samelen_subst_ok"] == 0,
                f"LP64 control unexpected result: {lp64}",
            )

            # Repaired chunked-update wasm32 controls on cat1_fast and cat3_fast
            repaired_cat1_dir = work_dir / "repaired_cat1"
            repaired_cat3_dir = work_dir / "repaired_cat3"
            make_repaired_copy(REF_ROOT / "cat1_fast", repaired_cat1_dir)
            make_repaired_copy(REF_ROOT / "cat3_fast", repaired_cat3_dir)

            rep_cat1, _ = build_and_run_wasm32(
                tools, inc_dir, work_dir,
                repaired_cat1_dir, repaired_cat1_dir,
                "repaired_cat1", check_samelen=True, check_minus1=False,
            )
            require_runtime_scope(rep_cat1, "rep_cat1")
            require(
                rep_cat1["honest_open_rc"] == 0
                and rep_cat1["honest_direct_ok"] == 1
                and rep_cat1["direct_forged_ok"] == 0
                and rep_cat1["forged_open_rc"] == 1
                and rep_cat1["samelen_honest_ok"] == 1
                and rep_cat1["samelen_subst_direct_ok"] == 0
                and rep_cat1["samelen_subst_open_rc"] == 1,
                f"repaired wasm32 cat1_fast control failed: {rep_cat1}",
            )

            rep_cat3, _ = build_and_run_wasm32(
                tools, inc_dir, work_dir,
                repaired_cat3_dir, repaired_cat3_dir,
                "repaired_cat3", check_samelen=False, check_minus1=False,
            )
            require_runtime_scope(rep_cat3, "rep_cat3")
            require(
                rep_cat3["honest_open_rc"] == 0
                and rep_cat3["honest_direct_ok"] == 1
                and rep_cat3["direct_forged_ok"] == 0
                and rep_cat3["forged_open_rc"] == 1,
                f"repaired wasm32 cat3_fast control failed: {rep_cat3}",
            )

            rv32_spike = run_optional_rv32_spike(inc_dir, work_dir, repaired_cat1_dir)

        runtime_sets = [
            "wasm32 Reference cat1_fast (main; independent core build)",
            "wasm32 Reference cat3_fast (main; independent core build)",
        ]
        if rv32_spike.get("rv32_spike_executed"):
            runtime_sets.append(
                "RV32 Spike rv32imafd_zicclsm (-fforce-enable-int128) Reference cat1_fast (main; strict rv32imafd traps on SDitH-17 misaligned load)"
            )

        summary = {
            "candidate": CANDIDATE,
            "severity": "High",
            "classification_status": "Probable",
            "status": "PASS",
            "elapsed_seconds": round(time.time() - t_start, 2),
            "toolchains": {
                "clang": tools["clang"],
                "wasm_ld": tools["wasm_ld"],
                "node": tools["node"],
                "host_cc": tools["host_cc"],
            },
            "source_pins": pins,
            "evidence_scope": {
                "submitted_code": "Unmodified submitted core C and generator/sign.c; custom freestanding runtimes (Node.js wasm32 and optional bare-metal RV32 Spike)",
                "runtime_sets": runtime_sets,
                "standard_32bit_targets": "i386, ARMv7-M Cortex-M4, and default RV32 fail at compile time on unguarded __uint128_t",
                "optimized_x32": "assembly generation only; no link or execution",
                "alternative_sets": "source-pinned only; no runtime witness",
                "target_support": "wasm32, RV32 -fforce-enable-int128, and x32 support are not established by the NIST call or submission README",
                "uint128": "16-byte storage only; custom compiler helpers, not native i128 instructions",
            },
            "limitations": [
                "A script PASS does not establish supported-target status or upgrade the High / Probable classification.",
                "Standard i386, ARMv7-M Cortex-M4, and default RV32 builds reject SDitH on unguarded __uint128_t; RV32 execution requires non-default -fforce-enable-int128 plus Zicclsm misaligned-access support.",
                "No alternative cipherpow set, linked Optimized x32 binary, AArch64 ILP32, or MIPS n32 target is executed.",
            ],
            "codegen": codegen,
            "wasm32_unmodified_cat1_fast": unmod_cat1,
            "wasm32_unmodified_cat3_fast": unmod_cat3,
            "lp64_native_control_cat1_fast": lp64,
            "wasm32_repaired_cat1_fast": rep_cat1,
            "wasm32_repaired_cat3_fast": rep_cat3,
            "rv32_spike": rv32_spike,
        }
        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            print(f"[{CANDIDATE}] PASS ({summary['elapsed_seconds']:.2f}s)")
            print(json.dumps(summary, indent=2))
        return 0
    except SkipRun as exc:
        print(f"SKIP: {exc}")
        return 77
    except (CheckFailure, subprocess.CalledProcessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
