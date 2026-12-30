#!/usr/bin/env python3
"""Reproduce UOV-6: compiler-induced secret branches in UOV GF(16)/GF(256) arithmetic and measured Clang signing timing channel.

The scalar-by-vector multiplications ``gf256v_mul_u32`` and ``gf16v_mul_u32``
(``gf16.h``; ``gf256v_mul_u64`` and ``gf16v_mul_u64`` in ``gf16_u64.h`` of the
amd64 tree) are written as branch-free C: ``r32 ^= (a32) * ((b32 >> k) & 1);``.
The review of 2026-11-15 (clang 21.1.8, gcc 15.2.0, Valgrind 3.26.0, x86-64)
states that clang at -O2 and -O3 vectorises the calling loop and emits one
conditional jump per bit of the multiplier ``b`` in the reference and amd64
trees, and that x86-64 gcc -O2/-O3, clang -O1 and the AVX2 tree do not.  During
signing the multiplier is a vinegar element (``ov.c:138``, ``ov.c:141``) or an
elimination pivot inverse or row multiplier (``ov.c:146``, ``ov.c:156``).  On
2026-12-16, a dudect-style fixed-vs-random timing measurement confirmed a
replicated one-attempt signing timing channel on Reference ``Ip`` and ``Is``
under ``clang -O3`` that disappears under x86-64 ``gcc -O3`` and under
``clang -O3`` with value barriers (pqov PR #70 style) in ``gf16.h`` /
``blas_u32.h``.

Separately, external reporter Bhabani Sankar Das (``@007bsd``,
``ngcc-harness#538``) supplies ``ppc64le`` GCC 15.2 ``-O3`` static Ip evidence
and QEMU Ip/III differentials for secret ``g0``/``swap`` branches in the
15-iteration extended-GCD inverse ``gf256_inv`` (``gf16.h:117-148``, called on
the secret Gaussian-elimination pivot at ``blas_matrix_ref.c:228``). The other
GF(256) variants are source-derived scope; V and ``-O2`` were not demonstrated.
``GF(16)`` ``Is`` is outside the ``gf256_inv`` defect, not universally unaffected.
The local barrier used here is a hand-written PR #70-style analogue, not the
authenticated upstream patch or merge.

This script

1. checks the cited source lines against pinned SHA-256 values (the four
   multiplication functions and ``gf256_inv`` are branch-free C as quoted across
   all 12 ``Reference_Implementation`` and 12 ``Optimized_Implementation/amd64``
   directories, separating the 9 ``GF(256)`` ``Ip/III/V`` variants calling
   ``gf256_inv`` at ``blas_matrix_ref.c:228`` from the 3 ``GF(16)`` ``Is``
   variants calling ``gf16_inv`` at ``blas_matrix_ref.c:106``; ``ov.c`` and the
   callers pass the operands named);
2. compiles the reference ``blas_matrix_ref.c`` of uov-Ip and uov-Is with a
   host clang (-O1, -O2, -O3) and with gcc (-O2, -O3) and counts, with
   ``objdump -d -l``, instruction pairs "``test $<single bit>,<operand>``
   directly followed by ``je``/``jne``", in total and where the DWARF line of
   the pair lies inside a multiplication function; also verifies across all 18
   ``GF(256)`` directories in ``Reference_Implementation`` and
   ``Optimized_Implementation/amd64`` that x86-64 ``gcc -O3`` emits ``0``
   conditional branches attributed to ``gf16.h:117-148``. If the ppc64le cross
   tools are installed, it checks only ``-O3`` Reference Ip/III/V, amd64 Ip,
   Is, and the local-analogue control; otherwise that optional extension is a
   visible ``PASS_WITH_SKIP``, with the external report clearly separated;
3. builds the unmodified uov-Ip and uov-Is signers (no submitted build file is
   run) with a small embedded driver whose ``randombytes`` can mark its output
   undefined for Valgrind Memcheck, signs once, and classifies every Memcheck
   report by its innermost frame and by its ``ov_sign_core`` frame.  Taint
   modes: ``sign`` (the review's harness: whole secret key and all signing
   randomness undefined; the released signature is declassified before
   verification), ``seed`` (only the 32-byte secret seed undefined, the salt
   stays defined), ``clean`` (nothing undefined; harness control).  In ``seed``
   mode the vector operand of the product at ``ov.c:138`` (the key part S) is
   defined, so a report there depends on the multiplier alone.  For the clang
   builds every reported address is looked up in the disassembly: it must be a
   conditional jump that uses the flags of a single-bit ``test`` (the test is
   directly before the jump, or separated from it only by moves, ``lea``,
   ``nop``, ``pxor`` or ``pshufd``, which leave the flags unchanged);
4. records the ``CC`` line of the submitted Makefiles as a source fact.  No
   Makefile is run;
5. runs an x86-64 Linux ``rdtsc``/``lfence`` one-attempt signing timing witness
   on Reference ``Ip`` (``N=5,000`` calls per run) and ``Is`` (``N=7,000``
   calls per run) x 2 independent seeds ``0x55A6E001`` and ``0x55A6E002``,
   strictly sequentially on one pinned CPU via ``os.sched_setaffinity``
   (exiting 77 SKIP if single-CPU pinning cannot be established), using a local
   SHAKE shim over the submission's ``fips202.c`` (not the default OpenSSL
   backend) to count ``EVP_MD_CTX_copy`` and isolate one-attempt calls
   (``AUX1``, excluding UOV-1 retries). It requires finite statistics and at
   least 100 samples per class, checks every warm-up/measured signing return
   after ``t1``, and uses direct contrasts ``abs(t_T or PC) -
   max(abs(t_NC1),abs(t_NC2)) > 2`` in addition to ``|t| > 4.5``. ``NC2`` is
   the local PR #70-style analogue with zero targeted ``objdump`` pairs.
   Separate detached ``crypto_sign_verify`` correctness mode requires matching
   T/NC1/NC2 signature hashes and tamper rejection; no verifier runs in a
   timed region.

Controls: the gcc -O2/-O3 and clang -O1 builds of the same sources, and the
clang -O3 build of the AVX2 tree (run only if the host CPU has AVX2 and
AES-NI), report nothing but the known retry branch ``if ( !l1_succ )`` at
``ov.c:150`` / ``ov.c:160`` (UOV-1); the untainted clang -O3 run reports
nothing; ``NC1`` and ``NC2`` show no signing timing channel while ``PC`` is
detected on both seeds for both ``Ip`` and ``Is``.

Limits: whole-call signing timing only on Reference ``Ip`` and ``Is``; key
generation was not confirmed and no key recovery is shown.  The same branches
on the oil solution (``ov.c:153``, ``163``, ``182``) concern a value the
signature releases and are counted separately.  Only classic uov-Ip and uov-Is
signing is run (reference tree, plus uov-Ip of the amd64 and AVX2 trees for
taint); key generation, III/V, compressed key formats, GFNI and NEON trees,
other architectures and other compilers are not covered.

``source_sha256`` lists the cited files, and for every compiled directory one
entry ``<directory>/*``: the SHA-256 of the output of ``sha256sum *`` run in
that directory with ``LC_ALL=C``.

Exit status: 0 PASS or PASS_WITH_SKIP (optional ppc64le/AVX2 evidence unavailable),
1 FAIL, 77 SKIP (not x86-64 Linux, ``sched_setaffinity``
unavailable or single-CPU pinning refused, no host-targeting clang-21..clang-15
or clang, no gcc, no objdump, no working Valgrind, or no ``valgrind/memcheck.h``
/ OpenSSL development files).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HERE = Path(__file__).resolve().parent
SCHEME = HERE.name
SUBMISSION = "submission/UOV-R3"
REF = f"{SUBMISSION}/Reference_Implementation"
OPT = f"{SUBMISSION}/Optimized_Implementation"

CANDIDATE = "UOV-6"
EVIDENCE = (
    "Local objdump/Valgrind witnesses cover Reference Ip/Is and amd64 Ip representatives; "
    "all 24 Reference/amd64 directories are source-pinned, not all executed. Sequential "
    "single-CPU x86-64 Clang -O3 timing on Reference Ip/Is uses direct T/PC contrasts against "
    "NC1/NC2, finite statistics with at least 100 samples per class, checked signing returns, "
    "and detached crypto_sign_verify correctness/tamper controls with matching T/NC1/NC2 "
    "signature hashes. Timing uses a local fips202.c SHAKE shim, not the default OpenSSL backend. "
    "The NC2 barrier is a hand-written local PR #70-style analogue, not an authenticated upstream "
    "diff. ppc64le evidence is external GCC 15.2 -O3 static Ip plus QEMU Ip/III evidence; the "
    "optional local cross-check is -O3 only and otherwise SKIP. No ppc64le -O2, V execution, "
    "hardware timing, universal compiler exclusion, or key recovery is claimed."
)
EVIDENCE_WITHOUT_AVX2 = EVIDENCE + " Optional AVX2 taint control: SKIP on this host."

SIGNATURES = 1
JOBS = min(12, os.cpu_count() or 4)
TIMING_CALLS = {"Ip": 5000, "Is": 7000}
TIMING_SEEDS = ("0x55A6E001", "0x55A6E002")
TIMING_PC_K = {"Ip": 5000, "Is": 5000}
TIMING_T_THRESHOLD = 4.5
TIMING_CONTRAST_MARGIN = 2.0
TIMING_MIN_CLASS = 100

# tree -> directory, extra compiler flags, files that hold the multiplication
# and its inlined callers.
TREES = {
    "ref": {"path": REF, "arch": [], "mul_files": ("gf16.h", "blas_u32.h")},
    "amd64": {"path": f"{OPT}/amd64", "arch": [],
              "mul_files": ("gf16_u64.h", "blas_u64.h", "gf16.h", "blas_u32.h")},
    "avx2": {"path": f"{OPT}/avx2", "arch": ["-mavx2", "-maes"],
             "mul_files": ("gf16_u64.h", "blas_u64.h", "gf16.h", "blas_u32.h")},
}

# Every compiled directory: (number of files, SHA-256 of its `sha256sum *` listing).
SET_DIGESTS = {
    "ref/Ip": (35, "aaa928be69731067894fd42daa87617fe00e6cad798fb7041ebec315971cf998"),
    "ref/Is": (35, "599c29d4d84b7cf433ef8eabfb08b745708e679263bf7d1c86895d136a25dd91"),
    "amd64/Ip": (37, "05df1c6908f5f1728b3429aea5f4dd352e673558958cd0bc1ab598acfd87e0f8"),
    "avx2/Ip": (51, "e110dd329306a7a636da799de7e84f001ff45896f8c9fdc14cb9cb2b2b31b5c0"),
}

GF16_H = "9da7342eaf703de6710d93fc6c761ffb2181d8e9621c4ae7a9aa95fdf0be8001"
GF16_U64_H = "adb0b12e64bbbc3174266a3266dd0cbd2c790926cd3c1a94cb61cf42bb08d0c6"
OV_C = "863e59ecf3838fa8643c3a65e0bfa8cb86eeefaec7a31f1260767b2a7444affc"
BLAS_MATRIX_REF_C = "9c7dda6195a6b290396a9897e52821f893502e0b269e2610016ecfb560bfbcf1"
BLAS_U32_H = "a34d9b48ad46d43cae5af6eb6e12a2f4e2d81007665178b3e54f5ec1c40f89ad"
RNG_H = "81209b4388f6171e71b2885fbdaf239435342d2621be3c3cfd34a50374bbc959"
MAKEFILE_REF = "9929bbe4c276f90f2f04741a0ba6ea042a29f64964433d7ba4401194e3dc8cc5"

GF256_SETS = (
    "Ip", "Ip_pkc", "Ip_pkc_skc",
    "III", "III_pkc", "III_pkc_skc",
    "V", "V_pkc", "V_pkc_skc",
)
GF16_SETS = ("Is", "Is_pkc", "Is_pkc_skc")
ALL_SETS = GF256_SETS + GF16_SETS

# Cited files (paths relative to this script's directory).
FILE_SHA256 = {
    f"{REF}/Ip/gf16.h": GF16_H,
    f"{REF}/Ip/blas_u32.h": BLAS_U32_H,
    f"{REF}/Ip/blas_matrix_ref.c": BLAS_MATRIX_REF_C,
    f"{REF}/Ip/ov.c": OV_C,
    f"{REF}/Ip/config.h": "3e78b48229f000ff753a8d4d745d4a7241c260c6eca1c551bfca6c9fedd9195f",
    f"{REF}/Ip/params.h": "37246e6fb555f600df1d0865a60a8ad5c60cd8c7331103e0f81c9a827cdfe919",
    f"{REF}/Is/gf16.h": GF16_H,
    f"{REF}/Is/blas_u32.h": BLAS_U32_H,
    f"{REF}/Is/blas_matrix_ref.c": BLAS_MATRIX_REF_C,
    f"{REF}/Is/ov.c": OV_C,
    f"{REF}/Is/params.h": "fad4bf5765ae92b7010c6305ce484d4bfb2ecfdadd8294b63adc7e3db68629e2",
    f"{REF}/nistkat/rng.h": RNG_H,
    f"{REF}/Makefile": MAKEFILE_REF,
    f"{OPT}/amd64/Ip/gf16_u64.h": "adb0b12e64bbbc3174266a3266dd0cbd2c790926cd3c1a94cb61cf42bb08d0c6",
    f"{OPT}/amd64/Ip/blas_u64.h": "1c0e162f7be45bad00014267ae9584edbf44945a0f9d88109a81756001edff91",
    f"{OPT}/amd64/Ip/blas_matrix_ref.c": BLAS_MATRIX_REF_C,
    f"{OPT}/amd64/Ip/ov.c": OV_C,
    f"{OPT}/amd64/Ip/config.h": "36b8a4814152cf29aea44d1a9395dce6569b19b63b61230bd7a13c99d3cfd6d8",
    f"{OPT}/amd64/nistkat/rng.h": RNG_H,
    f"{OPT}/amd64/Makefile": MAKEFILE_REF,
    f"{OPT}/avx2/Ip/ov.c": OV_C,
    f"{OPT}/avx2/Ip/config.h": "d8fe5704694e542e96e6cb38f705503624674f068de1a0df6cfe52e75d0615b0",
    f"{OPT}/avx2/nistkat/rng.h": RNG_H,
    f"{OPT}/avx2/Makefile": "ff1124ba345876061e715874decccdb0df99d46cbdb50e2afa985d7479fd6eb9",
    f"{OPT}/gfni/Makefile": "b01a24b9fac814202d6e94483874034de39c7f0c2c6c805ff3420acd396d7216",
    f"{OPT}/neon/Makefile": "d887928e4f8f2b2885224b4432cca0618bf5bcb632f64c41d6e8ce7ec1c583e5",
}

# The multiplication functions.  Line numbers are 1-based and are those of the
# pinned files: (function, first line, last line, line of the bit-0 statement,
# number of multiplier bits, word type, result variable, operand variable).
# The statement for bit k >= 1 is five lines after the one for bit k - 1.
MUL_SOURCE = {
    f"{REF}/Ip/gf16.h": [
        ("gf16v_mul_u32", 183, 206, 187, 4, "uint32_t", "r32", "a32"),
        ("gf256v_mul_u32", 251, 293, 255, 8, "uint32_t", "r32", "a32"),
    ],
    f"{OPT}/amd64/Ip/gf16_u64.h": [
        ("gf16v_mul_u64", 30, 53, 35, 4, "uint64_t", "r64", "a64"),
        ("gf256v_mul_u64", 98, 141, 103, 8, "uint64_t", "r64", "a64"),
    ],
}
MUL_RANGES = {
    Path(rel).name: [(first, last) for _, first, last, *_ in functions]
    for rel, functions in MUL_SOURCE.items()
}

# Lines the review cites for the operands (compared with whitespace removed).
CITED_LINES = {
    f"{REF}/Ip/ov.c": {
        85: "gfmat_prod( mat_l1, S, _O * _O_BYTE, _V, vinegar );",
        97: "int ov_sign_core( uint8_t *signature, const sk_t *sk, const uint8_t *message, size_t mlen ) {",
        121: "hash_update(&h_vinegar_copy, sk->sk_seed, LEN_SKSEED );   // H(M||salt||sk_seed ...",
        130: "hash_final_digest( vinegar, _V_BYTE, &h_vinegar);   // H(M||salt||sk_seed||ctr)",
        138: "ov_calc_l1_mat( mat_l1, sk, vinegar );",
        141: "batch_quad_trimat_eval( r_l1_F1, sk->P1, vinegar, _V, _O_BYTE );",
        146: "unsigned l1_succ = gf256mat_gaussian_elim(mat_l1, r_l1_F1, _O);",
        150: "if ( !l1_succ ) {",
        153: "gf256mat_back_substitute(r_l1_F1, mat_l1, _O);",
        156: "unsigned l1_succ = gf16mat_gaussian_elim(mat_l1, r_l1_F1, _O);",
        160: "if ( !l1_succ ) {",
        163: "gf16mat_back_substitute(r_l1_F1, mat_l1, _O);",
        179: "memcpy( w + _V_BYTE, x_o1, _O_BYTE );",
        182: "gfmat_prod(y, sk->O, _V_BYTE, _O, x_o1 );",
    },
    f"{REF}/Ip/blas_matrix_ref.c": {
        106: "pivot = gf16_inv( pivot );",
        107: "gf16v_mul_scalar( ai + i_start, pivot, w_byte - i_start );",
        110: "gf16v_madd( aj + i_start, ai + i_start, gf16v_get_ele(aj, idx), w_byte - i_start );",
        201: "gf256v_madd(c, matA, b[i], n_A_vec_byte);",
        228: "pivot = gf256_inv( pivot );",
        229: "gf256v_mul_scalar( ai + i_start, pivot, w - i_start );",
        232: "gf256v_madd( aj + i_start, ai + i_start, aj[idx], w - i_start );",
    },
    f"{REF}/Ip/gf16.h": {
        55: "static inline uint8_t gf16_inv(uint8_t a) {",
        57: "uint8_t a2 = gf16_squ(a);",
        61: "return gf16_mul(a8, a6);",
        115: "#define _GFINV_EXTGCD_",
        117: "static inline uint8_t gf256_inv(uint8_t a) {",
        128: "for (int i = 0; i < 15; i++) {",
        129: "uint16_t g0 = (g >> 8) & 1;",
        131: "uint16_t swap = (minus_delta >> 15) & g0; // >>15 -> get sign bit",
        135: "delta = swap * (minus_delta << 1) + delta + 1;",
        139: "g ^= (f * g0);",
        140: "f ^= (f_g) * swap;",
        143: "r ^= (v * g0);",
        144: "v ^= (v_r) * swap;",
        148: "}",
        149: "return v & 0xff;",
    },
    f"{REF}/Ip/blas_u32.h": {
        122: "ax[0] = gf16v_mul_u32( ax[0], gf16_b );",
        188: "ax[0] = gf256v_mul_u32( ax[0], b );",
        257: "cx[0] ^= gf16v_mul_u32( ax[0], gf16_b );",
        325: "cx[0] ^= gf256v_mul_u32( ax[0], gf256_b );",
        365: "_store_u32( accu_c, _load_u32(accu_c) ^ gf256v_mul_u32( _load_u32(a), gf256_b ) );",
    },
    f"{OPT}/amd64/Ip/blas_u64.h": {
        206: "ax[0] = gf256v_mul_u64( ax[0], gf256_b );",
        343: "cx[0] ^= gf256v_mul_u64( ax[0], gf256_b );",
        380: "_store_u64( accu_c, _load_u64(accu_c) ^ gf256v_mul_u64( _load_u64(a), gf256_b ) );",
    },
}

MAKEFILES = [f"{REF}/Makefile", f"{OPT}/amd64/Makefile", f"{OPT}/avx2/Makefile",
             f"{OPT}/gfni/Makefile", f"{OPT}/neon/Makefile"]

# ov.c lines (frame of ov_sign_core) by parameter set.
RETRY_LINE = {"Ip": 150, "Is": 160}            # if ( !l1_succ ): UOV-1
SECRET_LINES = {"Ip": (138, 141, 146), "Is": (138, 141, 156)}   # vinegar, elimination
RELEASED_LINES = {"Ip": (153, 182), "Is": (163, 182)}           # oil solution

# (tree, set, compiler, optimisation flag)
OBJECT_PLAN = [("ref", set_name, compiler, opt)
               for set_name in ("Ip", "Is")
               for compiler, opt in (("clang", "-O1"), ("clang", "-O2"), ("clang", "-O3"),
                                     ("gcc", "-O2"), ("gcc", "-O3"))]

# (tree, set, compiler, optimisation flag, taint modes)
TAINT = {
    "sign": "whole secret key and all signing randomness (salt) undefined",
    "seed": "only the 32-byte secret seed sk[0..32] undefined",
    "clean": "nothing undefined (harness control)",
}
TAINT_PLAN = [
    ("ref", "Ip", "clang", "-O3", ("sign", "seed", "clean")),
    ("ref", "Ip", "clang", "-O2", ("sign",)),
    ("ref", "Ip", "clang", "-O1", ("sign",)),
    ("ref", "Ip", "gcc", "-O2", ("sign", "seed")),
    ("ref", "Ip", "gcc", "-O3", ("sign",)),
    ("ref", "Is", "clang", "-O3", ("sign",)),
    ("ref", "Is", "gcc", "-O2", ("sign",)),
    ("amd64", "Ip", "clang", "-O3", ("sign",)),
    ("amd64", "Ip", "gcc", "-O2", ("sign",)),
]
AVX2_JOB = ("avx2", "Ip", "clang", "-O3", ("sign",))

DRIVER_C = r"""
/* Memcheck taint driver for the UOV signer (reproducer harness, not submission
 * code).  randombytes() replaces nistkat/rng.c: a deterministic xorshift
 * stream whose output is marked undefined while taint_rng is set. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "api.h"

static int taint_rng = 0;
static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static uint8_t rng_next(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return (uint8_t)(rng_state >> 24);
}

int randombytes(unsigned char *x, unsigned long long xlen) {
    unsigned long long i;
    for (i = 0; i < xlen; i++) x[i] = rng_next();
    if (taint_rng) VALGRIND_MAKE_MEM_UNDEFINED(x, xlen);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "sign";
    int iters = argc > 2 ? atoi(argv[2]) : 1;
    static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    unsigned char m[33] = "ctgrind message for taint testing";
    unsigned long long mlen = sizeof m, smlen = 0, m2len = 0;
    unsigned char *sm = malloc(sizeof m + CRYPTO_BYTES);
    unsigned char *m2 = malloc(sizeof m + CRYPTO_BYTES);
    int it;
    if (!sm || !m2) return 5;
    if (strcmp(mode, "sign") && strcmp(mode, "seed") && strcmp(mode, "clean")) return 6;
    for (it = 0; it < iters; it++) {
        int rc;
        rng_state = 0x1234567ULL + 7919ULL * (uint64_t)it;
        if (crypto_sign_keypair(pk, sk)) { puts("keypair failed"); return 2; }
        if (!strcmp(mode, "sign")) {
            VALGRIND_MAKE_MEM_UNDEFINED(sk, sizeof sk);
            taint_rng = 1;
        } else if (!strcmp(mode, "seed")) {
            /* sk_t starts with sk_seed[LEN_SKSEED] (ov_keypair.h) */
            VALGRIND_MAKE_MEM_UNDEFINED(sk, LEN_SKSEED);
        }
        rc = crypto_sign(sm, &smlen, m, mlen, sk);
        taint_rng = 0;
        /* The return code, the length and the signed message are released. */
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof rc);
        VALGRIND_MAKE_MEM_DEFINED(&smlen, sizeof smlen);
        VALGRIND_MAKE_MEM_DEFINED(sm, sizeof m + CRYPTO_BYTES);
        VALGRIND_MAKE_MEM_DEFINED(sk, sizeof sk);
        if (rc) { printf("sign rc=%d\n", rc); return 3; }
        if (crypto_sign_open(m2, &m2len, sm, smlen, pk) || m2len != mlen || memcmp(m, m2, mlen)) {
            puts("verify failed");
            return 4;
        }
    }
    free(sm);
    free(m2);
    printf("ok mode=%s signatures=%d valgrind=%d\n", mode, iters, (int)RUNNING_ON_VALGRIND);
    return 0;
}
"""

PLAIN_C = r"""
#include <stdio.h>
int main(void) { puts("plain"); return 0; }
"""

PROBE_C = r"""
#include <stdio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <valgrind/memcheck.h>
int main(void) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx != NULL && EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) == 1;
    EVP_MD_CTX_free(ctx);
    printf("probe %d %d\n%s\n", ok, (int)RUNNING_ON_VALGRIND, OpenSSL_version(OPENSSL_VERSION));
    return 0;
}
"""

# Local SHAKE shim mapping utils_hash.c's 7 EVP calls onto the submission's fips202.c
# and counting EVP_MD_CTX_copy (1 + number of vinegar attempts) to isolate AUX1.
SHIM_EVP_H = r"""
#ifndef BUILD_SHIM_EVP_H
#define BUILD_SHIM_EVP_H
#include <stddef.h>
#include "fips202.h"
typedef struct { keccak_state st; int is128; } EVP_MD_CTX;
typedef struct { int is128; } EVP_MD;
EVP_MD_CTX *EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX *c);
const EVP_MD *EVP_shake128(void);
const EVP_MD *EVP_shake256(void);
int EVP_DigestInit_ex(EVP_MD_CTX *c, const EVP_MD *md, void *e);
int EVP_DigestUpdate(EVP_MD_CTX *c, const void *d, size_t n);
int EVP_MD_CTX_copy(EVP_MD_CTX *o, const EVP_MD_CTX *i);
int EVP_DigestFinalXOF(EVP_MD_CTX *c, unsigned char *out, size_t n);
#endif
"""

SHIM_RNG_H = r"""
#ifndef BUILD_SHIM_RNG_H
#define BUILD_SHIM_RNG_H
int randombytes(unsigned char *x, unsigned long long xlen);
#endif
"""

SHIM_C = r"""
#include <stdlib.h>
#include <string.h>
#include "openssl/evp.h"
static const EVP_MD m128 = {1}, m256 = {0};
EVP_MD_CTX *EVP_MD_CTX_new(void) { return calloc(1, sizeof(EVP_MD_CTX)); }
void EVP_MD_CTX_free(EVP_MD_CTX *c) { free(c); }
const EVP_MD *EVP_shake128(void) { return &m128; }
const EVP_MD *EVP_shake256(void) { return &m256; }
int EVP_DigestInit_ex(EVP_MD_CTX *c, const EVP_MD *md, void *e) {
    (void)e;
    c->is128 = md->is128;
    if (c->is128) shake128_init(&c->st); else shake256_init(&c->st);
    return 1;
}
int EVP_DigestUpdate(EVP_MD_CTX *c, const void *d, size_t n) {
    if (c->is128) shake128_absorb(&c->st, d, n); else shake256_absorb(&c->st, d, n);
    return 1;
}
unsigned shim_copy_count;
int EVP_MD_CTX_copy(EVP_MD_CTX *o, const EVP_MD_CTX *i) {
    shim_copy_count++;
    memcpy(o, i, sizeof *o);
    return 1;
}
int EVP_DigestFinalXOF(EVP_MD_CTX *c, unsigned char *out, size_t n) {
    if (c->is128) { shake128_finalize(&c->st); shake128_squeeze(out, n, &c->st); }
    else { shake256_finalize(&c->st); shake256_squeeze(out, n, &c->st); }
    return 1;
}
"""

TIMING_DRV_C = r"""
/* dudect-style fixed-vs-random one-attempt signing timing driver for UOV-6.
 * Class 0 fixes (message, salt) chosen to sign in one attempt (fixed vinegar);
 * Class 1 draws a fresh (message, salt) each call.  AUX1 selects aux == 1
 * (one vinegar attempt, excluding UOV-1 retries) and crops at pooled 95th pct. */
#define _GNU_SOURCE
#include <math.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "params.h"

extern unsigned shim_copy_count;
static unsigned char *pk, *sk, sig[CRYPTO_BYTES];
static unsigned long long siglen;
static unsigned copy0, copy1;

static inline uint64_t cyc(void) {
    uint32_t lo, hi;
    __asm__ __volatile__("lfence\n\trdtsc\n\tlfence" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}
static uint64_t sm_state;
static uint64_t sm64(void) {
    uint64_t z = (sm_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static void rbytes(uint8_t *p, size_t n) {
    while (n) { uint64_t v = sm64(); size_t k = n < 8 ? n : 8; memcpy(p, &v, k); p += k; n -= k; }
}
static int cmpu64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}
static double welch_t(const uint64_t *c, const uint8_t *cls, const int16_t *aux, size_t n, int want,
                      uint64_t thr, double mean[2], size_t cnt[2]) {
    double s[2] = {0, 0}, q[2] = {0, 0};
    cnt[0] = cnt[1] = 0;
    for (size_t i = 0; i < n; i++) {
        if (want >= 0 && aux[i] != want) continue;
        if (c[i] > thr) continue;
        double x = (double)c[i];
        s[cls[i]] += x; q[cls[i]] += x * x; cnt[cls[i]]++;
    }
    double v[2];
    for (int k = 0; k < 2; k++) {
        mean[k] = cnt[k] ? s[k] / cnt[k] : 0;
        v[k] = cnt[k] > 1 ? (q[k] - cnt[k] * mean[k] * mean[k]) / (cnt[k] - 1) : 0;
    }
    if (!cnt[0] || !cnt[1]) return 0;
    return (mean[0] - mean[1]) / sqrt(v[0] / cnt[0] + v[1] / cnt[1]);
}
static uint64_t pct(const uint64_t *c, const int16_t *aux, size_t n, int want, double p) {
    uint64_t *t = malloc(n * sizeof *t); size_t m = 0;
    for (size_t i = 0; i < n; i++) if (want < 0 || aux[i] == want) t[m++] = c[i];
    if (!m) { free(t); return 0; }
    qsort(t, m, sizeof *t, cmpu64);
    uint64_t r = t[(size_t)(p * (m - 1))]; free(t); return r;
}
static void __attribute__((noinline)) inj_work(int k) {
    volatile uint64_t x = 0;
    for (int j = 0; j < k; j++) x += (uint64_t)j * x + 1;
}

#define MLEN 32
#define MIN_CLASS 100
static uint8_t m_fixed[MLEN], s_fixed[_SALT_BYTE], m_rand[MLEN], s_rand[_SALT_BYTE], m_cur[MLEN], s_cur[_SALT_BYTE];
static uint8_t kgseed[LEN_SKSEED];
static int kg_mode;

int randombytes(unsigned char *x, unsigned long long n) {
    if (kg_mode) memcpy(x, kgseed, (size_t)n); else memcpy(x, s_cur, (size_t)n);
    return 0;
}
static int get_aux(void) { copy1 = shim_copy_count; return (int)(copy1 - copy0) - 1; }

static void report(const char *tag, const uint64_t *c, const uint8_t *cls, const int16_t *aux, size_t n, int want) {
    double m[2]; size_t k[2];
    uint64_t thr = pct(c, aux, n, want, 0.95);
    double t95 = welch_t(c, cls, aux, n, want, thr, m, k);
    double mr[2]; size_t kr[2];
    double traw = welch_t(c, cls, aux, n, want, UINT64_MAX, mr, kr);
    double rel = m[1] > 0.0 ? 100.0 * (m[0] - m[1]) / m[1] : 0.0;
    if (k[0] < MIN_CLASS || k[1] < MIN_CLASS || kr[0] < MIN_CLASS || kr[1] < MIN_CLASS ||
        !isfinite(t95) || !isfinite(traw) || !isfinite(rel) ||
        !isfinite(m[0]) || !isfinite(m[1])) {
        fprintf(stderr, "insufficient classes or non-finite timing statistics for %s\n", tag);
        exit(7);
    }
    printf("%s n_fixed=%zu n_random=%zu mean_fixed=%.1f mean_random=%.1f diff=%.1f pct=%.3f t_crop95=%.2f t_raw=%.2f\n",
           tag, k[0], k[1], m[0], m[1], m[0] - m[1], rel, t95, traw);
}

static int correctness(uint64_t seed) {
    sm_state = seed;
    pk = malloc(CRYPTO_PUBLICKEYBYTES);
    sk = malloc(CRYPTO_SECRETKEYBYTES);
    if (!pk || !sk) return 3;
    rbytes(kgseed, LEN_SKSEED);
    kg_mode = 1;
    if (crypto_sign_keypair(pk, sk)) return 4;
    kg_mode = 0;

    int sign_rc = -1, aux = -1;
    for (int attempt = 0; attempt < 256 && (sign_rc != 0 || aux != 1); attempt++) {
        rbytes(m_fixed, MLEN); rbytes(s_fixed, _SALT_BYTE);
        memcpy(m_cur, m_fixed, MLEN); memcpy(s_cur, s_fixed, _SALT_BYTE);
        copy0 = shim_copy_count;
        sign_rc = crypto_sign_signature(sig, &siglen, m_cur, MLEN, sk);
        aux = get_aux();
    }
    if (sign_rc != 0 || aux != 1) return 5;
    int verify_rc = crypto_sign_verify(sig, siglen, m_fixed, MLEN, pk);
    sig[0] ^= 1;
    int tamper_rc = crypto_sign_verify(sig, siglen, m_fixed, MLEN, pk);
    sig[0] ^= 1;
    printf("CORRECTNESS sign_rc=%d verify=%d tamper=%d aux=%d siglen=%llu sig_hex=",
           sign_rc, verify_rc, tamper_rc, aux, siglen);
    for (size_t i = 0; i < siglen; i++) printf("%02x", sig[i]);
    putchar('\n');
    free(pk); free(sk);
    return (verify_rc == 0 && tamper_rc != 0) ? 0 : 7;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "correctness") == 0) {
        return correctness(strtoull(argv[2], 0, 0));
    }
    if (argc < 3) return 2;
    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (sched_getaffinity(0, sizeof(mask), &mask) != 0 || CPU_COUNT(&mask) != 1) {
        fprintf(stderr, "timing process is not pinned to a single CPU\n");
        return 77;
    }
    size_t N = strtoull(argv[1], 0, 0);
    sm_state = strtoull(argv[2], 0, 0);
    int inject = argc > 3 ? atoi(argv[3]) : 0;
    uint64_t *c = malloc(N * sizeof *c);
    uint8_t *cls = malloc(N);
    int16_t *aux = malloc(N * sizeof *aux);
    pk = malloc(CRYPTO_PUBLICKEYBYTES);
    sk = malloc(CRYPTO_SECRETKEYBYTES);
    if (!c || !cls || !aux || !pk || !sk) return 3;
    rbytes(kgseed, LEN_SKSEED);
    kg_mode = 1;
    if (crypto_sign_keypair(pk, sk)) return 4;
    kg_mode = 0;
    do {
        rbytes(m_fixed, MLEN); rbytes(s_fixed, _SALT_BYTE);
        memcpy(m_cur, m_fixed, MLEN); memcpy(s_cur, s_fixed, _SALT_BYTE);
        copy0 = shim_copy_count;
        if (crypto_sign_signature(sig, &siglen, m_cur, MLEN, sk)) return 5;
    } while (get_aux() != 1);

    size_t warm = N / 50 + 20;
    for (size_t i = 0; i < warm; i++) {
        int k = (int)(sm64() & 1);
        rbytes(m_rand, MLEN); rbytes(s_rand, _SALT_BYTE);
        memcpy(m_cur, k ? m_rand : m_fixed, MLEN); memcpy(s_cur, k ? s_rand : s_fixed, _SALT_BYTE);
        int warm_rc = crypto_sign_signature(sig, &siglen, m_cur, MLEN, sk);
        if (warm_rc != 0) return 6;
    }
    for (size_t i = 0; i < N; i++) {
        int k = (int)(sm64() & 1);
        rbytes(m_rand, MLEN); rbytes(s_rand, _SALT_BYTE);
        memcpy(m_cur, k ? m_rand : m_fixed, MLEN); memcpy(s_cur, k ? s_rand : s_fixed, _SALT_BYTE);
        copy0 = shim_copy_count;
        uint64_t t0 = cyc();
        int sign_rc = crypto_sign_signature(sig, &siglen, m_cur, MLEN, sk);
        if (inject && (s_cur[0] & 1)) inj_work(inject);
        uint64_t t1 = cyc();
        if (sign_rc != 0) return 6; /* Check after t1; no verification in the timed region. */
        c[i] = t1 - t0; cls[i] = (uint8_t)k; aux[i] = (int16_t)get_aux();
    }
    report("ALL", c, cls, aux, N, -1);
    report("AUX1", c, cls, aux, N, 1);
    free(c); free(cls); free(aux); free(pk); free(sk);
    return 0;
}
"""


class Skip(Exception):
    pass


def sha256(path: Path) -> str:
    if not path.is_file():
        return "missing"
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd, cwd: Path, timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(c) for c in cmd], cwd=cwd, capture_output=True, text=True,
        timeout=timeout, env=dict(os.environ, LC_ALL="C"),
    )


def first_line(cmd, cwd: Path) -> str:
    done = run(cmd, cwd, 60)
    text = (done.stdout or done.stderr).strip().splitlines()
    return text[0].strip() if text else ""


def squash(text: str) -> str:
    return "".join(text.split())


# --------------------------------------------------------------------------
# Source checks
# --------------------------------------------------------------------------

CONTROL_FLOW = re.compile(r"\b(?:if|else|for|while|do|switch|case|goto)\b|\?|&&|\|\|")
CALL = re.compile(r"[A-Za-z_]\w*\s*\(")


def directory_digest(directory: Path) -> tuple[int, str]:
    """SHA-256 of what `LC_ALL=C sha256sum *` prints in the directory."""
    if not directory.is_dir():
        return 0, "missing"
    names = sorted(p.name for p in directory.iterdir())
    if any(not (directory / name).is_file() for name in names):
        return len(names), "not a flat directory"
    listing = "".join(f"{sha256(directory / name)}  {name}\n" for name in names)
    return len(names), hashlib.sha256(listing.encode()).hexdigest()


def multiplication_is_branch_free(lines: list, spec: tuple) -> bool:
    name, first, last, bit0, bits, word, result, operand = spec
    if len(lines) < last:
        return False
    ok = squash(lines[first - 1]) == squash(f"static inline {word} {name}({word} a, uint8_t b) {{")
    ok &= squash(lines[last - 1]) == "}"
    ok &= squash(lines[bit0 - 1]) == squash(f"{word} {result} = {operand} * (b32 & 1);")
    for k in range(1, bits):
        ok &= squash(lines[bit0 - 1 + 5 * k]) == squash(f"{result} ^= ({operand}) * ((b32 >> {k}) & 1);")
    body = [line.split("//")[0] for line in lines[first - 1:last]]
    # No control flow, no ?:, no && or ||, no preprocessor line and no call.
    ok &= not any(CONTROL_FLOW.search(line) or line.lstrip().startswith("#") for line in body)
    ok &= not any(CALL.search(line) for line in body[1:])
    return bool(ok)


def source_checks() -> tuple[dict, dict, dict, list]:
    checks: dict = {}
    pinned: dict = {}
    facts: dict = {}
    problems: list = []

    ok = True
    for rel, expected in FILE_SHA256.items():
        actual = sha256(HERE / rel)
        pinned[f"{SCHEME}/{rel}"] = actual
        if actual != expected:
            problems.append(f"sha256 mismatch {SCHEME}/{rel}: {actual}")
            ok = False
    for key, (count, expected) in SET_DIGESTS.items():
        tree, set_name = key.split("/")
        rel = f"{TREES[tree]['path']}/{set_name}"
        found, actual = directory_digest(HERE / rel)
        pinned[f"{SCHEME}/{rel}/*"] = actual
        if actual != expected or found != count:
            problems.append(f"directory digest mismatch {SCHEME}/{rel}: {found} files, {actual}")
            ok = False

    # Pin gf16.h, blas_matrix_ref.c, and GF(256) vs GF(16) parameter selection across all
    # 12 Reference_Implementation and 12 Optimized_Implementation/amd64 directories.
    gf256_gf16_ok = True
    for tree_rel, check_u64 in ((REF, False), (f"{OPT}/amd64", True)):
        for sname in ALL_SETS:
            sdir = HERE / tree_rel / sname
            if sha256(sdir / "gf16.h") != GF16_H:
                problems.append(f"gf16.h mismatch in {SCHEME}/{tree_rel}/{sname}")
                gf256_gf16_ok = False
            if sha256(sdir / "blas_matrix_ref.c") != BLAS_MATRIX_REF_C:
                problems.append(f"blas_matrix_ref.c mismatch in {SCHEME}/{tree_rel}/{sname}")
                gf256_gf16_ok = False
            if check_u64 and sha256(sdir / "gf16_u64.h") != GF16_U64_H:
                problems.append(f"gf16_u64.h mismatch in {SCHEME}/{tree_rel}/{sname}")
                gf256_gf16_ok = False
            params_lines = [
                ln.strip() for ln in (sdir / "params.h").read_text(encoding="utf-8").splitlines()
                if ln.strip().startswith("#define _OV")
            ]
            has_ov16 = "#define _OV16_160_64" in params_lines
            has_ov256 = any(
                d in params_lines
                for d in ("#define _OV256_119_45", "#define _OV256_193_72", "#define _OV256_259_96")
            )
            if sname in GF256_SETS and (has_ov16 or not has_ov256):
                problems.append(f"expected GF(256) params in {SCHEME}/{tree_rel}/{sname}: {params_lines}")
                gf256_gf16_ok = False
            if sname in GF16_SETS and (not has_ov16 or has_ov256):
                problems.append(f"expected GF(16) params in {SCHEME}/{tree_rel}/{sname}: {params_lines}")
                gf256_gf16_ok = False
        pinned[f"{SCHEME}/{tree_rel}/*/gf16.h"] = GF16_H
        pinned[f"{SCHEME}/{tree_rel}/*/blas_matrix_ref.c"] = BLAS_MATRIX_REF_C
        if check_u64:
            pinned[f"{SCHEME}/{tree_rel}/*/gf16_u64.h"] = GF16_U64_H

    checks["source_sha256_pinned_files_match"] = ok
    checks["source_gf256_inv_and_blas_matrix_ref_pinned_across_18_gf256_and_6_gf16_dirs"] = gf256_gf16_ok
    if not (ok and gf256_gf16_ok):
        return checks, pinned, facts, problems

    def text_lines(rel: str) -> list:
        return (HERE / rel).read_text(encoding="utf-8").splitlines()

    u32 = f"{REF}/Ip/gf16.h"
    u64 = f"{OPT}/amd64/Ip/gf16_u64.h"
    checks["source_gf256v_mul_u32_and_gf16v_mul_u32_are_branch_free_c_as_quoted"] = all(
        multiplication_is_branch_free(text_lines(u32), spec) for spec in MUL_SOURCE[u32])
    checks["source_u64_forms_in_amd64_tree_are_branch_free_c_as_quoted"] = all(
        multiplication_is_branch_free(text_lines(u64), spec) for spec in MUL_SOURCE[u64])

    gf16_lines = text_lines(u32)
    inv_loop_body = [line.split("//")[0] for line in gf16_lines[128:147]]
    gf16_inv_body = [line.split("//")[0] for line in gf16_lines[54:62]]
    checks["source_gf256_inv_extgcd_branch_free_c_and_gf16_inv_fermat_only"] = (
        not any(CONTROL_FLOW.search(line) or line.lstrip().startswith("#") for line in inv_loop_body)
        and not any(CALL.search(line) for line in inv_loop_body)
        and not any("gf256_inv" in line or CONTROL_FLOW.search(line) for line in gf16_inv_body)
    )

    cited = True
    for rel, wanted in CITED_LINES.items():
        lines = text_lines(rel)
        for number, text in wanted.items():
            if number > len(lines) or squash(lines[number - 1]) != squash(text):
                problems.append(f"{SCHEME}/{rel}:{number} is not the cited line")
                cited = False
    # ov_sign_core is defined once, in ov.c; frames of that function are ov.c lines.
    cited &= sum(1 for line in text_lines(f"{REF}/Ip/ov.c") if "ov_sign_core(" in line
                 and line.startswith("int ")) == 1
    checks["source_ov_c_and_caller_operand_lines_as_cited"] = cited

    # Makefile facts (nothing is run).
    cc_lines = {}
    for rel in MAKEFILES:
        found = [line for line in text_lines(rel) if re.match(r"CC\s*[?:+]?=", line)]
        cc_lines[f"{SCHEME}/{rel}"] = found[0] if len(found) == 1 else found
    reference = cc_lines[f"{SCHEME}/{REF}/Makefile"]
    checks["source_reference_makefile_cc_line_is_conditional_default_clang"] = (
        isinstance(reference, str) and re.fullmatch(r"CC \?=\s+clang", reference) is not None)
    cflags = [line for line in text_lines(f"{REF}/Makefile") if line.startswith("CFLAGS")]
    facts["submitted_makefiles"] = {
        "note": ("source fact only, no Makefile is run; '?=' assigns only if CC is not already "
                 "set, and the review states that GNU make's built-in CC=cc counts as set"),
        "cc_lines": cc_lines,
        "reference_cflags_line": cflags[0] if cflags else None,
    }
    return checks, pinned, facts, problems


# --------------------------------------------------------------------------
# Tools
# --------------------------------------------------------------------------

SYMBOL = re.compile(r"^[0-9a-f]+ <(.+)>:$")
SOURCE = re.compile(r"^(\S.*?):(\d+)(?: \(discriminator \d+\))?$")
INSN = re.compile(r"^\s+([0-9a-f]+):\s+(\S+)\s*(.*?)\s*$")
IMMEDIATE = re.compile(r"^\$(0x[0-9a-f]+|\d+),")
KEEPS_FLAGS = re.compile(r"mov\w*|lea\w*|nop\w*|pxor|pshufd")


def disassemble(tools: dict, work: Path, path: Path, with_lines: bool) -> list:
    """Instructions as dicts: address, function, mnemonic, operands, (file, line)."""
    cmd = [tools["objdump"], "-d", "--no-show-raw-insn"] + (["-l"] if with_lines else []) + [path]
    done = run(cmd, work, 300)
    if done.returncode:
        raise RuntimeError(f"objdump failed on {path.name}: {done.stderr[-300:]}")
    listing = []
    function, where = "", ("", 0)
    for raw in done.stdout.splitlines():
        match = INSN.match(raw)
        if match:
            listing.append({"address": int(match.group(1), 16), "function": function,
                            "mnemonic": match.group(2),
                            "operands": re.sub(r"\s*<.*?>", "", match.group(3)), "where": where})
            continue
        match = SYMBOL.match(raw)
        if match:
            function, where = match.group(1), ("", 0)
            continue
        match = SOURCE.match(raw)
        if match:
            where = (match.group(1).rsplit("/", 1)[-1], int(match.group(2)))
    return listing


def single_bit_test(instruction: dict):
    """The mask if the instruction is `test $<one of bits 0..7>, <operand>`."""
    if not re.fullmatch(r"test[bwlq]?", instruction["mnemonic"]):
        return None
    match = IMMEDIATE.match(instruction["operands"])
    if not match:
        return None
    value = int(match.group(1), 0)
    return value if value in (1, 2, 4, 8, 16, 32, 64, 128) else None


def is_conditional_jump(instruction: dict) -> bool:
    mnemonic = instruction["mnemonic"]
    return mnemonic.startswith("j") and not mnemonic.startswith("jmp")


def tested_bit(listing: list, position: int) -> tuple:
    """(mask, adjacent) of the single-bit test whose flags the jump at position uses.

    Up to eight instructions that do not write the flags (moves, lea, nop,
    pxor, pshufd) may stand between the test and the jump."""
    for back in range(1, 10):
        if position < back or listing[position - back]["function"] != listing[position]["function"]:
            break
        mask = single_bit_test(listing[position - back])
        if mask is not None:
            return mask, back == 1
        if not KEEPS_FLAGS.fullmatch(listing[position - back]["mnemonic"]):
            break
    return None, False


def compiles(compiler: str, work: Path, tag: str, source: str, libs: list) -> tuple:
    """Compile a small program; return (binary or None, detail)."""
    path = work / f"{tag}.c"
    path.write_text(source, encoding="utf-8")
    binary = work / tag
    try:
        built = run([compiler, "-std=c99", "-O1", path, *libs, "-o", binary], work, 120)
    except (OSError, subprocess.TimeoutExpired) as error:
        return None, str(error)
    if built.returncode:
        return None, built.stderr.strip()[-300:]
    return binary, ""


def runs_natively(binary: Path, work: Path, expected: str) -> bool:
    try:
        done = run([binary], work, 30)
    except (OSError, subprocess.TimeoutExpired):   # e.g. a cross compiler's output
        return False
    return done.returncode == 0 and done.stdout.splitlines()[:1] == [expected]


def usable_compiler(compiler: str, work: Path, tag: str) -> str:
    """'ok', 'cross' (cannot build and run a plain program) or a reason to skip."""
    plain, _ = compiles(compiler, work, f"plain_{tag}", PLAIN_C, [])
    if not plain or not runs_natively(plain, work, "plain"):
        return "cross"
    probe, detail = compiles(compiler, work, f"probe_{tag}", PROBE_C, ["-lcrypto"])
    if not probe:
        return f"cannot build with valgrind/memcheck.h and OpenSSL: {detail}"
    if not runs_natively(probe, work, "probe 1 0"):
        return "the OpenSSL SHAKE256 probe does not run"
    return "ok"


def probe_pin_cpu() -> int:
    """Verify single-CPU affinity pinning works via os.sched_setaffinity, else raise Skip."""
    if not hasattr(os, "sched_getaffinity") or not hasattr(os, "sched_setaffinity"):
        raise Skip("os.sched_getaffinity/os.sched_setaffinity unavailable for single-CPU pinning")
    try:
        orig = sorted(os.sched_getaffinity(0))
    except OSError as error:
        raise Skip(f"cannot read CPU affinity mask: {error}") from error
    if not orig:
        raise Skip("empty CPU affinity mask; cannot pin timing runs to one CPU")
    pin_cpu = orig[-1]
    try:
        os.sched_setaffinity(0, {pin_cpu})
        active = os.sched_getaffinity(0)
    except OSError as error:
        raise Skip(f"cannot pin process to CPU {pin_cpu}: {error}") from error
    finally:
        try:
            os.sched_setaffinity(0, set(orig))
        except OSError:
            pass
    if active != {pin_cpu}:
        raise Skip(f"CPU pinning to CPU {pin_cpu} did not take effect (got {sorted(active)})")
    return pin_cpu


def find_tools(work: Path) -> dict:
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise Skip(f"requires x86-64 Linux, this host is {platform.system()} {platform.machine()}")
    pin_cpu = probe_pin_cpu()
    tools: dict = {"pin_cpu": pin_cpu}
    for name in ("valgrind", "objdump", "gcc"):
        tools[name] = shutil.which(name)
        if not tools[name]:
            raise Skip(f"{name} not found")
    state = usable_compiler(tools["gcc"], work, "gcc")
    if state != "ok":
        raise Skip(f"gcc: {state}")
    # Plain "clang" may be a cross compiler: versioned host compilers first.
    tried = []
    for name in [f"clang-{version}" for version in range(21, 14, -1)] + ["clang"]:
        candidate = shutil.which(name)
        if not candidate:
            continue
        state = usable_compiler(candidate, work, name.replace("-", ""))
        tried.append(f"{name}: {state}")
        if state == "ok":
            tools["clang"] = candidate
            break
        if state != "cross":
            raise Skip(f"{name}: {state}")
    if "clang" not in tools:
        raise Skip("no host-targeting clang-21..clang-15 or clang found"
                   + (f" ({'; '.join(tried)})" if tried else ""))
    # Valgrind itself must run: the probe prints 1 for RUNNING_ON_VALGRIND.
    try:
        probe = run([tools["valgrind"], "--tool=memcheck", "-q", work / "probe_gcc"], work, 120)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Skip(f"valgrind cannot be run: {error}") from error
    if probe.returncode or probe.stdout.splitlines()[:1] != ["probe 1 1"]:
        raise Skip(f"valgrind does not run a test program: {probe.stderr.strip()[-300:]}")
    tools["libcrypto"] = probe.stdout.splitlines()[1].strip()
    try:
        listing = disassemble(tools, work, work / "plain_gcc", False)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        raise Skip(f"objdump cannot disassemble a host program: {error}") from error
    if not any(item["mnemonic"].startswith("ret") for item in listing):
        raise Skip("objdump output is not an x86-64 AT&T listing")
    # The object check needs the source lines of clang's debug information.
    plain = work / "plain_lines"
    try:
        built = run([tools["clang"], "-g", "-std=c99", "-O1", work / "plain_gcc.c", "-o", plain], work, 120)
        lines = disassemble(tools, work, plain, True) if built.returncode == 0 else []
    except (RuntimeError, OSError, subprocess.TimeoutExpired):
        lines = []
    if not any(item["where"][0] == "plain_gcc.c" for item in lines):
        raise Skip("objdump -l prints no source lines for objects built by this clang")
    return tools


def host_has_avx2_aes() -> bool:
    try:
        text = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    match = re.search(r"^flags\s*:(.*)$", text, re.M)
    return bool(match) and {"avx2", "aes"} <= set(match.group(1).split())


# --------------------------------------------------------------------------
# Object code: single-bit test-and-branch pairs
# --------------------------------------------------------------------------

def in_multiplication(where: tuple) -> bool:
    name, line = where
    return any(first <= line <= last for first, last in MUL_RANGES.get(name, ()))


def source_flags(tree: str, set_name: str) -> tuple:
    info = TREES[tree]
    set_dir = HERE / info["path"] / set_name
    return set_dir, ["-std=c99", "-fno-omit-frame-pointer", *info["arch"], "-D_NIST_KAT_",
                     f"-I{set_dir}", f"-I{HERE / info['path'] / 'nistkat'}"]


def object_scan(tools: dict, work: Path, job: tuple) -> dict:
    tree, set_name, compiler, opt = job
    set_dir, flags = source_flags(tree, set_name)
    target = work / f"blas_matrix_ref_{tree}_{set_name}_{compiler}_{opt.lstrip('-')}.o"
    done = run([tools[compiler], "-c", "-g", opt, *flags, set_dir / "blas_matrix_ref.c", "-o", target],
               work, 300)
    if done.returncode:
        raise RuntimeError(f"compile failed ({target.name}): {done.stderr[-800:]}")
    listing = disassemble(tools, work, target, True)
    result = {"pairs": 0, "pairs_in_field_multiplication": 0, "bit_masks_in_field_multiplication": [],
              "pairs_by_jump_line": {}}
    masks = set()
    for test, jump in zip(listing, listing[1:]):
        mask = single_bit_test(test)
        if (mask is None or jump["mnemonic"] not in ("je", "jne", "jz", "jnz")
                or jump["function"] != test["function"]):
            continue
        result["pairs"] += 1
        label = f"{jump['where'][0]}:{jump['where'][1]}"
        result["pairs_by_jump_line"][label] = result["pairs_by_jump_line"].get(label, 0) + 1
        # The test is usually attributed to the preceding statement, the jump
        # to the multiplication statement itself.
        if in_multiplication(jump["where"]) or in_multiplication(test["where"]):
            result["pairs_in_field_multiplication"] += 1
            masks.add(mask)
    result["bit_masks_in_field_multiplication"] = [f"0x{mask:02x}" for mask in sorted(masks)]
    result["pairs_by_jump_line"] = dict(sorted(result["pairs_by_jump_line"].items()))
    return result


# --------------------------------------------------------------------------
# Taint runs
# --------------------------------------------------------------------------

MUL_FRAME = re.compile(r"_?gf(?:16|256)v_(?:mul|madd|mul_scalar)_u(?:32|64)(?:_aligned)?")


def build(tools: dict, work: Path, job: tuple) -> Path:
    tree, set_name, compiler, opt = job[:4]
    set_dir, flags = source_flags(tree, set_name)
    binary = work / f"ct_{tree}_{set_name}_{compiler}_{opt.lstrip('-')}"
    # nistkat/rng.c is replaced by the driver's randombytes(); nothing else changes.
    cmd = [tools[compiler], "-g", opt, *flags, "-no-pie", *sorted(set_dir.glob("*.c")),
           work / "taint_driver.c", "-lcrypto", "-o", binary]
    done = run(cmd, work, 600)
    if done.returncode:
        raise RuntimeError(f"build failed ({binary.name}): {done.stderr[-800:]}")
    return binary


def memcheck(tools: dict, work: Path, binary: Path, mode: str) -> list:
    report = work / f"{binary.name}.{mode}.xml"
    cmd = [tools["valgrind"], "--tool=memcheck", "--error-limit=no", "--leak-check=no",
           "--num-callers=30", "--xml=yes", f"--xml-file={report}", binary, mode, str(SIGNATURES)]
    done = run(cmd, work, 480)
    expected = f"ok mode={mode} signatures={SIGNATURES} valgrind=1"
    if done.returncode or done.stdout.strip() != expected:
        raise RuntimeError(f"taint run failed ({binary.name} {mode}): rc={done.returncode} "
                           f"stdout={done.stdout[-200:]!r} stderr={done.stderr[-400:]!r}")
    text = report.read_text(encoding="utf-8", errors="replace")
    counts_block = re.search(r"<errorcounts>(.*?)</errorcounts>", text, re.S)
    if not counts_block:
        raise RuntimeError(f"no <errorcounts> in the Memcheck report of {binary.name} {mode}")
    counts = {pair.findtext("unique"): int(pair.findtext("count"))
              for pair in ET.fromstring("<x>" + counts_block.group(1) + "</x>").iter("pair")}
    errors = []
    # Error by error: the XML document as a whole is not always well formed.
    for block in re.findall(r"<error>.*?</error>", text, re.S):
        element = ET.fromstring(block)
        frames = [{"ip": frame.findtext("ip"),
                   "fn": (frame.findtext("fn") or "?").split(".")[0],
                   "file": (frame.findtext("file") or "?").rsplit("/", 1)[-1],
                   "line": int(frame.findtext("line") or 0)}
                  for frame in element.find("stack").iter("frame")]
        errors.append({"kind": element.findtext("kind"), "frames": frames,
                       "count": counts.get(element.findtext("unique"), 0)})
    if len(errors) != len(counts):
        raise RuntimeError(f"inconsistent Memcheck report of {binary.name} {mode}")
    return errors


def tally(table: dict, key: str, count: int) -> None:
    entry = table.setdefault(key, {"contexts": 0, "reports": 0})
    entry["contexts"] += 1
    entry["reports"] += count


def classify(errors: list, tree: str, set_name: str, listing: list | None) -> dict:
    """Sort every Memcheck report by its innermost frame and its ov_sign_core frame."""
    retry_line = RETRY_LINE[set_name]
    by_site: dict = {}
    by_signing_line: dict = {}
    secret = {"contexts": 0, "reports": 0}
    released = {"contexts": 0, "reports": 0}
    retry: dict = {}
    other: dict = {}
    addresses = set()
    for error in errors:
        frames = error["frames"]
        inner = frames[0] if frames else {"ip": None, "fn": "?", "file": "?", "line": 0}
        signing = next((frame for frame in frames if frame["fn"] == "ov_sign_core"), None)
        conditional = error["kind"] == "UninitCondition"
        if conditional and inner["fn"] == "ov_sign_core" and inner["line"] == retry_line:
            key = f"ov.c:{retry_line}"
            retry[key] = retry.get(key, 0) + error["count"]
        elif (conditional and signing is not None and inner["file"] in TREES[tree]["mul_files"]
              and MUL_FRAME.fullmatch(inner["fn"])):
            tally(by_site, f"{inner['file']}:{inner['line']}", error["count"])
            tally(by_signing_line, f"ov.c:{signing['line']}", error["count"])
            group = (secret if signing["line"] in SECRET_LINES[set_name]
                     else released if signing["line"] in RELEASED_LINES[set_name] else None)
            if group is not None:
                group["contexts"] += 1
                group["reports"] += error["count"]
            addresses.add(int(inner["ip"], 16))
        else:
            key = f"{error['kind']} {inner['fn']} {inner['file']}:{inner['line']}"
            other[key] = other.get(key, 0) + error["count"]
    multiplication = {
        "contexts": sum(entry["contexts"] for entry in by_site.values()),
        "reports": sum(entry["reports"] for entry in by_site.values()),
        "secret_multiplier": secret,
        "released_multiplier": released,
        "by_signing_line": dict(sorted(by_signing_line.items())),
        "by_site": dict(sorted(by_site.items())),
    }
    if listing is not None and addresses:
        index = {item["address"]: position for position, item in enumerate(listing)}
        jumps, after_test, adjacent_tests, masks = 0, 0, 0, set()
        for address in addresses:
            position = index.get(address)
            if position is None or not is_conditional_jump(listing[position]):
                continue
            jumps += 1
            mask, adjacent = tested_bit(listing, position)
            if mask is not None:
                after_test += 1
                adjacent_tests += adjacent
                masks.add(mask)
        multiplication["instructions"] = {
            "addresses": len(addresses), "conditional_jumps": jumps,
            "after_single_bit_test": after_test,
            "directly_after_single_bit_test": adjacent_tests,
            "bit_masks": [f"0x{mask:02x}" for mask in sorted(masks)],
        }
    return {"contexts": len(errors), "reports": sum(error["count"] for error in errors),
            "field_multiplication": multiplication, "retry_branch": retry,
            "other": dict(sorted(other.items()))}


def taint_job(tools: dict, work: Path, job: tuple) -> dict:
    tree, set_name, compiler, opt, modes = job
    binary = build(tools, work, job)
    listing = disassemble(tools, work, binary, False) if compiler == "clang" else None
    return {f"{tree}/{set_name}/{compiler}{opt}/{mode}":
            classify(memcheck(tools, work, binary, mode), tree, set_name, listing) for mode in modes}


def patch_local_pr70_style_barriers(dst: Path) -> None:
    """Apply a hand-written local PR #70-style analogue; not the authenticated upstream diff."""
    gf16_path = dst / "gf16.h"
    gf16 = gf16_path.read_text(encoding="utf-8")
    barrier_def = (
        "\nstatic inline uint32_t gf_bit_mask_u32(uint32_t bit) {\n"
        "    uint32_t mask = (uint32_t)0 - (bit & 1U);\n"
        "    __asm__(\"\" : \"+r\"(mask));\n"
        "    return mask;\n"
        "}\n"
    )
    anchor = "static inline uint8_t gf256_inv(uint8_t a) {"
    if gf16.count(anchor) != 1:
        raise RuntimeError("unexpected gf16.h layout for gf256_inv value barrier patch")
    gf16 = gf16.replace(anchor, barrier_def + "\n" + anchor, 1)
    old_inv_body = (
        "        // update delta\n"
        "        delta = swap * (minus_delta << 1) + delta + 1;\n"
        "\n"
        "        // update f, g, v, r\n"
        "        uint16_t f_g = (f ^ g);\n"
        "        g ^= (f * g0);\n"
        "        f ^= (f_g) * swap;\n"
        "\n"
        "        uint16_t v_r = (v ^ r);\n"
        "        r ^= (v * g0);\n"
        "        v ^= (v_r) * swap;"
    )
    new_inv_body = (
        "        uint16_t g0_mask = (uint16_t)gf_bit_mask_u32(g0);\n"
        "        uint16_t swap_mask = (uint16_t)gf_bit_mask_u32(swap);\n"
        "\n"
        "        // update delta\n"
        "        delta = (int16_t)(((minus_delta << 1) & swap_mask) + (uint16_t)delta + 1U);\n"
        "\n"
        "        // update f, g, v, r\n"
        "        uint16_t f_g = (f ^ g);\n"
        "        g ^= (f & g0_mask);\n"
        "        f ^= (f_g) & swap_mask;\n"
        "\n"
        "        uint16_t v_r = (v ^ r);\n"
        "        r ^= (v & g0_mask);\n"
        "        v ^= (v_r) & swap_mask;"
    )
    if gf16.count(old_inv_body) != 1:
        raise RuntimeError("unexpected gf256_inv body in gf16.h for value barrier patch")
    gf16 = gf16.replace(old_inv_body, new_inv_body, 1)
    gf16 = gf16.replace(
        "uint32_t r32 = a32 * (b32 & 1);",
        "uint32_t r32 = a32 & gf_bit_mask_u32(b32 & 1);",
    )
    for k in range(1, 8):
        gf16 = gf16.replace(
            f"r32 ^= (a32) * ((b32 >> {k}) & 1);",
            f"r32 ^= (a32) & gf_bit_mask_u32((b32 >> {k}) & 1);",
        )
    gf16_path.write_text(gf16, encoding="utf-8")

    blas_path = dst / "blas_u32.h"
    if blas_path.is_file():
        blas = blas_path.read_text(encoding="utf-8")
        blas = blas.replace(
            "uint32_t pr_u32 = ((uint32_t) 0) - ((uint32_t) condition);",
            "uint32_t pr_u32 = gf_bit_mask_u32((uint32_t) condition);",
        )
        blas_path.write_text(blas, encoding="utf-8")


PPC_COND_BRANCH = re.compile(r"^b(?:eq|ne|lt|gt|le|ge|so|ns|t|f|c)[+-]?$")


def gf256_inv_line_ranges(gf16_path: Path) -> tuple[tuple[int, int], tuple[int, int]]:
    """Return ((inv_first, inv_loop_close), (mask_body_first, mask_body_last)) 1-based line ranges."""
    lines = gf16_path.read_text(encoding="utf-8").splitlines()
    inv_first = next(i + 1 for i, ln in enumerate(lines) if "static inline uint8_t gf256_inv(" in ln)
    ret_line = next(i + 1 for i, ln in enumerate(lines[inv_first:], inv_first) if "return v & 0xff;" in ln)
    inv_loop_close = ret_line - 1
    mask_first = next(i + 1 for i, ln in enumerate(lines) if "uint16_t g0 = (g >> 8) & 1;" in ln)
    mask_last = next(
        i + 1 for i, ln in enumerate(lines[mask_first:], mask_first)
        if "v ^= (v_r)" in ln
    )
    return (inv_first, inv_loop_close), (mask_first, mask_last)


def count_gf256_inv_branches(
    objdump_bin: str, work: Path, obj_path: Path, gf16_path: Path, arch: str
) -> dict:
    """Count DWARF line-attributed conditional branches inside gf256_inv (gf16.h)."""
    done = run([objdump_bin, "-d", "-l", "--no-show-raw-insn", obj_path], work, 180)
    if done.returncode:
        raise RuntimeError(f"{objdump_bin} failed on {obj_path.name}: {done.stderr[-400:]}")
    (inv_lo, inv_hi), (body_lo, body_hi) = gf256_inv_line_ranges(gf16_path)
    where = ("", 0)
    inv_by_line: dict[str, int] = {}
    body_by_line: dict[str, int] = {}
    for raw in done.stdout.splitlines():
        if SYMBOL.match(raw):
            where = ("", 0)
            continue
        match = SOURCE.match(raw)
        if match:
            where = (match.group(1).rsplit("/", 1)[-1], int(match.group(2)))
            continue
        match = INSN.match(raw)
        if not match or where[0] != "gf16.h":
            continue
        mnemonic = match.group(2)
        is_cond = (
            (mnemonic.startswith("j") and not mnemonic.startswith("jmp"))
            if arch == "x86_64"
            else (PPC_COND_BRANCH.match(mnemonic) is not None)
        )
        if not is_cond:
            continue
        line_no = where[1]
        if inv_lo <= line_no <= inv_hi:
            key = f"gf16.h:{line_no}"
            inv_by_line[key] = inv_by_line.get(key, 0) + 1
        if body_lo <= line_no <= body_hi:
            key = f"gf16.h:{line_no}"
            body_by_line[key] = body_by_line.get(key, 0) + 1
    return {
        "inv_range": f"gf16.h:{inv_lo}-{inv_hi}",
        "mask_body_range": f"gf16.h:{body_lo}-{body_hi}",
        "cond_branches_inv_range": sum(inv_by_line.values()),
        "cond_branches_mask_body": sum(body_by_line.values()),
        "by_line_inv_range": dict(sorted(inv_by_line.items())),
    }


def verify_gf256_inv_barrier_equivalence(tools: dict, work: Path, pr70_dir: Path) -> bool:
    """Verify patched gf_bit_mask_u32 gf256_inv matches unpatched gf256_inv on all 256 GF(256) elements."""
    orig_dir = HERE / REF / "Ip"
    eq_dir = work / "gf256_inv_eq"
    eq_dir.mkdir(exist_ok=True)
    (eq_dir / "u_orig.c").write_text(
        '#include "gf16.h"\n'
        "uint8_t u_inv(uint8_t a) { return gf256_inv(a); }\n"
        "uint8_t u_mul(uint8_t a, uint8_t b) { return gf256_mul(a, b); }\n",
        encoding="utf-8",
    )
    (eq_dir / "u_pr70.c").write_text(
        '#include "gf16.h"\n'
        "uint8_t p_inv(uint8_t a) { return gf256_inv(a); }\n",
        encoding="utf-8",
    )
    (eq_dir / "main.c").write_text(
        "#include <stdint.h>\n"
        "uint8_t u_inv(uint8_t a);\n"
        "uint8_t p_inv(uint8_t a);\n"
        "uint8_t u_mul(uint8_t a, uint8_t b);\n"
        "int main(void) {\n"
        "    for (int a = 0; a < 256; a++) {\n"
        "        uint8_t u = u_inv((uint8_t)a);\n"
        "        uint8_t p = p_inv((uint8_t)a);\n"
        "        if (u != p) return 1;\n"
        "        if (a != 0 && u_mul((uint8_t)a, u) != 1) return 2;\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    cflags = ["-O3", "-std=c99", "-Wall", "-Wextra", "-Wpedantic", "-Werror"]
    for cc_key in ("gcc", "clang"):
        cc = tools[cc_key]
        o1 = eq_dir / f"u_orig_{cc_key}.o"
        o2 = eq_dir / f"u_pr70_{cc_key}.o"
        exe = eq_dir / f"eq_{cc_key}"
        for inc, src, obj in ((orig_dir, eq_dir / "u_orig.c", o1), (pr70_dir, eq_dir / "u_pr70.c", o2)):
            done = run([cc, *cflags, f"-I{inc}", "-c", src, "-o", obj], work, 120)
            if done.returncode:
                raise RuntimeError(f"gf256_inv eq compile failed ({cc_key}): {done.stderr[-400:]}")
        done = run([cc, *cflags, eq_dir / "main.c", o1, o2, "-o", exe], work, 120)
        if done.returncode:
            raise RuntimeError(f"gf256_inv eq link failed ({cc_key}): {done.stderr[-400:]}")
        if run([exe], work, 30).returncode != 0:
            return False
    return True


def scan_gf256_inv_all_sets(tools: dict, work: Path) -> tuple[dict, bool, str | dict]:
    """Verify x86-64 gcc -O3 emits 0 branches in gf16.h:117-148 across all 18 GF(256) dirs,
    and run the optional powerpc64le-linux-gnu-gcc -O3 -g DWARF branch check if installed."""
    pr70_ip = work / "pr70_ref_Ip"
    pr70_ip.mkdir(exist_ok=True)
    for item in (HERE / REF / "Ip").iterdir():
        if item.suffix in (".c", ".h"):
            shutil.copy2(item, pr70_ip / item.name)
    patch_local_pr70_style_barriers(pr70_ip)
    eq_ok = verify_gf256_inv_barrier_equivalence(tools, work, pr70_ip)

    shipped = ["-O3", "-g", "-std=c99", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-fno-omit-frame-pointer"]
    x86_jobs = [
        (f"{tree}/{sname}", HERE / TREES[tree]["path"] / sname)
        for tree in ("ref", "amd64")
        for sname in GF256_SETS
    ] + [
        ("ref/Is_gf16_control", HERE / REF / "Is"),
        ("ref/Ip_local_pr70_style_barrier", pr70_ip),
    ]

    def build_and_count_x86(item: tuple[str, Path]) -> tuple[str, dict]:
        label, sdir = item
        obj = work / f"gf256_inv_x86_{label.replace('/', '_')}.o"
        done = run([tools["gcc"], *shipped, f"-I{sdir}", "-c", sdir / "blas_matrix_ref.c", "-o", obj], work, 180)
        if done.returncode:
            raise RuntimeError(f"x86-64 gcc gf256_inv scan failed ({label}): {done.stderr[-400:]}")
        return label, count_gf256_inv_branches(tools["objdump"], work, obj, sdir / "gf16.h", "x86_64")

    with ThreadPoolExecutor(max_workers=JOBS) as pool:
        x86_results = dict(pool.map(build_and_count_x86, x86_jobs))

    ppc_gcc = next(
        (shutil.which(name) for name in ("powerpc64le-linux-gnu-gcc-15", "powerpc64le-linux-gnu-gcc") if shutil.which(name)),
        None,
    )
    ppc_objdump = shutil.which("powerpc64le-linux-gnu-objdump")
    if not ppc_gcc or not ppc_objdump:
        return x86_results, eq_ok, "skipped_optional_cross_compiler"

    ppc_jobs = [
        ("ref/Ip", HERE / REF / "Ip"),
        ("ref/III", HERE / REF / "III"),
        ("ref/V", HERE / REF / "V"),
        ("amd64/Ip", HERE / f"{OPT}/amd64" / "Ip"),
        ("ref/Is_gf16_control", HERE / REF / "Is"),
        ("ref/Ip_local_pr70_style_barrier", pr70_ip),
    ]
    ppc_cells: dict[str, dict] = {}
    for label, sdir in ppc_jobs:
        obj = work / f"gf256_inv_ppc64le_{label.replace('/', '_')}.o"
        done = run([ppc_gcc, *shipped, f"-I{sdir}", "-c", sdir / "blas_matrix_ref.c", "-o", obj], work, 180)
        if done.returncode:
            raise RuntimeError(f"ppc64le gcc gf256_inv scan failed ({label}): {done.stderr[-400:]}")
        ppc_cells[label] = count_gf256_inv_branches(ppc_objdump, work, obj, sdir / "gf16.h", "ppc64le")
    return x86_results, eq_ok, {
        "compiler": first_line([ppc_gcc, "--version"], work),
        "objdump": first_line([ppc_objdump, "--version"], work),
        "cells": ppc_cells,
    }


def build_timing_binary(tools: dict, work: Path, shim: Path, set_name: str, variant: str, compiler: str) -> tuple:
    """Compile one signing timing binary (T, NC1, or NC2) in a temporary directory."""
    src_dir = HERE / REF / set_name
    bdir = work / f"timing_{set_name}_{variant}"
    bdir.mkdir(exist_ok=True)
    for item in src_dir.iterdir():
        if item.suffix in (".c", ".h"):
            shutil.copy2(item, bdir / item.name)
    if variant == "NC2":
        patch_local_pr70_style_barriers(bdir)
    cc = tools[compiler]
    objs = []
    for cfile in sorted(bdir.glob("*.c")):
        obj = bdir / f"{cfile.name}.o"
        extra_g = ["-g"] if (variant == "NC2" and cfile.name == "blas_matrix_ref.c") else []
        done = run(
            [cc, "-O3", *extra_g, "-std=c99", "-fno-omit-frame-pointer", "-D_NIST_KAT_",
             f"-I{shim}", f"-I{bdir}", "-c", cfile, "-o", obj],
            work, 300,
        )
        if done.returncode:
            raise RuntimeError(f"timing compile failed ({set_name} {variant} {cfile.name}): {done.stderr[-600:]}")
        objs.append(obj)
    nc2_mul_pairs = None
    if variant == "NC2":
        listing = disassemble(tools, work, bdir / "blas_matrix_ref.c.o", True)
        nc2_mul_pairs = 0
        for test, jump in zip(listing, listing[1:]):
            mask = single_bit_test(test)
            if (mask is None or jump["mnemonic"] not in ("je", "jne", "jz", "jnz")
                    or jump["function"] != test["function"]):
                continue
            if jump["where"][0] == "gf16.h" or test["where"][0] == "gf16.h":
                nc2_mul_pairs += 1
    shim_o = bdir / "zz_shim.o"
    drv_o = bdir / "zz_drv.o"
    for src, obj, std in ((shim / "shim.c", shim_o, "-std=c99"), (work / "timing_drv.c", drv_o, "-std=gnu99")):
        done = run([cc, "-O2", std, "-D_NIST_KAT_", f"-I{shim}", f"-I{bdir}", "-c", src, "-o", obj], work, 120)
        if done.returncode:
            raise RuntimeError(f"timing harness compile failed ({src.name}): {done.stderr[-400:]}")
    exe = work / f"timing_exe_{set_name}_{variant}"
    done = run([cc, "-O2", *objs, shim_o, drv_o, "-lm", "-o", exe], work, 120)
    if done.returncode:
        raise RuntimeError(f"timing link failed ({exe.name}): {done.stderr[-400:]}")
    return (set_name, variant), exe, nc2_mul_pairs


def parse_timing_line(line: str) -> dict:
    out: dict = {}
    for token in line.strip().split()[1:]:
        key, val = token.split("=", 1)
        out[key] = int(val) if key.startswith("n_") else float(val)
    return out


def run_correctness_checks(exes: dict, work: Path) -> dict:
    """Compare detached-sign/verify outputs across T/NC1/NC2, including tamper rejection."""
    results: dict[str, dict] = {}
    for set_name in ("Ip", "Is"):
        digests = set()
        for variant in ("T", "NC1", "NC2"):
            exe = exes[(set_name, variant)]
            done = subprocess.run(
                [str(exe), "correctness", TIMING_SEEDS[0]],
                cwd=work, capture_output=True, text=True, timeout=60,
                env=dict(os.environ, LC_ALL="C"),
            )
            lines = [line for line in done.stdout.splitlines() if line.startswith("CORRECTNESS ")]
            if done.returncode or len(lines) != 1:
                raise RuntimeError(
                    f"correctness failed ({set_name} {variant}, rc={done.returncode}): "
                    f"{done.stdout[-200:]!r} {done.stderr[-200:]!r}"
                )
            fields = dict(token.split("=", 1) for token in lines[0].split()[1:])
            if not (fields.get("sign_rc") == "0" and fields.get("verify") == "0"
                    and fields.get("tamper") not in (None, "0") and fields.get("aux") == "1"):
                raise RuntimeError(f"correctness status gate failed ({set_name} {variant}): {fields}")
            signature = bytes.fromhex(fields["sig_hex"])
            if not signature or len(signature) != int(fields["siglen"]):
                raise RuntimeError(f"correctness signature length mismatch ({set_name} {variant})")
            digest = hashlib.sha256(signature).hexdigest()
            digests.add(digest)
            results[f"{set_name}/{variant}"] = {
                "sign_rc": 0, "verify_rc": 0, "tamper_rc": int(fields["tamper"]),
                "aux": 1, "signature_bytes": len(signature), "sha256": digest,
            }
        if len(digests) != 1:
            raise RuntimeError(f"T/NC1/NC2 deterministic signature mismatch on {set_name}: {sorted(digests)}")
        results[f"{set_name}/cross_variant_sha256_match"] = True
    return results


def run_timing_measurements(exes: dict, work: Path, pin_cpu: int) -> dict:
    """Run all 16 one-attempt signing timing measurements strictly sequentially on one pinned CPU."""
    try:
        orig_affinity = os.sched_getaffinity(0)
        os.sched_setaffinity(0, {pin_cpu})
        active = os.sched_getaffinity(0)
    except OSError as error:
        raise Skip(f"cannot pin timing runs to CPU {pin_cpu}: {error}") from error
    if active != {pin_cpu}:
        try:
            os.sched_setaffinity(0, orig_affinity)
        except OSError:
            pass
        raise Skip(f"CPU pinning to CPU {pin_cpu} did not take effect (got {sorted(active)})")

    results: dict = {}
    try:
        for set_name in ("Ip", "Is"):
            n_calls = TIMING_CALLS[set_name]
            for variant in ("T", "NC1", "NC2", "PC"):
                k_inj = TIMING_PC_K[set_name] if variant == "PC" else 0
                exe = exes[(set_name, "NC1" if variant == "PC" else variant)]
                for seed in TIMING_SEEDS:
                    cmd = [str(exe), str(n_calls), seed] + ([str(k_inj)] if k_inj else [])
                    done = subprocess.run(
                        cmd, cwd=work, capture_output=True, text=True, timeout=180,
                        env=dict(os.environ, LC_ALL="C"),
                    )
                    if done.returncode == 77:
                        raise Skip(done.stderr.strip() or f"timing binary not pinned to CPU {pin_cpu}")
                    if done.returncode:
                        raise RuntimeError(
                            f"timing run failed ({set_name} {variant} {seed}): {done.stderr[-300:]}"
                        )
                    parsed = {}
                    for line in done.stdout.splitlines():
                        if line.startswith("ALL "):
                            parsed["all"] = parse_timing_line(line)
                        elif line.startswith("AUX1 "):
                            parsed["aux1"] = parse_timing_line(line)
                    if "aux1" not in parsed or "all" not in parsed:
                        raise RuntimeError(
                            f"missing ALL/AUX1 line for {set_name} {variant} {seed}: {done.stdout[-200:]!r}"
                        )
                    for stats in parsed.values():
                        if not all(math.isfinite(float(value)) for value in stats.values()):
                            raise RuntimeError(f"non-finite timing statistics for {set_name} {variant} {seed}")
                        if min(stats["n_fixed"], stats["n_random"]) < TIMING_MIN_CLASS:
                            raise RuntimeError(f"insufficient timing classes for {set_name} {variant} {seed}: {stats}")
                    parsed["calls"] = n_calls
                    parsed["core"] = pin_cpu
                    if k_inj:
                        parsed["inject_k"] = k_inj
                    results[f"{set_name}/{variant}/{seed}"] = parsed
    finally:
        try:
            os.sched_setaffinity(0, orig_affinity)
        except OSError:
            pass
    return results


def measure(tools: dict, work: Path, with_avx2: bool) -> tuple[dict, dict, dict, dict, dict, bool, str | dict, dict]:
    (work / "taint_driver.c").write_text(DRIVER_C, encoding="utf-8")
    shim = work / "shim"
    (shim / "openssl").mkdir(parents=True, exist_ok=True)
    (shim / "openssl" / "evp.h").write_text(SHIM_EVP_H, encoding="utf-8")
    (shim / "rng.h").write_text(SHIM_RNG_H, encoding="utf-8")
    (shim / "shim.c").write_text(SHIM_C, encoding="utf-8")
    (work / "timing_drv.c").write_text(TIMING_DRV_C, encoding="utf-8")

    plan = TAINT_PLAN + ([AVX2_JOB] if with_avx2 else [])
    timing_specs = [
        (set_name, variant, compiler)
        for set_name in ("Ip", "Is")
        for variant, compiler in (("T", "clang"), ("NC1", "gcc"), ("NC2", "clang"))
    ]
    # Phase 1: run Valgrind taint, objdump scans, gf256_inv scans, and timing-binary compilation together.
    with ThreadPoolExecutor(max_workers=JOBS) as pool:
        taint = [pool.submit(taint_job, tools, work, job) for job in plan]
        scans = [pool.submit(object_scan, tools, work, job) for job in OBJECT_PLAN]
        inv_future = pool.submit(scan_gf256_inv_all_sets, tools, work)
        timing_builds = [pool.submit(build_timing_binary, tools, work, shim, s, v, cc)
                         for s, v, cc in timing_specs]
        runs: dict = {}
        for future in taint:
            runs.update(future.result())
        objects = {f"{tree}/{set_name}/{compiler}{opt}": future.result()
                   for (tree, set_name, compiler, opt), future in zip(OBJECT_PLAN, scans)}
        inv_x86, inv_eq_ok, ppc_cross = inv_future.result()
        timing_exes: dict = {}
        nc2_object_pairs: dict = {}
        for future in timing_builds:
            key, exe, mul_pairs = future.result()
            timing_exes[key] = exe
            if mul_pairs is not None:
                nc2_object_pairs[key[0]] = mul_pairs

    # Detached correctness is checked before timing; no verifier runs in a timed region.
    correctness = run_correctness_checks(timing_exes, work)
    # Phase 2: run all 16 timing measurements strictly sequentially on one pinned CPU
    # after Phase 1 finishes completely (zero build/Valgrind/sibling-core noise).
    timing_runs = run_timing_measurements(timing_exes, work, tools["pin_cpu"])
    return objects, runs, timing_runs, nc2_object_pairs, inv_x86, inv_eq_ok, ppc_cross, correctness


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def render(value, depth: int = 0) -> str:
    """JSON text: the top four levels one entry per line, deeper values inline."""
    if isinstance(value, dict) and value and depth < 4:
        pad = "  " * (depth + 1)
        rows = [f"{pad}{json.dumps(key)}: {render(item, depth + 1)}" for key, item in value.items()]
        return "{\n" + ",\n".join(rows) + "\n" + "  " * depth + "}"
    return json.dumps(value)


def emit(result: dict, output: Path | None) -> int:
    result["status"] = result.pop("status")   # keep the status as the last key
    rendered = render(result) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    sys.stdout.flush()
    print(f"{result['status']} {CANDIDATE}", file=sys.stderr)
    return {"PASS": 0, "PASS_WITH_SKIP": 0, "SKIP": 77}.get(result["status"], 1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write the JSON result to this file")
    args = parser.parse_args()
    started = time.monotonic()

    result = {"candidate": CANDIDATE, "evidence": EVIDENCE, "checks": {}, "measurements": {},
              "source_sha256": {}, "status": "FAIL"}
    checks, pinned, facts, problems = source_checks()
    result["checks"].update(checks)
    result["source_sha256"] = pinned
    result["measurements"].update(facts)
    if problems:
        result["problems"] = problems
    if not all(checks.values()):
        return emit(result, args.output)

    with tempfile.TemporaryDirectory(prefix="uov-se1-") as temporary:
        work = Path(temporary)
        try:
            tools = find_tools(work)
        except Skip as reason:
            result["status"] = "SKIP"
            result["skip_reason"] = str(reason)
            return emit(result, args.output)
        with_avx2 = host_has_avx2_aes()
        if not with_avx2:
            result["evidence"] = EVIDENCE_WITHOUT_AVX2
        tool_facts = {
            "clang": first_line([tools["clang"], "--version"], work),
            "clang_target": first_line([tools["clang"], "-dumpmachine"], work),
            "gcc": first_line([tools["gcc"], "--version"], work),
            "valgrind": first_line([tools["valgrind"], "--version"], work),
            "objdump": first_line([tools["objdump"], "--version"], work),
            "libcrypto": tools["libcrypto"],
            "machine": platform.machine(),
        }
        try:
            objects, runs, timing_runs, nc2_object_pairs, inv_x86, inv_eq_ok, ppc_cross, correctness = measure(
                tools, work, with_avx2
            )
        except Skip as reason:
            result["status"] = "SKIP"
            result["skip_reason"] = str(reason)
            return emit(result, args.output)
        except (RuntimeError, subprocess.TimeoutExpired, OSError, ET.ParseError) as error:
            result.setdefault("problems", []).append(str(error))
            return emit(result, args.output)

    summary = result["measurements"]
    summary["tools"] = tool_facts
    summary["build"] = ("<cc> -g <opt> -std=c99 -fno-omit-frame-pointer [-mavx2 -maes] -D_NIST_KAT_ "
                        "-I<set> -I<nistkat> -no-pie <set>/*.c taint_driver.c (embedded; replaces "
                        "nistkat/rng.c) -lcrypto; _VALGRIND_ is not defined")
    summary["memcheck"] = ("valgrind --tool=memcheck --error-limit=no --leak-check=no "
                           "--num-callers=30 --xml=yes <binary> <mode> <signatures>")
    summary["signatures_per_run"] = SIGNATURES
    summary["taint_modes"] = TAINT
    summary["signing_frames"] = {
        "secret_multiplier": "ov.c:138, ov.c:141 (vinegar), ov.c:146 / ov.c:156 (elimination)",
        "released_multiplier": "ov.c:153 / ov.c:163, ov.c:182 (oil solution, part of the signature)",
        "retry_branch": "ov.c:150 / ov.c:160 (UOV-1)",
    }
    summary["avx2_tree_control"] = (
        "run" if with_avx2 else "not run: the host CPU does not report avx2 and aes")
    summary["object_code_blas_matrix_ref_c"] = objects
    summary["gf256_inv_branch_census_x86_64_gcc_O3"] = inv_x86
    summary["powerpc64le_gcc_cross"] = ppc_cross
    summary["powerpc64le_external_report"] = {
        "source": "Bhabani Sankar Das (@007bsd), ngcc-dev/ngcc-harness#538 (2026-12-30)",
        "compiler": "powerpc64le-linux-gnu-gcc 15.2 -O3",
        "objdump_gf256_inv_cond_branches_Ip": {
            "gf16.h:129": 1,
            "gf16.h:139": 1,
            "gf16.h:140": 12,
            "gf16.h:144": 1,
        },
        "qemu_block_trace_distinct_sequences_of_4": {
            "ppc64le_gcc_O3_Ip": "4/4 (18401 blocks each)",
            "ppc64le_gcc_O3_III": "4/4 (50749 blocks each)",
            "ppc64le_gcc_O3_Is_gf16_control": "1/4 (36236 blocks each)",
            "x86_64_gcc_O3_Ip_control": "1/4 (20025 blocks each)",
            "external_pr70_reported_cells_not_independently_authenticated": "1/4; V and -O2 not demonstrated",
        },
        "limits": [
            "External static witness is Ip only; QEMU differential covers Ip and III, not V.",
            "No ppc64le -O2 or hardware timing result is established by the supplied evidence.",
            "The local barrier is a hand-written PR #70-style analogue, not the authenticated upstream patch.",
            "Is is outside the gf256_inv defect; this is not a universal unaffected claim for every compiler.",
        ],
    }
    summary["taint_runs"] = runs
    summary["signing_timing"] = {
        "execution": "sequential_single_cpu",
        "pinned_cpu": tools["pin_cpu"],
        "calls_per_run": TIMING_CALLS,
        "seeds": list(TIMING_SEEDS),
        "t_threshold": TIMING_T_THRESHOLD,
        "direct_contrast_margin": TIMING_CONTRAST_MARGIN,
        "minimum_class_count": TIMING_MIN_CLASS,
        "positive_control_k": TIMING_PC_K,
        "nc2_local_pr70_style_barrier_gf16_pairs_in_blas_matrix_ref": nc2_object_pairs,
        "detached_correctness": correctness,
        "shake_backend": "local fips202.c SHAKE shim, not the default OpenSSL backend",
        "runs": timing_runs,
    }
    summary["review_values"] = {
        "tools": "clang 21.1.8, gcc 15.2.0, Valgrind 3.26.0, x86-64",
        "single_bit_test_branch_pairs_reference_Ip_clang_O2_O3": "30-31",
        "single_bit_test_branch_pairs_gcc_O2_O3_and_clang_O1": 0,
        "contexts_reference_Ip_sign_clang_O3": 85,
        "sites_gf256v_mul_u32": "gf16.h:255,260,265,270,275,280,285",
        "sites_gf16v_mul_u32": "gf16.h:187,192,197",
        "inlined_into": "blas_u32.h:122,188,254,257,325,365",
    }
    c = result["checks"]

    def pairs(key: str) -> int:
        return objects[key]["pairs_in_field_multiplication"]

    def multiplication(key: str) -> dict:
        return runs[key]["field_multiplication"]

    def instructions(key: str) -> dict:
        return multiplication(key).get("instructions", {})

    def branches_on_secret(key: str) -> bool:
        """Tainted jumps in the multiplication, reached from every secret-operand line."""
        lines = SECRET_LINES[key.split("/")[1]]
        found = multiplication(key)["by_signing_line"]
        return all(found.get(f"ov.c:{line}", {}).get("contexts", 0) > 0 for line in lines)

    def only_retry(key: str) -> bool:
        entry = runs[key]
        return (entry["field_multiplication"]["contexts"] == 0 and not entry["other"]
                and entry["reports"] == sum(entry["retry_branch"].values()) >= SIGNATURES)

    def attempts(key: str) -> int:
        return sum(runs[key]["retry_branch"].values())

    # Object code of the reference blas_matrix_ref.c.
    c["object_clang_O2_O3_jump_on_single_multiplier_bits_gf256v_mul_u32_Ip"] = all(
        pairs(f"ref/Ip/clang{opt}") > 0 for opt in ("-O2", "-O3"))
    c["object_clang_O2_O3_jump_on_single_multiplier_bits_gf16v_mul_u32_Is"] = all(
        pairs(f"ref/Is/clang{opt}") > 0 for opt in ("-O2", "-O3"))
    c["control_object_gcc_O2_O3_and_clang_O1_have_no_such_jump"] = all(
        pairs(f"ref/{name}/{build_name}") == 0
        for name in ("Ip", "Is") for build_name in ("gcc-O2", "gcc-O3", "clang-O1"))
    c["control_object_gcc_O2_O3_and_clang_O1_have_no_single_bit_pair_at_all_Ip"] = all(
        objects[f"ref/Ip/{build_name}"]["pairs"] == 0 for build_name in ("gcc-O2", "gcc-O3", "clang-O1"))
    c["control_gf256_inv_local_pr70_style_barrier_exact_on_all_256_elements"] = inv_eq_ok
    c["control_x86_64_gcc_O3_zero_branches_in_gf256_inv_117_148_all_18_gf256_dirs"] = (
        all(
            inv_x86[f"{tree}/{sname}"]["cond_branches_inv_range"] == 0
            for tree in ("ref", "amd64")
            for sname in GF256_SETS
        )
        and inv_x86["ref/Is_gf16_control"]["cond_branches_inv_range"] == 0
        and inv_x86["ref/Ip_local_pr70_style_barrier"]["cond_branches_mask_body"] == 0
    )
    if isinstance(ppc_cross, dict):
        ppc_cells = ppc_cross["cells"]
        c["cross_ppc64le_gcc_O3_gf256_inv_emits_secret_branches_eliminated_by_local_pr70_style_barrier"] = (
            all(
                ppc_cells[label]["cond_branches_mask_body"] > 0
                for label in ("ref/Ip", "ref/III", "ref/V", "amd64/Ip")
            )
            and ppc_cells["ref/Is_gf16_control"]["cond_branches_inv_range"] == 0
            and ppc_cells["ref/Ip_local_pr70_style_barrier"]["cond_branches_mask_body"] == 0
        )

    # Taint tracking, stated behaviour.
    c["taint_clang_O3_jumps_in_field_multiplication_on_secret_multiplier_Ip"] = (
        branches_on_secret("ref/Ip/clang-O3/sign"))
    c["taint_clang_O2_jumps_in_field_multiplication_on_secret_multiplier_Ip"] = (
        branches_on_secret("ref/Ip/clang-O2/sign"))
    c["taint_clang_O3_jumps_remain_with_only_the_secret_seed_undefined_Ip"] = (
        branches_on_secret("ref/Ip/clang-O3/seed"))
    c["taint_clang_O3_jumps_in_gf16v_mul_u32_on_secret_multiplier_Is"] = (
        branches_on_secret("ref/Is/clang-O3/sign"))
    c["taint_clang_O3_jumps_in_u64_forms_on_secret_multiplier_amd64_Ip"] = (
        branches_on_secret("amd64/Ip/clang-O3/sign")
        and any(site.startswith("gf16_u64.h:") for site in multiplication("amd64/Ip/clang-O3/sign")["by_site"]))
    affected = ("ref/Ip/clang-O3/sign", "ref/Ip/clang-O3/seed", "ref/Ip/clang-O2/sign",
                "ref/Is/clang-O3/sign", "amd64/Ip/clang-O3/sign")
    c["taint_reported_addresses_are_conditional_jump_instructions"] = all(
        instructions(key).get("conditional_jumps", 0) == instructions(key).get("addresses", -1) > 0
        for key in affected)
    c["taint_reported_jumps_use_the_flags_of_single_bit_tests"] = all(
        instructions(key).get("after_single_bit_test", 0) == instructions(key).get("addresses", -1) > 0
        for key in affected)
    c["taint_clang_builds_report_the_retry_branch_and_nothing_else"] = all(
        attempts(key) >= SIGNATURES and not runs[key]["other"] for key in affected)

    # Controls.
    c["control_gcc_O2_reports_only_the_retry_branch"] = all(only_retry(key) for key in (
        "ref/Ip/gcc-O2/sign", "ref/Ip/gcc-O2/seed", "ref/Is/gcc-O2/sign", "amd64/Ip/gcc-O2/sign"))
    c["control_gcc_O3_and_clang_O1_report_only_the_retry_branch"] = all(only_retry(key) for key in (
        "ref/Ip/gcc-O3/sign", "ref/Ip/clang-O1/sign"))
    if with_avx2:
        c["control_avx2_tree_clang_O3_reports_only_the_retry_branch"] = only_retry("avx2/Ip/clang-O3/sign")
    c["control_untainted_clang_O3_run_has_no_reports"] = runs["ref/Ip/clang-O3/clean"]["reports"] == 0
    c["control_gcc_and_clang_made_the_same_number_of_attempts"] = (
        attempts("ref/Ip/gcc-O2/sign") == attempts("ref/Ip/clang-O3/sign")
        and attempts("ref/Ip/gcc-O2/seed") == attempts("ref/Ip/clang-O3/seed")
        and attempts("ref/Is/gcc-O2/sign") == attempts("ref/Is/clang-O3/sign")
        and attempts("amd64/Ip/gcc-O2/sign") == attempts("amd64/Ip/clang-O3/sign"))

    # Measured one-attempt signing timing (AUX1, excluding UOV-1 retries).
    def aux1_t(set_name: str, variant: str, seed: str) -> float:
        return float(timing_runs[f"{set_name}/{variant}/{seed}"]["aux1"]["t_crop95"])

    def direct_contrast(set_name: str, variant: str, seed: str) -> float:
        control = max(abs(aux1_t(set_name, "NC1", seed)), abs(aux1_t(set_name, "NC2", seed)))
        return abs(aux1_t(set_name, variant, seed)) - control

    def strong_contrast(set_name: str, variant: str, seed: str) -> bool:
        return (abs(aux1_t(set_name, variant, seed)) > TIMING_T_THRESHOLD
                and direct_contrast(set_name, variant, seed) > TIMING_CONTRAST_MARGIN)

    c["timing_clang_O3_one_attempt_signing_channel_Ip_both_seeds"] = all(
        strong_contrast("Ip", "T", seed) for seed in TIMING_SEEDS)
    c["timing_clang_O3_one_attempt_signing_channel_Is_both_seeds"] = all(
        strong_contrast("Is", "T", seed) for seed in TIMING_SEEDS)
    c["control_timing_gcc_O3_clean_Ip_and_Is"] = all(
        abs(aux1_t(set_name, "NC1", seed)) < TIMING_T_THRESHOLD
        for set_name in ("Ip", "Is") for seed in TIMING_SEEDS)
    c["control_timing_clang_O3_local_barriers_clean_and_zero_gf16_jumps_Ip_and_Is"] = (
        all(nc2_object_pairs.get(set_name, -1) == 0 for set_name in ("Ip", "Is"))
        and all(abs(aux1_t(set_name, "NC2", seed)) < TIMING_T_THRESHOLD
                for set_name in ("Ip", "Is") for seed in TIMING_SEEDS)
    )
    c["control_timing_positive_control_direct_contrast_Ip_and_Is"] = all(
        strong_contrast(set_name, "PC", seed)
        for set_name in ("Ip", "Is") for seed in TIMING_SEEDS)
    c["detached_correctness_matches_across_T_NC1_NC2_and_rejects_tamper"] = all(
        correctness[f"{set_name}/cross_variant_sha256_match"] is True
        and all(correctness[f"{set_name}/{variant}"]["tamper_rc"] != 0 for variant in ("T", "NC1", "NC2"))
        for set_name in ("Ip", "Is")
    )

    skips = []
    if not isinstance(ppc_cross, dict):
        skips.append("local ppc64le cross-compile unavailable; ppc64le evidence is external/source-derived only")
    if not with_avx2:
        skips.append("optional AVX2 taint control unavailable on this host")
    result["skips"] = skips
    ok = all(c.values()) and not problems
    result["status"] = ("PASS_WITH_SKIP" if skips else "PASS") if ok else "FAIL"
    # The run time goes to stderr so that the JSON is identical on every run.
    print(f"elapsed {time.monotonic() - started:.1f} s", file=sys.stderr)
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
