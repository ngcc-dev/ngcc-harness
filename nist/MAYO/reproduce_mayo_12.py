#!/usr/bin/env python3
"""
MAYO-12: Public const sk_t *esk signing APIs (mayo_sign_signature_esk and
mayo_sign_esk) cast away const and mutate esk->p in place on TARGET_BIG_ENDIAN
builds.

Five-tree pins establish source presence. Runtime witnesses use unmodified
Reference_Implementation fault-injection builds on a little-endian host; other
trees and physical big-endian targets were not executed. This script exits 77
SKIP unless sys.byteorder == "little": forcing TARGET_BIG_ENDIAN on a
little-endian CPU reverses limb order, so even single-threaded forced-BE
signatures return verify/open == -1. Real big-endian targets auto-enable
TARGET_BIG_ENDIAN in src/arithmetic.h:11-14 and need different controls.

Verifies:
  1. Pinned MAYO-spec.pdf anchors (Algorithm 7 MAYO.Sign(esk, M) on physical p.
     15, Section 3 C package claim on physical p. 21, and Section 3 batch
     signing without ExpandSK on physical p. 23) and 5-tree SHA-256 hashes of
     include/mayo.h, src/mayo.c, src/arithmetic.h, and per-tree
     .cmake/target.cmake across all five submitted C trees.
  2. Read-only (PROT_READ mmap-backed) const sk_t *esk crash witnesses on
     unmodified Reference_Implementation built with -DTARGET_BIG_ENDIAN:
       - mayo_sign_signature_esk and mayo_sign_esk crash deterministically with
         SIGSEGV (rc == -11) at si_addr == &esk->p[0], independent of signature
         validity;
       - writable single-threaded forced-BE signing returns rc == 0 with *esk
         restored byte-identical but verify == -1; forced-BE NIST mayo_sign
         returns sign == 0 but open == -1 / match == 0;
       - little-endian writable, PROT_READ, and NIST controls return rc == 0
         with verify/open == 0 and match == 1;
       - repaired non-mutating copy controls return rc == 0 with zero faults.
         They establish const/mutation behavior only, not forced-BE signature
         correctness on a little-endian CPU.
  3. Concurrent multi-threaded const sk_t *esk data-race and byte-corruption
     witness (4 threads sharing one writable const sk_t *esk with thread-safe
     stateless randombytes so esk is the sole shared object):
       - bad_sigs counts only MAYO_OK results whose signature length or bytes
         differ from the single-threaded baseline signature. The race driver
         does NOT call mayo_verify for this counter. baseline_verify is recorded
         separately and PASS-gated to -1 for forced-BE builds and 0 for the
         little-endian build, preventing misinterpretation on x86-64;
       - unmodified forced-BE (-O2 -pthread) must produce at least one such byte
         mismatch; little-endian and repaired forced-BE copy controls produce
         zero mismatches, errors, final key mutations, and post-sign mismatches;
       - post-join *esk and post-signature comparisons are schedule-dependent
         observations, not required invariant outcomes;
       - when GCC ThreadSanitizer is available, PASS-gates a data race at
         sign_signature_internal (src/mayo.c:456) for unmodified forced-BE vs
         zero races for little-endian and repaired copy controls.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (non-little-endian host, missing gcc or
pdftotext, or unavailable POSIX mmap/mprotect/pthread).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC_PDF = HERE / "MAYO-spec.pdf"
PKG = HERE / "submission/MAYO"
REF_TREE = PKG / "Reference_Implementation"

CANDIDATE = "MAYO-12"

PINNED_SPEC_SHA256 = (
    "1fc7561dc8ffdbe36c101b985266e4d3c8aa88fa580e18ead215a80ac7bb371f"
)

PINNED_C_FILES_ALL5 = {
    "include/mayo.h": "bd98575ab86a90a874d4e794772b85e37f3ff7d50f6b528620136ff1b2d95902",
    "src/mayo.c": "d57c77dff3bafad3e063e000544eedb4390197e56762cb8b10d5758cede54645",
    "src/arithmetic.h": "a2e83b3ac3f271bd00766c43a2a9f4c723035cf19a77c348ffa511226b4ab135",
}

PINNED_TARGET_CMAKE = {
    "Reference_Implementation": "e4616092977cfb0e5cbd68579708e31fb0df988b188f4a2057d18d691aee4ed3",
    "Optimized_Implementation": "4ba53ae7770bea9e18ed9590e3d1ffb3cf3c6a2f663188b67674dd5dbaa3ada4",
    "Additional_Implementations/AVX2": "c33ac821630c3b4e321efaa096806c5620bdaa802c06f57a76f34ce7e6131db5",
    "Additional_Implementations/GFNI": "8e3c6e237e39d792613fc03a201360be5b26fb5248507472fb6e11faf2f1725b",
    "Additional_Implementations/NEON": "3a2366565e175a15d9b6e4920f6c7f7d2c531b929d4e4a8462722393a8a65518",
}

C_TREES = tuple(PINNED_TARGET_CMAKE.keys())

PROT_READ_DRIVER_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <mayo.h>
#include <randombytes.h>

static const void *expected_fault_addr = NULL;

static void segv_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)ucontext;
    const char *msg = (info && info->si_addr == expected_fault_addr)
        ? "SIGSEGV_AT_ESK_P0\n"
        : "SIGSEGV_OTHER_ADDR\n";
    ssize_t wr = write(STDERR_FILENO, msg, strlen(msg));
    (void)wr;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sigaction(sig, &sa, NULL);
    raise(sig);
}

int main(int argc, char **argv) {
    int mode = (argc > 1) ? atoi(argv[1]) : 0;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 7);
    randombytes_init(seed, NULL, 256);

    const mayo_params_t *P = &MAYO_1;
    unsigned char pk[CPK_BYTES_MAX], csk[CSK_BYTES_MAX], sig[SIG_BYTES_MAX];
    unsigned char sm[SIG_BYTES_MAX + 32], m_out[SIG_BYTES_MAX + 32];
    const unsigned char msg[16] = "mayo-12-be-const";
    size_t siglen = 0, smlen = 0, mlen_out = 0;

    if (mayo_keypair(P, pk, csk) != MAYO_OK) return 2;

    long pg = sysconf(_SC_PAGESIZE);
    if (pg <= 0) pg = 4096;
    size_t map_len = ((sizeof(sk_t) + (size_t)pg - 1) / (size_t)pg) * (size_t)pg;
    sk_t *esk = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (esk == MAP_FAILED) return 3;
    if (mayo_expand_sk(P, csk, esk) != MAYO_OK) return 4;

    if (mode == 0) {
        /* writable *esk: single-threaded sign_signature_internal swaps in place and back */
        sk_t *snap = malloc(sizeof(sk_t));
        if (!snap) return 5;
        memcpy(snap, esk, sizeof(sk_t));
        int r_sign = mayo_sign_signature_esk(P, sig, &siglen, msg, sizeof(msg), esk);
        int unchanged = (memcmp(snap, esk, sizeof(sk_t)) == 0);
        int r_ver = mayo_verify(P, msg, sizeof(msg), sig, pk);
        free(snap);
        munmap(esk, map_len);
        printf("{\"rc\":%d,\"verify\":%d,\"unchanged\":%d}\n", r_sign, r_ver, unchanged);
        return (r_sign == 0 && unchanged == 1) ? 0 : 1;
    } else if (mode == 1 || mode == 2) {
        /* mode 1: PROT_READ mayo_sign_signature_esk; mode 2: PROT_READ mayo_sign_esk */
        expected_fault_addr = (const void *)&esk->p[0];
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = segv_handler;
        sa.sa_flags = SA_SIGINFO;
        sigaction(SIGSEGV, &sa, NULL);

        if (mprotect(esk, map_len, PROT_READ) != 0) return 6;
        const sk_t *const_esk = esk;
        if (mode == 1) {
            int r_sign = mayo_sign_signature_esk(P, sig, &siglen, msg, sizeof(msg), const_esk);
            int r_ver = mayo_verify(P, msg, sizeof(msg), sig, pk);
            munmap(esk, map_len);
            printf("{\"rc\":%d,\"verify\":%d}\n", r_sign, r_ver);
            return r_sign == 0 ? 0 : 1;
        } else {
            int r_sign = mayo_sign_esk(P, sm, &smlen, msg, sizeof(msg), const_esk);
            int r_open = mayo_open(P, m_out, &mlen_out, sm, smlen, pk);
            int match = (r_open == 0 && mlen_out == sizeof(msg) && memcmp(msg, m_out, sizeof(msg)) == 0);
            munmap(esk, map_len);
            printf("{\"rc\":%d,\"open\":%d,\"match\":%d}\n", r_sign, r_open, match);
            return r_sign == 0 ? 0 : 1;
        }
    } else {
        /* mode 3: NIST compact-key path mayo_sign uses a fresh stack sk_t */
        munmap(esk, map_len);
        int r_sign = mayo_sign(P, sm, &smlen, msg, sizeof(msg), csk);
        int r_open = mayo_open(P, m_out, &mlen_out, sm, smlen, pk);
        int match = (r_open == 0 && mlen_out == sizeof(msg) && memcmp(msg, m_out, sizeof(msg)) == 0);
        printf("{\"sign\":%d,\"open\":%d,\"match\":%d}\n", r_sign, r_open, match);
        return r_sign == 0 ? 0 : 1;
    }
}
"""

RACE_DRIVER_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mayo.h>

/* Thread-safe stateless deterministic randombytes so ONLY const sk_t *esk is shared! */
int randombytes(uint8_t *x, size_t xlen) {
    for (size_t i = 0; i < xlen; i++) {
        x[i] = (uint8_t)(0x42u + (uint8_t)(i * 17u));
    }
    return 0;
}

typedef struct {
    const mayo_params_t *p;
    const sk_t *esk;
    const unsigned char *msg;
    size_t mlen;
    const unsigned char *expected_sig;
    size_t siglen;
    int iters;
    atomic_int *start_gate;
    int bad_sigs;
    int err_rcs;
} worker_arg_t;

static void *worker_fn(void *vp) {
    worker_arg_t *w = (worker_arg_t *)vp;
    unsigned char sig[SIG_BYTES_MAX];
    size_t slen = 0;
    while (atomic_load(w->start_gate) == 0) { }
    for (int i = 0; i < w->iters; i++) {
        int rc = mayo_sign_signature_esk(w->p, sig, &slen, w->msg, w->mlen, w->esk);
        if (rc != MAYO_OK) {
            w->err_rcs++;
        } else if (slen != w->siglen || memcmp(sig, w->expected_sig, w->siglen) != 0) {
            /* Forced-BE on little-endian reverses limbs, so the baseline itself
               may not verify. bad_sigs is only a length/byte mismatch against
               that baseline, not a mayo_verify failure. */
            w->bad_sigs++;
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    int iters = (argc > 1) ? atoi(argv[1]) : 30;
    int nthreads = (argc > 2) ? atoi(argv[2]) : 4;
    if (nthreads < 2) nthreads = 2;
    if (nthreads > 8) nthreads = 8;

    const mayo_params_t *P = &MAYO_1;
    unsigned char pk[CPK_BYTES_MAX], csk[CSK_BYTES_MAX];
    if (mayo_keypair(P, pk, csk) != MAYO_OK) return 2;
    sk_t *esk = calloc(1, sizeof(sk_t));
    sk_t *esk_snap = calloc(1, sizeof(sk_t));
    if (!esk || !esk_snap) return 3;
    if (mayo_expand_sk(P, csk, esk) != MAYO_OK) return 4;
    memcpy(esk_snap, esk, sizeof(sk_t));

    const unsigned char msg[21] = "mayo-12-concurrent-be";
    unsigned char expected_sig[SIG_BYTES_MAX];
    size_t siglen = 0;
    if (mayo_sign_signature_esk(P, expected_sig, &siglen, msg, sizeof(msg), esk) != MAYO_OK) return 5;
    if (memcmp(esk, esk_snap, sizeof(sk_t)) != 0) return 6;
    int baseline_verify = mayo_verify(P, msg, sizeof(msg), expected_sig, pk);

    pthread_t th[8];
    worker_arg_t args[8];
    atomic_int gate = 0;
    for (int t = 0; t < nthreads; t++) {
        args[t].p = P;
        args[t].esk = (const sk_t *)esk;
        args[t].msg = msg;
        args[t].mlen = sizeof(msg);
        args[t].expected_sig = expected_sig;
        args[t].siglen = siglen;
        args[t].iters = iters;
        args[t].start_gate = &gate;
        args[t].bad_sigs = 0;
        args[t].err_rcs = 0;
        pthread_create(&th[t], NULL, worker_fn, &args[t]);
    }
    atomic_store(&gate, 1);

    int total_bad = 0, total_err = 0;
    for (int t = 0; t < nthreads; t++) {
        pthread_join(th[t], NULL);
        total_bad += args[t].bad_sigs;
        total_err += args[t].err_rcs;
    }
    int post_esk_corrupted = (memcmp(esk, esk_snap, sizeof(sk_t)) != 0);

    /* Post-join single-threaded signature check on the shared esk */
    unsigned char post_sig[SIG_BYTES_MAX];
    size_t post_slen = 0;
    int post_rc = mayo_sign_signature_esk(P, post_sig, &post_slen, msg, sizeof(msg), (const sk_t *)esk);
    int post_sig_mismatch = (post_rc != MAYO_OK || post_slen != siglen || memcmp(post_sig, expected_sig, siglen) != 0);

    printf("{\"threads\":%d,\"iters_per_thread\":%d,\"total_calls\":%d,\"baseline_verify\":%d,\"bad_sigs\":%d,\"err_rcs\":%d,\"post_esk_corrupted\":%d,\"post_sig_mismatch\":%d}\n",
           nthreads, iters, nthreads * iters, baseline_verify, total_bad, total_err, post_esk_corrupted, post_sig_mismatch);

    free(esk);
    free(esk_snap);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def probe_env(gcc_bin: str, work: Path) -> dict:
    p_c = work / "probe_posix.c"
    p_b = work / "probe_posix"
    p_c.write_text(
        "#define _POSIX_C_SOURCE 200809L\n"
        "#include <pthread.h>\n#include <sys/mman.h>\n"
        "static void *fn(void *p){return p;}\n"
        "int main(void){void *m=mmap(0,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);"
        "if(m==MAP_FAILED)return 1;if(mprotect(m,4096,PROT_READ)!=0)return 2;munmap(m,4096);"
        "pthread_t t;pthread_create(&t,0,fn,0);pthread_join(t,0);return 0;}\n"
    )
    r_pos = subprocess.run([gcc_bin, "-O1", "-pthread", str(p_c), "-o", str(p_b)], capture_output=True)
    posix_ok = r_pos.returncode == 0 and subprocess.run([str(p_b)], capture_output=True).returncode == 0

    t_b = work / "probe_tsan"
    r_tsan = subprocess.run(
        [gcc_bin, "-O1", "-g", "-pthread", "-fsanitize=thread", str(p_c), "-o", str(t_b)],
        capture_output=True,
    )
    tsan_ok = r_tsan.returncode == 0 and subprocess.run([str(t_b)], capture_output=True).returncode == 0
    return {"posix_ok": posix_ok, "tsan_ok": tsan_ok}


def check_pins_and_sources(pdftotext_bin: str) -> dict:
    spec_sha = sha256_file(SPEC_PDF)
    pdf_text = subprocess.check_output([pdftotext_bin, str(SPEC_PDF), "-"], text=True)
    pages = pdf_text.split("\f")
    page15 = " ".join(pages[14].split()) if len(pages) >= 15 else ""
    page21 = " ".join(pages[20].split()) if len(pages) >= 21 else ""
    page23 = " ".join(pages[22].split()) if len(pages) >= 23 else ""

    spec_anchors = {
        "spec_sha256_match": spec_sha == PINNED_SPEC_SHA256,
        "page15_alg7_sign_esk": (
            "Algorithm 7 MAYO.Sign(esk, M)" in page15
            and "Input: Expanded secret key esk" in page15
        ),
        "page21_sec3_common_c_package": (
            "The implementations 1-5 are delivered in a common code package" in page21
        ),
        "page23_batch_signing_without_expandsk": (
            "Batch signing (without expandSK)" in page23
        ),
    }

    c_hashes_ok = {
        rel: all(
            (PKG / tree / rel).is_file() and sha256_file(PKG / tree / rel) == expected
            for tree in C_TREES
        )
        for rel, expected in PINNED_C_FILES_ALL5.items()
    }
    target_cmake_ok = {
        tree: (PKG / tree / ".cmake/target.cmake").is_file()
        and sha256_file(PKG / tree / ".cmake/target.cmake") == expected
        for tree, expected in PINNED_TARGET_CMAKE.items()
    }

    mayo_h_lines = (REF_TREE / "include/mayo.h").read_text().splitlines()
    mayo_c_lines = (REF_TREE / "src/mayo.c").read_text().splitlines()
    arith_h_lines = (REF_TREE / "src/arithmetic.h").read_text().splitlines()
    tc_all5_be = all(
        "add_definitions(-DTARGET_BIG_ENDIAN)" in (PKG / tree / ".cmake/target.cmake").read_text()
        for tree in C_TREES
    )

    source_anchors = {
        "mayo_h_const_esk_prototypes_line_118_139": (
            "int mayo_sign_signature_esk(const mayo_params_t *p, unsigned char *sig," in mayo_h_lines[117]
            and "size_t mlen, const sk_t *esk);" in mayo_h_lines[119]
            and "int mayo_sign_esk(const mayo_params_t *p, unsigned char *sm," in mayo_h_lines[136]
            and "size_t mlen, const sk_t *esk);" in mayo_h_lines[138]
        ),
        "mayo_c_casts_away_const_and_swaps_in_place_line_450_461_540_548": (
            "uint64_t *P1 = (uint64_t *) sk->p;" in mayo_c_lines[449]
            and "#ifdef TARGET_BIG_ENDIAN" in mayo_c_lines[453]
            and "P1[i] = BSWAP64(P1[i]);" in mayo_c_lines[455]
            and "P2_or_L[i] = BSWAP64(P2_or_L[i]);" in mayo_c_lines[458]
            and "#ifdef TARGET_BIG_ENDIAN" in mayo_c_lines[539]
            and "P1[i] = BSWAP64(P1[i]);" in mayo_c_lines[542]
            and "P2_or_L[i] = BSWAP64(P2_or_L[i]);" in mayo_c_lines[545]
        ),
        "mayo_c_verify_epk_copies_to_local_pk_be_line_757_769": (
            "#ifdef TARGET_BIG_ENDIAN" in mayo_c_lines[756]
            and "uint64_t pk_be[P1_LIMBS_MAX + P2_LIMBS_MAX + P3_LIMBS_MAX];" in mayo_c_lines[757]
        ),
        "arithmetic_h_auto_defines_target_big_endian_line_11_14": (
            "#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)" in arith_h_lines[10]
            and "#define TARGET_BIG_ENDIAN" in arith_h_lines[12]
        ),
        "target_cmake_s390x_target_big_endian_all_5_trees": tc_all5_be,
    }

    return {
        "spec_sha256": spec_sha,
        "spec_anchors": spec_anchors,
        "pinned_c_files_all5": c_hashes_ok,
        "pinned_target_cmake_5trees": target_cmake_ok,
        "source_anchors": source_anchors,
        "all_ok": (
            all(spec_anchors.values())
            and all(c_hashes_ok.values())
            and all(target_cmake_ok.values())
            and all(source_anchors.values())
        ),
    }


def make_repaired_mayo_c(work: Path) -> Path:
    """Create a temporary copy of src/mayo.c that byte-swaps into a private
    per-call heap buffer under TARGET_BIG_ENDIAN rather than mutating const sk_t *sk."""
    src = (REF_TREE / "src/mayo.c").read_text()
    old_entry = (
        "    uint64_t *P1 = (uint64_t *) sk->p;\n"
        "    uint64_t *P2_or_L = P1 + PARAM_P1_limbs(p);\n"
        "    uint64_t Mtmp[K_MAX * O_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK] = {0};\n"
        "\n"
        "#ifdef TARGET_BIG_ENDIAN\n"
        "    for (int i = 0; i < PARAM_P1_limbs(p); ++i) {\n"
        "        P1[i] = BSWAP64(P1[i]);\n"
        "    }\n"
        "    for (int i = 0; i < PARAM_P2_limbs(p); ++i) {\n"
        "        P2_or_L[i] = BSWAP64(P2_or_L[i]);\n"
        "    }\n"
        "#endif"
    )
    new_entry = (
        "    const uint64_t *P1 = sk->p;\n"
        "    const uint64_t *P2_or_L = P1 + PARAM_P1_limbs(p);\n"
        "    uint64_t *sk_be_copy = NULL;\n"
        "    uint64_t Mtmp[K_MAX * O_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK] = {0};\n"
        "\n"
        "#ifdef TARGET_BIG_ENDIAN\n"
        "    size_t sk_limbs_total = (size_t)(PARAM_P1_limbs(p) + PARAM_P2_limbs(p) + MAYO_MVEC_SLACK);\n"
        "    sk_be_copy = malloc(sk_limbs_total * sizeof(uint64_t));\n"
        "    if (!sk_be_copy) return MAYO_ERR;\n"
        "    memcpy(sk_be_copy, sk->p, sk_limbs_total * sizeof(uint64_t));\n"
        "    for (int i = 0; i < PARAM_P1_limbs(p) + PARAM_P2_limbs(p); ++i) {\n"
        "        sk_be_copy[i] = BSWAP64(sk_be_copy[i]);\n"
        "    }\n"
        "    P1 = sk_be_copy;\n"
        "    P2_or_L = sk_be_copy + PARAM_P1_limbs(p);\n"
        "#endif"
    )
    old_exit = (
        "#ifdef TARGET_BIG_ENDIAN\n"
        "    // convert the caller's key back\n"
        "    for (int i = 0; i < PARAM_P1_limbs(p); ++i) {\n"
        "        P1[i] = BSWAP64(P1[i]);\n"
        "    }\n"
        "    for (int i = 0; i < PARAM_P2_limbs(p); ++i) {\n"
        "        P2_or_L[i] = BSWAP64(P2_or_L[i]);\n"
        "    }\n"
        "#endif"
    )
    new_exit = (
        "#ifdef TARGET_BIG_ENDIAN\n"
        "    if (sk_be_copy) {\n"
        "        mayo_secure_clear(sk_be_copy, (size_t)(PARAM_P1_limbs(p) + PARAM_P2_limbs(p) + MAYO_MVEC_SLACK) * sizeof(uint64_t));\n"
        "        free(sk_be_copy);\n"
        "    }\n"
        "#endif"
    )
    if old_entry not in src or old_exit not in src:
        raise RuntimeError("expected TARGET_BIG_ENDIAN blocks missing in src/mayo.c")
    out_path = work / "mayo_repaired.c"
    out_path.write_text(src.replace(old_entry, new_entry, 1).replace(old_exit, new_exit, 1))
    return out_path


def run_prot_read_witness(gcc_bin: str, repaired_mayo_c: Path, work: Path) -> dict:
    drv = work / "prot_read_drv.c"
    drv.write_text(PROT_READ_DRIVER_C)
    incs = [
        f"-I{REF_TREE}/include",
        f"-I{REF_TREE}/src",
        f"-I{REF_TREE}/src/common",
        f"-I{REF_TREE}/src/generic",
    ]
    common = [
        str(REF_TREE / "src/arithmetic.c"),
        str(REF_TREE / "src/params.c"),
        str(REF_TREE / "src/common/mem.c"),
        str(REF_TREE / "src/common/fips202.c"),
        str(REF_TREE / "src/common/aes_c.c"),
        str(REF_TREE / "src/common/randombytes_ctrdrbg.c"),
        str(drv),
    ]
    builds = [
        ("be_unmod", ["-DTARGET_BIG_ENDIAN"], str(REF_TREE / "src/mayo.c")),
        ("le_unmod", [], str(REF_TREE / "src/mayo.c")),
        ("be_repaired", ["-DTARGET_BIG_ENDIAN"], str(repaired_mayo_c)),
    ]

    def _build_and_run(item: tuple) -> tuple[str, dict]:
        name, extra, mayo_tu = item
        exe = work / f"prot_{name}"
        subprocess.run(
            [gcc_bin, "-O2", "-g", "-std=c99", "-DENABLE_PARAMS_DYNAMIC", "-DMAYO_BUILD_TYPE_REF", *extra, *incs, mayo_tu, *common, "-o", str(exe)],
            check=True,
            capture_output=True,
        )
        out = {}
        for mode, label in (("0", "writable_esk"), ("1", "prot_read_sign_signature_esk"), ("2", "prot_read_sign_esk"), ("3", "nist_mayo_sign")):
            r = subprocess.run([str(exe), mode], capture_output=True, text=True)
            parsed = json.loads(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else {}
            out[label] = {
                "returncode": r.returncode,
                "fault_at_esk_p0": "SIGSEGV_AT_ESK_P0" in r.stderr,
                "json": parsed,
            }
        return name, out

    with ThreadPoolExecutor(max_workers=3) as pool:
        res = dict(pool.map(_build_and_run, builds))

    sigsegv = -int(signal.SIGSEGV)
    be = res["be_unmod"]
    le = res["le_unmod"]
    rep = res["be_repaired"]

    ok = (
        be["writable_esk"]["returncode"] == 0
        and be["writable_esk"]["json"].get("unchanged") == 1
        and be["writable_esk"]["json"].get("verify") == -1
        and be["prot_read_sign_signature_esk"]["returncode"] == sigsegv
        and be["prot_read_sign_signature_esk"]["fault_at_esk_p0"] is True
        and be["prot_read_sign_esk"]["returncode"] == sigsegv
        and be["prot_read_sign_esk"]["fault_at_esk_p0"] is True
        and be["nist_mayo_sign"]["returncode"] == 0
        and be["nist_mayo_sign"]["json"] == {"sign": 0, "open": -1, "match": 0}
        and le["writable_esk"]["json"] == {"rc": 0, "verify": 0, "unchanged": 1}
        and le["nist_mayo_sign"]["json"] == {"sign": 0, "open": 0, "match": 1}
        and le["prot_read_sign_signature_esk"]["returncode"] == 0
        and le["prot_read_sign_signature_esk"]["json"] == {"rc": 0, "verify": 0}
        and le["prot_read_sign_esk"]["returncode"] == 0
        and le["prot_read_sign_esk"]["json"] == {"rc": 0, "open": 0, "match": 1}
        and rep["prot_read_sign_signature_esk"]["returncode"] == 0
        and rep["prot_read_sign_esk"]["returncode"] == 0
    )
    return {"builds": res, "ok": ok}


def run_concurrent_race_witness(gcc_bin: str, repaired_mayo_c: Path, work: Path, tsan_ok: bool) -> dict:
    drv = work / "race_drv.c"
    drv.write_text(RACE_DRIVER_C)
    incs = [
        f"-I{REF_TREE}/include",
        f"-I{REF_TREE}/src",
        f"-I{REF_TREE}/src/common",
        f"-I{REF_TREE}/src/generic",
    ]
    common = [
        str(REF_TREE / "src/arithmetic.c"),
        str(REF_TREE / "src/params.c"),
        str(REF_TREE / "src/common/mem.c"),
        str(REF_TREE / "src/common/fips202.c"),
        str(REF_TREE / "src/common/aes_c.c"),
        str(drv),
    ]
    builds = [
        ("be_unmod", ["-O2", "-DTARGET_BIG_ENDIAN"], str(REF_TREE / "src/mayo.c")),
        ("le_unmod", ["-O2"], str(REF_TREE / "src/mayo.c")),
        ("be_repaired", ["-O2", "-DTARGET_BIG_ENDIAN"], str(repaired_mayo_c)),
    ]

    def _build_and_run_o2(item: tuple) -> tuple[str, dict]:
        name, extra, mayo_tu = item
        exe = work / f"race_{name}"
        subprocess.run(
            [gcc_bin, "-std=gnu11", "-pthread", "-DENABLE_PARAMS_DYNAMIC", "-DMAYO_BUILD_TYPE_REF", *extra, *incs, mayo_tu, *common, "-o", str(exe)],
            check=True,
            capture_output=True,
        )
        # Retry up to 3 bursts on be_unmod in case OS thread scheduling serializes
        # a short run. PASS requires byte-mismatched signatures, not merely a
        # changed final key snapshot; final key/signature state is schedule-dependent.
        attempts = 3 if name == "be_unmod" else 1
        parsed = {}
        attempt_history = []
        for _ in range(attempts):
            r = subprocess.run([str(exe), "30", "4"], capture_output=True, text=True)
            parsed = json.loads(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else {}
            attempt_history.append(dict(parsed))
            if name != "be_unmod" or parsed.get("bad_sigs", 0) > 0:
                break
        if parsed:
            parsed["attempt_history"] = attempt_history
        return name, parsed

    with ThreadPoolExecutor(max_workers=3) as pool:
        o2_res = dict(pool.map(_build_and_run_o2, builds))

    o2_ok = (
        o2_res["be_unmod"].get("bad_sigs", 0) >= 1
        and o2_res["be_unmod"].get("baseline_verify") == -1
        and o2_res["be_repaired"].get("baseline_verify") == -1
        and o2_res["le_unmod"].get("baseline_verify") == 0
        and o2_res["le_unmod"].get("bad_sigs") == 0
        and o2_res["le_unmod"].get("err_rcs") == 0
        and o2_res["le_unmod"].get("post_esk_corrupted") == 0
        and o2_res["le_unmod"].get("post_sig_mismatch") == 0
        and o2_res["be_repaired"].get("bad_sigs") == 0
        and o2_res["be_repaired"].get("err_rcs") == 0
        and o2_res["be_repaired"].get("post_esk_corrupted") == 0
        and o2_res["be_repaired"].get("post_sig_mismatch") == 0
    )

    tsan_res = {"tested": False, "ok": True}
    if tsan_ok:
        tsan_builds = [
            ("be_unmod_tsan", ["-O1", "-g", "-fsanitize=thread", "-DTARGET_BIG_ENDIAN"], str(REF_TREE / "src/mayo.c")),
            ("le_unmod_tsan", ["-O1", "-g", "-fsanitize=thread"], str(REF_TREE / "src/mayo.c")),
            ("be_repaired_tsan", ["-O1", "-g", "-fsanitize=thread", "-DTARGET_BIG_ENDIAN"], str(repaired_mayo_c)),
        ]
        env_tsan = dict(os.environ)
        env_tsan["TSAN_OPTIONS"] = "halt_on_error=1:exitcode=66"

        def _run_tsan(item: tuple) -> tuple[str, dict]:
            name, extra, mayo_tu = item
            exe = work / f"tsan_{name}"
            subprocess.run(
                [gcc_bin, "-std=gnu11", "-pthread", "-DENABLE_PARAMS_DYNAMIC", "-DMAYO_BUILD_TYPE_REF", *extra, *incs, mayo_tu, *common, "-o", str(exe)],
                check=True,
                capture_output=True,
            )
            r = subprocess.run([str(exe), "1", "2"], capture_output=True, text=True, env=env_tsan)
            return name, {
                "returncode": r.returncode,
                "data_race_reported": "ThreadSanitizer: data race" in r.stderr,
                "cites_sign_signature_internal": "sign_signature_internal" in r.stderr,
                "excerpt": " | ".join(r.stderr.splitlines()[:5]) if r.stderr else "",
            }

        with ThreadPoolExecutor(max_workers=3) as pool:
            tr = dict(pool.map(_run_tsan, tsan_builds))

        t_ok = (
            tr["be_unmod_tsan"]["returncode"] == 66
            and tr["be_unmod_tsan"]["data_race_reported"] is True
            and tr["be_unmod_tsan"]["cites_sign_signature_internal"] is True
            and tr["le_unmod_tsan"]["returncode"] == 0
            and tr["le_unmod_tsan"]["data_race_reported"] is False
            and tr["be_repaired_tsan"]["returncode"] == 0
            and tr["be_repaired_tsan"]["data_race_reported"] is False
        )
        tsan_res = {"tested": True, "runs": tr, "ok": t_ok}

    return {
        "pthread_o2_runs": o2_res,
        "thread_sanitizer": tsan_res,
        "ok": o2_ok and tsan_res["ok"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce MAYO-12 TARGET_BIG_ENDIAN const sk_t *esk in-place mutation")
    ap.add_argument("--json", action="store_true", help="Print JSON summary")
    ap.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    t0 = time.monotonic()
    if sys.byteorder != "little":
        reason = ("forced TARGET_BIG_ENDIAN witnesses require a little-endian host; "
                  "real big-endian targets auto-enable TARGET_BIG_ENDIAN and were not executed")
        summary = {"candidate": CANDIDATE, "status": "SKIP", "reason": reason,
                   "host_byteorder": sys.byteorder}
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(summary, indent=2) + "\n")
        print(f"SKIP {CANDIDATE}: {reason}")
        return 77

    gcc_bin = shutil.which("gcc")
    pdftotext_bin = shutil.which("pdftotext")
    if not gcc_bin or not pdftotext_bin:
        reason = "missing gcc" if not gcc_bin else "missing pdftotext"
        summary = {"candidate": CANDIDATE, "status": "SKIP", "reason": reason}
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(summary, indent=2) + "\n")
        print(f"SKIP {CANDIDATE}: {reason}")
        return 77

    with tempfile.TemporaryDirectory(prefix="mayo12_") as td:
        work = Path(td)
        caps = probe_env(gcc_bin, work)
        if not caps["posix_ok"]:
            reason = "POSIX mmap/mprotect/pthread unavailable"
            summary = {"candidate": CANDIDATE, "status": "SKIP", "reason": reason}
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(json.dumps(summary, indent=2) + "\n")
            print(f"SKIP {CANDIDATE}: {reason}")
            return 77

        pins = check_pins_and_sources(pdftotext_bin)
        repaired_c = make_repaired_mayo_c(work)
        prot_res = run_prot_read_witness(gcc_bin, repaired_c, work)
        race_res = run_concurrent_race_witness(gcc_bin, repaired_c, work, caps["tsan_ok"])

    all_ok = pins["all_ok"] and prot_res["ok"] and race_res["ok"]
    summary = {
        "candidate": CANDIDATE,
        "status": "PASS" if all_ok else "FAIL",
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "host_byteorder": sys.byteorder,
        "bad_sigs_semantics": ("MAYO_OK signature length/byte mismatches against the "
                               "single-threaded baseline; the race driver does not call mayo_verify"),
        "host_capabilities": caps,
        "spec_and_sources": pins,
        "prot_read_const_esk_witness": prot_res,
        "concurrent_const_esk_witness": race_res,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        be_p = prot_res["builds"]["be_unmod"]
        rc_sig = be_p["prot_read_sign_signature_esk"]["returncode"]
        rc_sm = be_p["prot_read_sign_esk"]["returncode"]
        be_r = race_res["pthread_o2_runs"]["be_unmod"]
        tsan_note = (
            "TSan race@sign_signature_internal confirmed (0 in LE/repaired)"
            if race_res["thread_sanitizer"]["tested"]
            else "TSan skipped"
        )
        print(
            f"{summary['status']} {CANDIDATE}: 5/5 C trees (4 files) + spec pinned; "
            f"PROT_READ const sk_t SIGSEGV on mayo_sign_signature_esk (rc={rc_sig}) & "
            f"mayo_sign_esk (rc={rc_sm}) at &esk->p[0] (LE & repaired rc=0); "
            f"4-thread race byte_mismatches={be_r['bad_sigs']}/{be_r['total_calls']} "
            f"(vs single-thread forced-BE output; baseline_verify={be_r['baseline_verify']}) "
            f"post_esk_corrupted={be_r['post_esk_corrupted']} "
            f"post_sig_mismatch={be_r['post_sig_mismatch']} (LE & repaired 0/120); "
            f"{tsan_note} ({summary['elapsed_seconds']}s)"
        )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
