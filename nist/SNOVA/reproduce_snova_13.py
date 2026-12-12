#!/usr/bin/env python3
"""Reproduce SNOVA-13: unsynchronized cold-start initialization and P22 = 0 public keys.

Every submitted SNOVA implementation tree lazily initializes global field, S-power, and
ABQ tables on first entry without synchronization:

- ``Reference_Implementation/*/snova_ref.c:227-247`` clears ``first_time = 0`` at line
  228 before populating ``gf_multtab``, ``gf_invtab``, ``gf_addtab``, ``gf_S``, and
  ``fixed_abq``.
- ``Optimized_Implementation/*/snova_opt_16.c:237-241`` and
  ``snova_opt_16_5.c:133,237-241`` clear ``first_time = 0`` in ``SNOVA_INIT`` before
  calling ``snova_init()`` (and on the six Category V ``l = 5`` sets, ``gf_multtab``,
  ``gf_S``, and ``gf_Sx`` are zero-initialized at startup).
- ``Additional_Implementations/generic`` shares the same ``snova_ref.c`` and
  ``snova_opt_*.c`` initialization pattern.
- ``Additional_Implementations/{AVX2,GFNI}/*/src/snova_core/snova_rect.h:465,738-762``
  checks ``if (rct_inited) return;`` without locking and runs ``memset(rct_S, 0, ...)``
  mid-initialization before setting ``rct_inited = 1``.

When two or more threads concurrently enter cold-start ``crypto_sign_keypair`` in
``Reference_Implementation`` or Category V ``Optimized_Implementation``, a thread
observing ``first_time == 0`` before the tables are filled computes ``T12 = 0`` and
``P22 = 0``, returning ``0`` with ``pk = seed_public || 0`` — the exact valid SNOVA
public key for trapdoor ``T12 = 0``, under which any fresh message can be signed from
``pk`` alone without ``sk``, while the owner's ``sk`` fails verification once
initialization completes.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C11/pthread compiler).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
ROUND3 = HERE / "submission/SNOVA_Round3"
REF_TREE = ROUND3 / "Reference_Implementation"
OPT_TREE = ROUND3 / "Optimized_Implementation"
GEN_TREE = ROUND3 / "Additional_Implementations/generic"
AVX2_TREE = ROUND3 / "Additional_Implementations/AVX2"
GFNI_TREE = ROUND3 / "Additional_Implementations/GFNI"

CANDIDATE = "SNOVA-13"
EVIDENCE = (
    "Every SNOVA implementation tree lazily initializes global lookup and ABQ tables "
    "without synchronization, with Reference_Implementation (snova_ref.c:228) and "
    "Optimized_Implementation (snova_opt_16.c:239, snova_opt_16_5.c:239) clearing "
    "first_time = 0 before populating the tables: cold-start 2-thread calls trigger "
    "ThreadSanitizer data races, and cold-start concurrent crypto_sign_keypair in "
    "unmodified -O3 builds of Reference_Implementation/SNOVA_I_K and "
    "Optimized_Implementation/SNOVA_V_K returns 0 with P22 = 0 public keys that reject "
    "their owner's signatures and accept T12 = 0 signatures computed from pk alone, "
    "whereas serial runs and pthread_once-guarded controls show zero TSan races and "
    "zero P22 = 0 keys."
)

PINNED = {
    "ref_snova_ref_c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
    "opt_snova_opt_16_c": "be17fd5e17ac4adc4892a9c844d0f16ca6932bc693db00d8d4084f5fbae9ed4e",
    "opt_snova_opt_16_5_c": "9937528115964adc20dc06927f7a2b2ea6bf2ff5200cd48353b8aa6d86d55be0",
    "sign_c": "d79c85f77529a7f9d3787ca909c931c76dce14ba09ccf75e6b956bb1b7be8ddc",
    "generic_snova_opt_16_2_c": "92e2356eb80c3c7e387193465009bbd36da7cb43f57370a97b7bc6f59487aaa1",
    "generic_snova_opt_q_r_c": "c5992f77a79ba0474a5d3b553f369165c1660810a6b72a43652409bd4aa0bffc",
    "generic_snova_opt_q_s_c": "fc6dc682b1a96aa16087af59f4ca0fd7d6788e7db6eadad89788bcad6af7c5dd",
    "avx2_snova_rect_h": "c4aadde75c026b58973b83f5aae3059f4335b62705083ab44ac65d557f4a71d4",
}

THREADSAFE_RNG_C = r"""
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>
#include "rng.h"

/* Thread-safe deterministic splitmix64 stream so TSan and cold-start tests
 * isolate SNOVA's own global state rather than NIST's single-threaded KAT rng.c. */
static atomic_ullong g_rng_seq = 1ULL;

static uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

void randombytes_init(unsigned char *entropy_input,
                      unsigned char *personalization_string,
                      int security_strength) {
    (void)personalization_string;
    (void)security_strength;
    uint64_t seed = 0;
    for (int i = 0; i < 8; i++) seed = (seed << 8) | entropy_input[i];
    atomic_store(&g_rng_seq, seed ? seed : 1ULL);
}

int randombytes(unsigned char *x, unsigned long long xlen) {
    uint64_t state = atomic_fetch_add(&g_rng_seq, 0x1000003ULL);
    for (unsigned long long i = 0; i < xlen; i++) {
        if ((i & 7ULL) == 0ULL) {
            uint64_t w = splitmix64(&state);
            for (unsigned long long j = 0; j < 8ULL && i + j < xlen; j++) {
                x[i + j] = (unsigned char)((w >> (8 * j)) & 0xffU);
            }
        }
    }
    return RNG_SUCCESS;
}
"""

TSAN_DRIVER_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

static void parse_hex(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + 2 * i, "%02x", &v) != 1) exit(2);
        out[i] = (uint8_t)v;
    }
}

typedef struct {
    pthread_barrier_t *bar;
    int mode; /* 0 = keypair, 1 = sign */
    const uint8_t *sk;
    int rc;
} tsan_arg_t;

static void *tsan_worker(void *p) {
    tsan_arg_t *a = (tsan_arg_t *)p;
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk_buf[CRYPTO_SECRETKEYBYTES];
    const uint8_t msg[24] = "SNOVA-13 tsan test input";
    uint8_t sm[CRYPTO_BYTES + sizeof(msg)];
    unsigned long long smlen = 0;
    pthread_barrier_wait(a->bar);
    if (a->mode == 0) {
        a->rc = crypto_sign_keypair(pk, sk_buf);
    } else {
        a->rc = crypto_sign(sm, &smlen, msg, sizeof(msg), a->sk);
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "dump_sk") == 0) {
        uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
        if (crypto_sign_keypair(pk, sk) != 0) return 3;
        for (size_t i = 0; i < CRYPTO_SECRETKEYBYTES; i++) printf("%02x", sk[i]);
        printf("\n");
        return 0;
    }
    if (strcmp(argv[1], "serial") == 0) {
        uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
        const uint8_t msg[24] = "SNOVA-13 serial check !!";
        uint8_t sm[CRYPTO_BYTES + sizeof(msg)], out[CRYPTO_BYTES + sizeof(msg)];
        unsigned long long smlen = 0, outlen = 0;
        if (crypto_sign_keypair(pk, sk) != 0) return 3;
        if (crypto_sign(sm, &smlen, msg, sizeof(msg), sk) != 0) return 4;
        if (crypto_sign_open(out, &outlen, sm, smlen, pk) != 0) return 5;
        return 0;
    }
    int mode = -1;
    uint8_t sk_in[CRYPTO_SECRETKEYBYTES];
    if (strcmp(argv[1], "race_keypair") == 0) {
        mode = 0;
    } else if (strcmp(argv[1], "race_sign") == 0 && argc >= 3) {
        mode = 1;
        parse_hex(argv[2], sk_in, CRYPTO_SECRETKEYBYTES);
    } else {
        return 2;
    }
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, 2);
    tsan_arg_t args[2] = {
        { .bar = &bar, .mode = mode, .sk = sk_in, .rc = 0 },
        { .bar = &bar, .mode = mode, .sk = sk_in, .rc = 0 },
    };
    pthread_t th[2];
    for (int i = 0; i < 2; i++) pthread_create(&th[i], NULL, tsan_worker, &args[i]);
    for (int i = 0; i < 2; i++) pthread_join(th[i], NULL);
    pthread_barrier_destroy(&bar);
    return (args[0].rc == 0 && args[1].rc == 0) ? 0 : 6;
}
"""

ZERO_T12_CLI_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "symmetric.h"

extern int snova_zero_t12_sign_raw(
    const uint8_t *raw96,
    uint8_t *sig,
    const uint8_t *digest,
    size_t len_digest,
    const uint8_t *salt
);

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *pk_hex = argv[1];
    const uint8_t *m = (const uint8_t *)argv[2];
    const size_t mlen = strlen(argv[2]);
    if (strlen(pk_hex) != 2 * CRYPTO_PUBLICKEYBYTES) return 3;

    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    for (size_t i = 0; i < CRYPTO_PUBLICKEYBYTES; i++) {
        unsigned int v = 0;
        if (sscanf(pk_hex + 2 * i, "%02x", &v) != 1) return 4;
        pk[i] = (uint8_t)v;
    }

    uint8_t raw[96];
    memset(raw, 0, sizeof(raw));
    memcpy(raw, pk, 16);
    shake256(raw + 48, 48, pk, CRYPTO_PUBLICKEYBYTES);

    uint8_t digest[64];
    uint8_t salt[16];
    uint8_t sig[CRYPTO_BYTES];
    shake256(digest, 64, m, mlen);
    for (int i = 0; i < 16; i++) salt[i] = (uint8_t)(0xA0 + i);
    if (snova_zero_t12_sign_raw(raw, sig, digest, 64, salt) != 0) return 5;

    for (size_t i = 0; i < CRYPTO_BYTES; i++) printf("%02x", sig[i]);
    for (size_t i = 0; i < mlen; i++) printf("%02x", m[i]);
    printf("\n");
    return 0;
}
"""

COLDSTART_HARNESS_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "api.h"
#include "rng.h"

static size_t parse_hex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex) / 2;
    if (n > cap) exit(2);
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + 2 * i, "%02x", &v) != 1) exit(2);
        out[i] = (uint8_t)v;
    }
    return n;
}

static int p22_is_all_zero(const uint8_t *pk) {
    uint8_t acc = 0;
    for (size_t i = 16; i < CRYPTO_PUBLICKEYBYTES; i++) acc |= pk[i];
    return acc == 0;
}

typedef struct {
    atomic_int *ready;
    atomic_int *go;
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    int rc;
} kg_thread_t;

static void *kg_spin_worker(void *arg) {
    kg_thread_t *t = (kg_thread_t *)arg;
    atomic_fetch_add_explicit(t->ready, 1, memory_order_acq_rel);
    while (!atomic_load_explicit(t->go, memory_order_acquire)) {
        /* tight spin so all threads enter cold-start crypto_sign_keypair together */
    }
    t->rc = crypto_sign_keypair(t->pk, t->sk);
    return NULL;
}

typedef struct {
    int found_zero_p22;
    int found_any_bad;
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
} child_report_t;

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "verify_keyless") == 0) {
        if (argc < 5) return 2;
        uint8_t pk_corrupt[CRYPTO_PUBLICKEYBYTES];
        uint8_t sm_keyless[CRYPTO_BYTES + 512];
        if (parse_hex(argv[2], pk_corrupt, sizeof(pk_corrupt)) != CRYPTO_PUBLICKEYBYTES) return 2;
        size_t sm_len = parse_hex(argv[3], sm_keyless, sizeof(sm_keyless));
        const char *expect_msg = argv[4];
        const size_t expect_mlen = strlen(expect_msg);

        uint8_t pk_honest[CRYPTO_PUBLICKEYBYTES], sk_honest[CRYPTO_SECRETKEYBYTES];
        if (crypto_sign_keypair(pk_honest, sk_honest) != 0) return 3;

        uint8_t out[CRYPTO_BYTES + 512];
        unsigned long long out_len = 0;
        memset(out, 0, sizeof(out));
        int verify_corrupt_rc = crypto_sign_open(out, &out_len, sm_keyless, sm_len, pk_corrupt);
        int msg_recovered = (
            verify_corrupt_rc == 0 &&
            out_len == expect_mlen &&
            memcmp(out, expect_msg, expect_mlen) == 0
        );
        int verify_honest_rc = crypto_sign_open(out, &out_len, sm_keyless, sm_len, pk_honest);

        uint8_t sm_flipped[CRYPTO_BYTES + 512];
        memcpy(sm_flipped, sm_keyless, sm_len);
        sm_flipped[CRYPTO_BYTES] ^= 0x01;
        int verify_flipped_rc = crypto_sign_open(out, &out_len, sm_flipped, sm_len, pk_corrupt);

        printf("keyless_verify_corrupt_pk_rc=%d\n", verify_corrupt_rc);
        printf("keyless_msg_recovered=%d\n", msg_recovered);
        printf("keyless_verify_honest_pk_rc=%d\n", verify_honest_rc);
        printf("keyless_verify_flipped_msg_rc=%d\n", verify_flipped_rc);
        return 0;
    }

    if (argc < 3) return 2;
    const int nthreads = atoi(argv[1]);
    const int max_forks = atoi(argv[2]);

    /* IMPORTANT: parent never calls any SNOVA function before fork(), so first_time == 1
     * in every forked child. */
    int forks_run = 0;
    int zero_p22_hits = 0;
    child_report_t captured;
    memset(&captured, 0, sizeof(captured));

    for (int f = 0; f < max_forks; f++) {
        int pipefd[2];
        if (pipe(pipefd) != 0) return 3;
        fflush(stdout);
        pid_t pid = fork();
        if (pid < 0) return 4;
        if (pid == 0) {
            close(pipefd[0]);
            uint8_t ent[48] = {0};
            ent[0] = (uint8_t)((f + 1) & 0xff);
            ent[1] = (uint8_t)(((f + 1) >> 8) & 0xff);
            ent[7] = (uint8_t)(0x55 ^ (f & 0xff));
            randombytes_init(ent, NULL, 256);

            child_report_t rep;
            memset(&rep, 0, sizeof(rep));
            if (nthreads <= 1) {
                uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
                int rc = crypto_sign_keypair(pk, sk);
                if (rc != 0 || p22_is_all_zero(pk)) {
                    rep.found_any_bad = 1;
                    if (rc == 0 && p22_is_all_zero(pk)) {
                        rep.found_zero_p22 = 1;
                        memcpy(rep.pk, pk, sizeof(pk));
                        memcpy(rep.sk, sk, sizeof(sk));
                    }
                }
            } else {
                kg_thread_t workers[4];
                pthread_t tids[4];
                atomic_int ready = 0, go = 0;
                int nt = nthreads > 4 ? 4 : nthreads;
                for (int i = 0; i < nt; i++) {
                    memset(&workers[i], 0, sizeof(workers[i]));
                    workers[i].ready = &ready;
                    workers[i].go = &go;
                    pthread_create(&tids[i], NULL, kg_spin_worker, &workers[i]);
                }
                while (atomic_load_explicit(&ready, memory_order_acquire) < nt) {}
                atomic_store_explicit(&go, 1, memory_order_release);
                for (int i = 0; i < nt; i++) pthread_join(tids[i], NULL);
                for (int i = 0; i < nt; i++) {
                    if (workers[i].rc == 0 && p22_is_all_zero(workers[i].pk)) {
                        rep.found_zero_p22 = 1;
                        rep.found_any_bad = 1;
                        memcpy(rep.pk, workers[i].pk, sizeof(rep.pk));
                        memcpy(rep.sk, workers[i].sk, sizeof(rep.sk));
                        break;
                    }
                }
            }
            if (write(pipefd[1], &rep, sizeof(rep)) != (ssize_t)sizeof(rep)) _exit(5);
            close(pipefd[1]);
            _exit(0);
        }
        close(pipefd[1]);
        forks_run++;
        child_report_t rep;
        memset(&rep, 0, sizeof(rep));
        ssize_t got = read(pipefd[0], &rep, sizeof(rep));
        close(pipefd[0]);
        int wstatus = 0;
        waitpid(pid, &wstatus, 0);
        if (got == (ssize_t)sizeof(rep) && rep.found_zero_p22) {
            zero_p22_hits++;
            captured = rep;
            break;
        }
    }

    printf("forks_run=%d\n", forks_run);
    printf("zero_p22_hits=%d\n", zero_p22_hits);

    if (zero_p22_hits > 0) {
        /* Parent now initializes SNOVA single-threaded and checks that the owner's own
         * sk fails verification under captured.pk, then prints ONLY captured.pk in hex. */
        const uint8_t owner_msg[28] = "SNOVA-13 owner test message!";
        uint8_t sm_owner[CRYPTO_BYTES + sizeof(owner_msg)];
        uint8_t out[CRYPTO_BYTES + 512];
        unsigned long long sm_owner_len = 0, out_len = 0;
        int owner_sign_rc = crypto_sign(
            sm_owner, &sm_owner_len, owner_msg, sizeof(owner_msg), captured.sk);
        int owner_verify_rc = crypto_sign_open(
            out, &out_len, sm_owner, sm_owner_len, captured.pk);
        memset(captured.sk, 0, sizeof(captured.sk));

        int pk_seed_nonzero = 0;
        for (int i = 0; i < 16; i++) pk_seed_nonzero |= (captured.pk[i] != 0);

        printf("pk_seed_nonzero=%d\n", pk_seed_nonzero != 0);
        printf("p22_all_zero=%d\n", p22_is_all_zero(captured.pk));
        printf("owner_sign_rc=%d\n", owner_sign_rc);
        printf("owner_verify_rc=%d\n", owner_verify_rc);
        printf("captured_pk_hex=");
        for (size_t i = 0; i < CRYPTO_PUBLICKEYBYTES; i++) printf("%02x", captured.pk[i]);
        printf("\n");
    }
    return 0;
}
"""


class Skip(Exception):
    """Raised when no C11/pthread compiler is available."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lines_at(path: Path, first: int, count: int) -> str:
    all_lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(all_lines[first - 1 : first - 1 + count])


def source_checks() -> tuple[dict[str, bool], dict[str, str], list[str]]:
    checks: dict[str, bool] = {}
    pinned: dict[str, str] = {}
    problems: list[str] = []

    ref_dirs = sorted(p.name for p in REF_TREE.iterdir() if p.is_dir())
    ref_ok = len(ref_dirs) == 18
    for d in ref_dirs:
        if sha256_file(REF_TREE / d / "snova_ref.c") != PINNED["ref_snova_ref_c"]:
            problems.append(f"Reference_Implementation/{d}/snova_ref.c hash mismatch")
            ref_ok = False
        if sha256_file(REF_TREE / d / "sign.c") != PINNED["sign_c"]:
            problems.append(f"Reference_Implementation/{d}/sign.c hash mismatch")
            ref_ok = False
    pinned["Reference_Implementation/*/snova_ref.c"] = sha256_file(
        REF_TREE / "SNOVA_I_K/snova_ref.c"
    )
    pinned["Reference_Implementation/*/sign.c"] = sha256_file(
        REF_TREE / "SNOVA_I_K/sign.c"
    )
    checks["all_18_reference_snova_ref_c_identical"] = ref_ok

    opt_dirs = sorted(p.name for p in OPT_TREE.iterdir() if p.is_dir())
    opt_ok = len(opt_dirs) == 18
    for d in opt_dirs:
        if "_V_" in d:
            if sha256_file(OPT_TREE / d / "snova_opt_16_5.c") != PINNED["opt_snova_opt_16_5_c"]:
                problems.append(f"Optimized_Implementation/{d}/snova_opt_16_5.c hash mismatch")
                opt_ok = False
        else:
            if sha256_file(OPT_TREE / d / "snova_opt_16.c") != PINNED["opt_snova_opt_16_c"]:
                problems.append(f"Optimized_Implementation/{d}/snova_opt_16.c hash mismatch")
                opt_ok = False
    pinned["Optimized_Implementation/SNOVA_{I,III}_*/snova_opt_16.c"] = sha256_file(
        OPT_TREE / "SNOVA_I_K/snova_opt_16.c"
    )
    pinned["Optimized_Implementation/SNOVA_V_*/snova_opt_16_5.c"] = sha256_file(
        OPT_TREE / "SNOVA_V_K/snova_opt_16_5.c"
    )
    checks["all_18_optimized_snova_opt_16_files_identical"] = opt_ok

    gen_ok = (
        sha256_file(GEN_TREE / "snova_ref.c") == PINNED["ref_snova_ref_c"]
        and sha256_file(GEN_TREE / "snova_opt_16.c") == PINNED["opt_snova_opt_16_c"]
        and sha256_file(GEN_TREE / "snova_opt_16_5.c") == PINNED["opt_snova_opt_16_5_c"]
        and sha256_file(GEN_TREE / "snova_opt_16_2.c") == PINNED["generic_snova_opt_16_2_c"]
        and sha256_file(GEN_TREE / "snova_opt_q_r.c") == PINNED["generic_snova_opt_q_r_c"]
        and sha256_file(GEN_TREE / "snova_opt_q_s.c") == PINNED["generic_snova_opt_q_s_c"]
    )
    pinned["Additional_Implementations/generic/snova_opt_16_2.c"] = sha256_file(
        GEN_TREE / "snova_opt_16_2.c"
    )
    pinned["Additional_Implementations/generic/snova_opt_q_r.c"] = sha256_file(
        GEN_TREE / "snova_opt_q_r.c"
    )
    pinned["Additional_Implementations/generic/snova_opt_q_s.c"] = sha256_file(
        GEN_TREE / "snova_opt_q_s.c"
    )
    checks["generic_tree_shares_pinned_sources"] = gen_ok

    avx2_ok = True
    for tree_name, tree in (("AVX2", AVX2_TREE), ("GFNI", GFNI_TREE)):
        for d in ref_dirs:
            if sha256_file(tree / d / "src/snova_core/snova_rect.h") != PINNED["avx2_snova_rect_h"]:
                problems.append(f"{tree_name}/{d}/src/snova_core/snova_rect.h mismatch")
                avx2_ok = False
    pinned["Additional_Implementations/{AVX2,GFNI}/*/src/snova_core/snova_rect.h"] = sha256_file(
        AVX2_TREE / "SNOVA_I_K/src/snova_core/snova_rect.h"
    )
    checks["all_36_avx2_and_gfni_snova_rect_h_identical"] = avx2_ok

    blocks_ok = (
        lines_at(REF_TREE / "SNOVA_I_K/snova_ref.c", 227, 4)
        == "static void snova_init(void) {\n\tfirst_time = 0;\n\tinit_gf_tables();\n\tgen_S_array();\n"
        and lines_at(OPT_TREE / "SNOVA_V_K/snova_opt_16_5.c", 129, 5)
        == (
            "static gf_t gf_multtab[SNOVA_q * SNOVA_q] = {0};\n"
            "static gf_t gf_invtab[SNOVA_q] = {0};\n"
            "static gf_t gf_addtab[SNOVA_q * SNOVA_q] = {0};\n"
            "static gf_t gf_S[SNOVA_l * SNOVA_l2] = {0};\n"
            "static uint16_t gf_Sx[SNOVA_l * SNOVA_l2] = {0};\n"
        )
        and lines_at(OPT_TREE / "SNOVA_V_K/snova_opt_16_5.c", 237, 5)
        == (
            "#define SNOVA_INIT      \\\n"
            "    if (first_time) {   \\\n"
            "        first_time = 0; \\\n"
            "        snova_init();   \\\n"
            "    }\n"
        )
        and lines_at(AVX2_TREE / "SNOVA_I_K/src/snova_core/snova_rect.h", 738, 3)
        == "static void rct_init(void) {\n    if (rct_inited) return;\n    rct_init_gf_tables();\n"
    )
    if not blocks_ok:
        problems.append("cited cold-start initialization source blocks differed")
    checks["cited_init_blocks_match"] = blocks_ok
    return checks, pinned, problems


def make_pthread_once_snova_ref(src_text: str) -> str:
    old_flag = "static int first_time = 1;\n"
    old_clear = "\tfirst_time = 0;\n"
    old_call = "\tif (first_time) {\n\t\tsnova_init();\n\t}\n"
    pk_marker = "int SNOVA_NAMESPACE(pk_expand)(expanded_PK* pkx, const uint8_t* pk) {\n"
    if (
        src_text.count(old_flag) != 1
        or src_text.count(old_clear) != 1
        or src_text.count(old_call) != 3
        or src_text.count(pk_marker) != 1
    ):
        raise RuntimeError("unexpected structure in snova_ref.c when applying pthread_once control")
    patched = src_text.replace(
        old_flag,
        "#include <pthread.h>\nstatic pthread_once_t snova_once = PTHREAD_ONCE_INIT;\n",
        1,
    )
    patched = patched.replace(old_clear, "", 1)
    patched = patched.replace(old_call, "\tpthread_once(&snova_once, snova_init);\n")
    patched = patched.replace(
        pk_marker,
        pk_marker + "\tpthread_once(&snova_once, snova_init);\n",
        1,
    )
    return patched


def make_pthread_once_snova_opt(src_text: str) -> str:
    old_macro = (
        "#define SNOVA_INIT      \\\n"
        "    if (first_time) {   \\\n"
        "        first_time = 0; \\\n"
        "        snova_init();   \\\n"
        "    }\n"
    )
    if src_text.count(old_macro) != 1:
        raise RuntimeError("unexpected SNOVA_INIT macro in snova_opt_16_5.c")
    replacement = (
        "#include <pthread.h>\n"
        "static pthread_once_t snova_once = PTHREAD_ONCE_INIT;\n"
        "static void snova_init_once(void) { (void)first_time; snova_init(); }\n"
        "#define SNOVA_INIT pthread_once(&snova_once, snova_init_once);\n"
    )
    return src_text.replace(old_macro, replacement, 1)


def make_zero_t12_ref(src_text: str) -> str:
    hdr = '#include "snova.h"\n'
    target = (
        "\tgf_t T12[SNOVA_o * SNOVA_v * SNOVA_l2];\n"
        "\texpand_T12(T12, seed + SEED_LENGTH_PUBLIC);\n"
    )
    if src_text.count(hdr) != 1 or src_text.count(target) != 1:
        raise RuntimeError("expected single snova.h include and expand_T12 site in snova_ref.c")
    patched = src_text.replace(
        hdr,
        hdr + "#undef SNOVA_NAME\n#define SNOVA_NAME zero_t12_helper\n",
        1,
    )
    patched = patched.replace(
        target,
        "\tgf_t T12[SNOVA_o * SNOVA_v * SNOVA_l2];\n"
        "\tmemset(T12, 0, sizeof(T12));\n",
        1,
    )
    patched += (
        "\nint snova_zero_t12_sign_raw(const uint8_t *raw96, uint8_t *sig, "
        "const uint8_t *digest, size_t dlen, const uint8_t *salt) {\n"
        "    expanded_SK skx;\n"
        "    memset(&skx, 0, sizeof(skx));\n"
        "    memcpy(&skx, raw96, BYTES_SK);\n"
        "    return SNOVA_NAMESPACE(sign)(&skx, sig, digest, dlen, salt);\n"
        "}\n"
    )
    return patched


def detect_tools(work: Path) -> dict[str, object]:
    cc = shutil.which(os.environ.get("CC", "gcc")) or shutil.which("cc")
    if not cc:
        raise Skip("no C compiler found")
    probe = work / "probe.c"
    probe_bin = work / "probe"
    probe.write_text("#include <pthread.h>\nint main(void){return 0;}\n", encoding="utf-8")
    r = subprocess.run([cc, "-std=c11", "-pthread", str(probe), "-o", str(probe_bin)], capture_output=True, text=True)
    if r.returncode != 0:
        raise Skip(f"compiler lacks C11/pthread support: {r.stderr.strip()}")
    tsan_bin = work / "probe_tsan"
    tsan_ok = False
    r_tsan = subprocess.run(
        [cc, "-std=c11", "-O1", "-g", "-fsanitize=thread", "-pthread", str(probe), "-o", str(tsan_bin)],
        capture_output=True,
        text=True,
    )
    if r_tsan.returncode == 0:
        run_t = subprocess.run([str(tsan_bin)], capture_output=True, text=True)
        tsan_ok = run_t.returncode == 0
    ver = subprocess.run([cc, "--version"], capture_output=True, text=True)
    return {
        "cc": cc,
        "compiler": (ver.stdout.splitlines() or [cc])[0],
        "tsan_available": tsan_ok,
    }


def parse_kv_raw(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in stdout.splitlines():
        if "=" in raw:
            k, v = raw.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_kv(stdout: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for k, v in parse_kv_raw(stdout).items():
        if k != "captured_pk_hex":
            out[k] = int(v)
    return out


def run_tsan_suite(cc: str, work: Path) -> dict[str, dict]:
    rng_c = work / "tsan_rng.c"
    drv_c = work / "tsan_driver.c"
    rng_c.write_text(THREADSAFE_RNG_C, encoding="utf-8")
    drv_c.write_text(TSAN_DRIVER_C, encoding="utf-8")

    targets = []
    # 1. Reference SNOVA_I_K unmodified & pthread_once
    ref_dir = REF_TREE / "SNOVA_I_K"
    ref_fixed = work / "snova_ref_once.c"
    ref_fixed.write_text(
        make_pthread_once_snova_ref((ref_dir / "snova_ref.c").read_text(encoding="utf-8")),
        encoding="utf-8",
    )
    targets.append((
        "ref_i_k_unmodified",
        ref_dir,
        [str(ref_dir / "snova_ref.c"), str(ref_dir / "symmetric_ref.c"), str(ref_dir / "sign.c"), str(ref_dir / "aes.c")],
        ["-DSNOVA_REF=1"],
    ))
    targets.append((
        "ref_i_k_pthread_once",
        ref_dir,
        [str(ref_fixed), str(ref_dir / "symmetric_ref.c"), str(ref_dir / "sign.c"), str(ref_dir / "aes.c")],
        ["-DSNOVA_REF=1"],
    ))

    # 2. Optimized SNOVA_V_K unmodified & pthread_once (-DUSE_AVX2=0 keeps portable C under TSan)
    opt_dir = OPT_TREE / "SNOVA_V_K"
    opt_fixed = work / "snova_opt_16_5_once.c"
    opt_fixed.write_text(
        make_pthread_once_snova_opt((opt_dir / "snova_opt_16_5.c").read_text(encoding="utf-8")),
        encoding="utf-8",
    )
    targets.append((
        "opt_v_k_unmodified",
        opt_dir,
        [str(opt_dir / "snova_opt_16_5.c"), str(opt_dir / "symmetric.c"), str(opt_dir / "sign.c"), str(opt_dir / "aes.c")],
        ["-DUSE_AVX2=0", "-DUSE_GFNI=0"],
    ))
    targets.append((
        "opt_v_k_pthread_once",
        opt_dir,
        [str(opt_fixed), str(opt_dir / "symmetric.c"), str(opt_dir / "sign.c"), str(opt_dir / "aes.c")],
        ["-DUSE_AVX2=0", "-DUSE_GFNI=0"],
    ))

    def build_one(item):
        name, inc_dir, srcs, defs = item
        out_bin = work / f"tsan_{name}"
        cmd = [
            cc, "-std=c11", "-O1", "-g", "-fsanitize=thread", "-pthread",
            *defs, f"-I{inc_dir}", *srcs, str(rng_c), str(drv_c), "-o", str(out_bin),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"TSan build {name} failed: {res.stderr}")
        return name, out_bin

    with ThreadPoolExecutor(max_workers=4) as pool:
        binaries = dict(pool.map(build_one, targets))

    env = os.environ.copy()
    env["TSAN_OPTIONS"] = "exitcode=66:halt_on_error=0:second_deadlock_stack=1"

    def exec_case(bin_path: Path, *cli_args: str) -> dict:
        r = subprocess.run([str(bin_path), *cli_args], capture_output=True, text=True, env=env, timeout=30)
        has_race = "ThreadSanitizer: data race" in r.stderr
        return {
            "returncode": r.returncode,
            "data_race_reported": has_race,
        }

    sk_ref = subprocess.run(
        [str(binaries["ref_i_k_pthread_once"]), "dump_sk"],
        capture_output=True, text=True, env=env, check=True,
    ).stdout.strip()
    sk_opt = subprocess.run(
        [str(binaries["opt_v_k_pthread_once"]), "dump_sk"],
        capture_output=True, text=True, env=env, check=True,
    ).stdout.strip()

    out = {}
    for prefix, sk_hex in (("ref_i_k", sk_ref), ("opt_v_k", sk_opt)):
        unmod = binaries[f"{prefix}_unmodified"]
        fixed = binaries[f"{prefix}_pthread_once"]
        # Retry up to 4 times only if OS serialized the two threads completely.
        kp_race = exec_case(unmod, "race_keypair")
        for _ in range(3):
            if kp_race["data_race_reported"]:
                break
            kp_race = exec_case(unmod, "race_keypair")
        sg_race = exec_case(unmod, "race_sign", sk_hex)
        for _ in range(3):
            if sg_race["data_race_reported"]:
                break
            sg_race = exec_case(unmod, "race_sign", sk_hex)
        out[prefix] = {
            "unmodified_cold_keypair_2threads": kp_race,
            "unmodified_cold_sign_2threads": sg_race,
            "unmodified_serial_control": exec_case(unmod, "serial"),
            "pthread_once_cold_keypair_2threads": exec_case(fixed, "race_keypair"),
            "pthread_once_cold_sign_2threads": exec_case(fixed, "race_sign", sk_hex),
        }
    return out


def run_coldstart_p22_suite(cc: str, work: Path) -> dict[str, dict]:
    rng_c = work / "fast_rng.c"
    harness_c = work / "coldstart_harness.c"
    zero_cli_c = work / "zero_t12_cli.c"
    rng_c.write_text(THREADSAFE_RNG_C, encoding="utf-8")
    harness_c.write_text(COLDSTART_HARNESS_C, encoding="utf-8")
    zero_cli_c.write_text(ZERO_T12_CLI_C, encoding="utf-8")

    # Standalone zero-T12 signing binaries (run in a separate process receiving pk_hex + msg only).
    zero_i_k_c = work / "zero_t12_i_k.c"
    zero_i_k_c.write_text(
        make_zero_t12_ref((REF_TREE / "SNOVA_I_K/snova_ref.c").read_text(encoding="utf-8")),
        encoding="utf-8",
    )
    zero_v_k_c = work / "zero_t12_v_k.c"
    zero_v_k_c.write_text(
        make_zero_t12_ref((REF_TREE / "SNOVA_V_K/snova_ref.c").read_text(encoding="utf-8")),
        encoding="utf-8",
    )

    ref_dir = REF_TREE / "SNOVA_I_K"
    ref_vk_dir = REF_TREE / "SNOVA_V_K"
    opt_dir = OPT_TREE / "SNOVA_V_K"
    ref_once = work / "o3_snova_ref_once.c"
    ref_once.write_text(
        make_pthread_once_snova_ref((ref_dir / "snova_ref.c").read_text(encoding="utf-8")),
        encoding="utf-8",
    )
    opt_once = work / "o3_snova_opt_once.c"
    opt_once.write_text(
        make_pthread_once_snova_opt((opt_dir / "snova_opt_16_5.c").read_text(encoding="utf-8")),
        encoding="utf-8",
    )

    def build_zero_cli(c_file: Path, inc_dir: Path, tag: str) -> Path:
        out_bin = work / f"zero_t12_cli_{tag}"
        res = subprocess.run(
            [
                cc, "-std=c11", "-O3", "-DSNOVA_REF=1", f"-I{inc_dir}",
                str(c_file), str(inc_dir / "symmetric_ref.c"), str(inc_dir / "aes.c"),
                str(zero_cli_c), "-o", str(out_bin),
            ],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"zero_t12_cli compile {tag} failed: {res.stderr}")
        return out_bin

    zero_bins = {
        "ref_i_k": build_zero_cli(zero_i_k_c, ref_dir, "ik"),
        "opt_v_k": build_zero_cli(zero_v_k_c, ref_vk_dir, "vk"),
    }

    specs = [
        (
            "ref_i_k_unmodified",
            ref_dir,
            ["-DSNOVA_REF=1"],
            [str(ref_dir / "snova_ref.c"), str(ref_dir / "symmetric_ref.c"), str(ref_dir / "sign.c"), str(ref_dir / "aes.c")],
        ),
        (
            "ref_i_k_pthread_once",
            ref_dir,
            ["-DSNOVA_REF=1"],
            [str(ref_once), str(ref_dir / "symmetric_ref.c"), str(ref_dir / "sign.c"), str(ref_dir / "aes.c")],
        ),
        (
            "opt_v_k_unmodified",
            opt_dir,
            ["-DUSE_AVX2=0", "-DUSE_GFNI=0"],
            [str(opt_dir / "snova_opt_16_5.c"), str(opt_dir / "symmetric.c"), str(opt_dir / "sign.c"), str(opt_dir / "aes.c")],
        ),
        (
            "opt_v_k_pthread_once",
            opt_dir,
            ["-DUSE_AVX2=0", "-DUSE_GFNI=0"],
            [str(opt_once), str(opt_dir / "symmetric.c"), str(opt_dir / "sign.c"), str(opt_dir / "aes.c")],
        ),
    ]

    def build_harness(spec):
        name, inc_dir, defs, srcs = spec
        out_bin = work / f"cold_{name}"
        res = subprocess.run(
            [
                cc, "-std=c11", "-O3", "-pthread", *defs, f"-I{inc_dir}",
                *srcs, str(rng_c), str(harness_c), "-o", str(out_bin),
            ],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"coldstart build {name} failed: {res.stderr}")
        return name, out_bin

    with ThreadPoolExecutor(max_workers=4) as pool:
        bins = dict(pool.map(build_harness, specs))

    fresh_msg = f"SNOVA-13 pk-only fresh message {os.urandom(8).hex()}"
    results = {}
    for prefix in ("ref_i_k", "opt_v_k"):
        r_race = subprocess.run(
            [str(bins[f"{prefix}_unmodified"]), "4", "4000"],
            capture_output=True, text=True, timeout=60,
        )
        if r_race.returncode != 0:
            raise RuntimeError(f"{prefix} race run failed: {r_race.stderr}")
        race_raw = parse_kv_raw(r_race.stdout)
        race_metrics = parse_kv(r_race.stdout)
        if "captured_pk_hex" in race_raw:
            pk_hex = race_raw["captured_pk_hex"]
            r_sign = subprocess.run(
                [str(zero_bins[prefix]), pk_hex, fresh_msg],
                capture_output=True, text=True, timeout=30,
            )
            race_metrics["keyless_sign_rc"] = r_sign.returncode
            if r_sign.returncode == 0:
                sm_hex = r_sign.stdout.strip()
                r_ver = subprocess.run(
                    [str(bins[f"{prefix}_unmodified"]), "verify_keyless", pk_hex, sm_hex, fresh_msg],
                    capture_output=True, text=True, timeout=30,
                )
                if r_ver.returncode != 0:
                    raise RuntimeError(f"{prefix} verify_keyless failed: {r_ver.stderr}")
                race_metrics.update(parse_kv(r_ver.stdout))

        r_serial = subprocess.run(
            [str(bins[f"{prefix}_unmodified"]), "1", "40"],
            capture_output=True, text=True, timeout=30,
        )
        if r_serial.returncode != 0:
            raise RuntimeError(f"{prefix} serial run failed: {r_serial.stderr}")
        r_fixed = subprocess.run(
            [str(bins[f"{prefix}_pthread_once"]), "4", "150"],
            capture_output=True, text=True, timeout=60,
        )
        if r_fixed.returncode != 0:
            raise RuntimeError(f"{prefix} pthread_once run failed: {r_fixed.stderr}")
        results[prefix] = {
            "unmodified_4thread_coldstart": race_metrics,
            "unmodified_serial_control": parse_kv(r_serial.stdout),
            "pthread_once_4thread_control": parse_kv(r_fixed.stdout),
        }
    return results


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
    if problems:
        result["problems"] = problems
    if not all(checks.values()):
        return emit(result, args.output)

    with tempfile.TemporaryDirectory(prefix="snova-13-") as tmp:
        work = Path(tmp)
        try:
            tools = detect_tools(work)
        except Skip as reason:
            result["status"] = "SKIP"
            result["skip_reason"] = str(reason)
            return emit(result, args.output)
        try:
            tsan_res = (
                run_tsan_suite(str(tools["cc"]), work)
                if tools["tsan_available"]
                else {"skipped": "compiler lacks working -fsanitize=thread runtime"}
            )
            cold_res = run_coldstart_p22_suite(str(tools["cc"]), work)
        except (RuntimeError, subprocess.TimeoutExpired, OSError, KeyError, ValueError) as error:
            result.setdefault("problems", []).append(str(error))
            return emit(result, args.output)

    m = result["measurements"]
    m["compiler"] = tools["compiler"]
    m["tsan_available"] = tools["tsan_available"]
    m["thread_sanitizer"] = tsan_res
    m["coldstart_p22_zero_witness"] = cold_res

    c = result["checks"]
    if tools["tsan_available"]:
        for prefix in ("ref_i_k", "opt_v_k"):
            tr = tsan_res[prefix]
            c[f"tsan_{prefix}_unmodified_reports_coldstart_races"] = (
                tr["unmodified_cold_keypair_2threads"]["data_race_reported"] is True
                and tr["unmodified_cold_keypair_2threads"]["returncode"] == 66
                and tr["unmodified_cold_sign_2threads"]["data_race_reported"] is True
                and tr["unmodified_cold_sign_2threads"]["returncode"] == 66
            )
            c[f"tsan_{prefix}_serial_and_pthread_once_controls_clean"] = (
                tr["unmodified_serial_control"]["data_race_reported"] is False
                and tr["unmodified_serial_control"]["returncode"] == 0
                and tr["pthread_once_cold_keypair_2threads"]["data_race_reported"] is False
                and tr["pthread_once_cold_keypair_2threads"]["returncode"] == 0
                and tr["pthread_once_cold_sign_2threads"]["data_race_reported"] is False
                and tr["pthread_once_cold_sign_2threads"]["returncode"] == 0
            )

    for prefix in ("ref_i_k", "opt_v_k"):
        cr = cold_res[prefix]["unmodified_4thread_coldstart"]
        c[f"{prefix}_coldstart_emits_zero_p22_and_rejects_owner_sk"] = (
            cr.get("zero_p22_hits", 0) > 0
            and cr.get("p22_all_zero") == 1
            and cr.get("pk_seed_nonzero") == 1
            and cr.get("owner_sign_rc") == 0
            and cr.get("owner_verify_rc") == -1
        )
        c[f"{prefix}_zero_p22_accepts_pk_only_t12_zero_signature"] = (
            cr.get("keyless_sign_rc") == 0
            and cr.get("keyless_verify_corrupt_pk_rc") == 0
            and cr.get("keyless_msg_recovered") == 1
        )
        c[f"{prefix}_negative_and_pthread_once_controls"] = (
            cr.get("keyless_verify_honest_pk_rc") == -1
            and cr.get("keyless_verify_flipped_msg_rc") == -1
            and cold_res[prefix]["unmodified_serial_control"].get("zero_p22_hits") == 0
            and cold_res[prefix]["pthread_once_4thread_control"].get("zero_p22_hits") == 0
        )

    result["status"] = "PASS" if all(c.values()) and not problems else "FAIL"
    print(f"elapsed {time.monotonic() - started:.1f} s", file=sys.stderr)
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
