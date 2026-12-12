#!/usr/bin/env python3
"""UOV-8: key generation and signing leave secret keys and oil vectors unwiped in heap and stack memory.

Across all 60 implementation directories of UOV-R3 (Reference_Implementation and
Optimized_Implementation/{amd64,avx2,gfni,neon}, 12 variants each), the package
contains zero secret-zeroization calls:

1. In all 20 ``*_pkc_skc`` directories, ``utils_malloc.h:14-17`` defines
   ``static inline void ov_free(void *ptr, size_t len) { (void) len; free(ptr); }``,
   discarding ``len`` and passing the expanded ``sk_t`` buffer (278,087 bytes in
   ``Ip_pkc_skc`` up to 2,801,024 bytes in ``V_pkc_skc``) directly to ``free()``
   in both ``generate_keypair_pkc_skc`` (``ov_keypair.c:216-228``) and
   ``ov_expand_and_sign`` (``ov.c:240-255``).
2. Across all 60 directories, ``crypto_sign_keypair`` leaves ``sk_seed[32]``
   (``sign.c:28``) and ``buf = pk_seed || O`` (``ov_keypair.c:34,117,174``) on
   the dead stack, and ``ov_sign_core`` (``ov.c:97-189``) leaves ``vinegar``,
   ``x_o1``, ``y`` (holding ``O * x_o1``), and ``mat_l1`` on the dead stack.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler, OpenSSL dev files, or linker --wrap).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "UOV"
BASE = SCHEME / "submission/UOV-R3"
REF = BASE / "Reference_Implementation"

TREES = (
    REF,
    BASE / "Optimized_Implementation/amd64",
    BASE / "Optimized_Implementation/avx2",
    BASE / "Optimized_Implementation/gfni",
    BASE / "Optimized_Implementation/neon",
)
VARIANTS = (
    "Ip", "Is", "III", "V",
    "Ip_pkc", "Is_pkc", "III_pkc", "V_pkc",
    "Ip_pkc_skc", "Is_pkc_skc", "III_pkc_skc", "V_pkc_skc",
)
PINNED_ALL60 = {
    "utils_malloc.h": "bf189b27f095717cf98eec2a0db532dcb6fb846994cd7987e1c01197afeed66a",
    "sign.c": "a17c11cb832d875a050fad444387ce486a5c2b354c54ea7fe687515e0d7ebc5e",
    "ov.c": "863e59ecf3838fa8643c3a65e0bfa8cb86eeefaec7a31f1260767b2a7444affc",
    "ov_keypair.c": "3dc87864782255a148d60251ea4776c339f66d33772060da40faf8cbb6a4fb46",
}
SOURCES = (
    "parallel_matrix_op.c",
    "blas_matrix_ref.c",
    "fips202.c",
    "blas_matrix.c",
    "sign.c",
    "ov_keypair.c",
    "utils_prng.c",
    "ov_keypair_computation.c",
    "ov_publicmap.c",
    "utils_hash.c",
    "utils_randombytes.c",
    "aes128_4r_ffs.c",
    "utils.c",
    "ov.c",
)
ZERO_RE = re.compile(
    r"\b(explicit_bzero|OPENSSL_cleanse|memset_s|SecureZeroMemory|sodium_memzero|secure_clear)\b"
)

DRIVER_C = r"""
#define _GNU_SOURCE
#include <openssl/evp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "api.h"
#include "ov.h"
#include "ov_blas.h"
#include "ov_keypair.h"
#include "params.h"
#include "rng.h"

#define STACK_LEN (8u * 1024u * 1024u)

extern void __real_free(void *ptr);

static uint8_t *g_heap_snap = NULL;
static size_t g_heap_snap_len = 0;
static int g_capture_sk = 0;

void __wrap_free(void *ptr) {
    if (g_capture_sk && ptr != NULL && g_heap_snap != NULL) {
        memcpy(g_heap_snap, ptr, g_heap_snap_len);
        g_capture_sk = 0;
    }
    __real_free(ptr);
}

typedef struct {
    int op; /* 0 = keypair, 1 = sign */
    uint8_t *stack_base;
    uint8_t *dead_snap;
    size_t dead_len;
    unsigned char *pk;
    unsigned char *sk;
    unsigned char *sm;
    unsigned long long smlen;
    const unsigned char *msg;
    unsigned long long mlen;
    int rc;
} job_t;

__attribute__((noinline))
static void call_api(job_t *j) {
    if (j->op == 0) {
        j->rc = crypto_sign_keypair(j->pk, j->sk);
    } else {
        j->rc = crypto_sign(j->sm, &j->smlen, j->msg, j->mlen, j->sk);
    }
}

static void *worker(void *arg) {
    job_t *j = (job_t *)arg;
    volatile uint8_t sp_anchor = 0;
    (void)sp_anchor;
    call_api(j);
    /* Snapshot the dead stack below worker's current stack pointer before
     * pthread exit teardown (__nptl_deallocate_tsd) overwrites upper frames. */
    uintptr_t base = (uintptr_t)j->stack_base;
    uintptr_t cur = (uintptr_t)&sp_anchor;
    if (cur > base && (cur - base) <= STACK_LEN) {
        j->dead_len = (size_t)(cur - base);
        for (size_t i = 0; i < j->dead_len; i++) {
            j->dead_snap[i] = j->stack_base[i];
        }
    } else {
        j->dead_len = STACK_LEN;
        memcpy(j->dead_snap, j->stack_base, STACK_LEN);
    }
    return NULL;
}

static size_t count_subslice(const uint8_t *hay, size_t hlen,
                             const uint8_t *needle, size_t nlen) {
    if (nlen == 0 || hlen < nlen) return 0;
    size_t hits = 0;
    const uint8_t *p = hay;
    size_t rem = hlen;
    while (rem >= nlen) {
        const uint8_t *m = memmem(p, rem, needle, nlen);
        if (!m) break;
        hits++;
        size_t adv = (size_t)(m - p) + 1;
        p += adv;
        rem -= adv;
    }
    return hits;
}

static void hex_out(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
}

int main(void) {
    /* Warm up OpenSSL SHAKE256 provider once before worker runs. */
    EVP_MD_CTX *warm = EVP_MD_CTX_new();
    if (warm) {
        uint8_t dummy[8];
        EVP_DigestInit_ex(warm, EVP_shake256(), NULL);
        EVP_DigestUpdate(warm, "warm", 4);
        EVP_DigestFinalXOF(warm, dummy, sizeof(dummy));
        EVP_MD_CTX_free(warm);
    }

    unsigned char entropy[48];
    for (int i = 0; i < 48; i++) entropy[i] = (unsigned char)(0x30 + i);
    randombytes_init(entropy, NULL, 256);

    long pagesz = sysconf(_SC_PAGESIZE);
    if (pagesz <= 0) pagesz = 4096;
    uint8_t *stack_mem = NULL;
    if (posix_memalign((void **)&stack_mem, (size_t)pagesz, STACK_LEN) != 0 || !stack_mem) {
        return 2;
    }
    uint8_t *dead_snap = malloc(STACK_LEN);

    unsigned char *pk = malloc(CRYPTO_PUBLICKEYBYTES);
    unsigned char *sk = malloc(CRYPTO_SECRETKEYBYTES);
    const unsigned char msg1[] = "UOV-8 witness message one";
    const unsigned char msg2[] = "UOV-8 witness fresh forgery check";
    unsigned char *sm1 = malloc(sizeof(msg1) + CRYPTO_BYTES);
    unsigned char *sm2 = malloc(sizeof(msg2) + CRYPTO_BYTES);
    unsigned char *opened = malloc(sizeof(msg2) + CRYPTO_BYTES);
    g_heap_snap_len = sizeof(sk_t);
    g_heap_snap = malloc(g_heap_snap_len);
    if (!dead_snap || !pk || !sk || !sm1 || !sm2 || !opened || !g_heap_snap) return 3;

    memset(stack_mem, 0xA5, STACK_LEN);
    memset(dead_snap, 0xA5, STACK_LEN);
    memset(g_heap_snap, 0x00, g_heap_snap_len);
    g_capture_sk = 1;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    if (pthread_attr_setstack(&attr, stack_mem, STACK_LEN) != 0) return 4;
    job_t j_kp = {0, stack_mem, dead_snap, 0, pk, sk, NULL, 0, NULL, 0, -1};
    pthread_t th;
    if (pthread_create(&th, &attr, worker, &j_kp) != 0) return 5;
    pthread_join(th, NULL);
    pthread_attr_destroy(&attr);
    g_capture_sk = 0;
    if (j_kp.rc != 0) return 6;

    uint8_t true_seed[LEN_SKSEED];
    memcpy(true_seed, sk, LEN_SKSEED);

    sk_t *ref_sk = malloc(sizeof(sk_t));
    if (!ref_sk) return 7;
#if defined(_OV_PKC_SKC)
    expand_sk_implicit_s(ref_sk, true_seed);
#else
    expand_sk(ref_sk, true_seed);
#endif

    uint8_t *prefill = malloc(16384);
    memset(prefill, 0xA5, 16384);
    size_t prefill_seed_hits = count_subslice(prefill, 16384, true_seed, LEN_SKSEED);
    size_t prefill_O_hits = count_subslice(prefill, 16384, ref_sk->O, sizeof(ref_sk->O));
    __real_free(prefill);

    int kp_heap_seed_eq = (memcmp(g_heap_snap, true_seed, LEN_SKSEED) == 0);
    int kp_heap_O_eq = (memcmp(g_heap_snap + LEN_SKSEED, ref_sk->O, sizeof(ref_sk->O)) == 0);

    /* Save sk aside and zero caller sk completely before inspecting dead_snap. */
    unsigned char *saved_sk = malloc(CRYPTO_SECRETKEYBYTES);
    memcpy(saved_sk, sk, CRYPTO_SECRETKEYBYTES);
    explicit_bzero(sk, CRYPTO_SECRETKEYBYTES);

    size_t kp_stack_seed_hits = count_subslice(dead_snap, j_kp.dead_len, true_seed, LEN_SKSEED);
    size_t kp_stack_O_hits = count_subslice(dead_snap, j_kp.dead_len, ref_sk->O, sizeof(ref_sk->O));

    uint8_t recovered_seed[LEN_SKSEED];
    int have_recovered_seed = 0;
    const uint8_t *found_seed = memmem(dead_snap, j_kp.dead_len, true_seed, LEN_SKSEED);
    if (found_seed != NULL) {
        memcpy(recovered_seed, found_seed, LEN_SKSEED);
        have_recovered_seed = 1;
    }

    /* Restore sk and run crypto_sign on fresh 0xA5-prefilled stack. */
    memcpy(sk, saved_sk, CRYPTO_SECRETKEYBYTES);
    __real_free(saved_sk);

    memset(stack_mem, 0xA5, STACK_LEN);
    memset(dead_snap, 0xA5, STACK_LEN);
    memset(g_heap_snap, 0x00, g_heap_snap_len);
    g_capture_sk = 1;
    pthread_attr_init(&attr);
    if (pthread_attr_setstack(&attr, stack_mem, STACK_LEN) != 0) return 8;
    job_t j_sg = {1, stack_mem, dead_snap, 0, pk, sk, sm1, 0, msg1, sizeof(msg1) - 1, -1};
    if (pthread_create(&th, &attr, worker, &j_sg) != 0) return 9;
    pthread_join(th, NULL);
    pthread_attr_destroy(&attr);
    g_capture_sk = 0;
    if (j_sg.rc != 0) return 10;

    int sg_heap_seed_eq = (memcmp(g_heap_snap, true_seed, LEN_SKSEED) == 0);
    int sg_heap_O_eq = (memcmp(g_heap_snap + LEN_SKSEED, ref_sk->O, sizeof(ref_sk->O)) == 0);

    explicit_bzero(sk, CRYPTO_SECRETKEYBYTES);
    int recon_verify_ok = 0;
    if (have_recovered_seed) {
        unsigned char *recon_sk = malloc(CRYPTO_SECRETKEYBYTES);
#if defined(_OV_PKC_SKC)
        memcpy(recon_sk, recovered_seed, LEN_SKSEED);
#else
        expand_sk((sk_t *)recon_sk, recovered_seed);
#endif
        unsigned long long sm2len = 0, m2len = 0;
        int sr = crypto_sign(sm2, &sm2len, msg2, sizeof(msg2) - 1, recon_sk);
        int vr = (sr == 0) ? crypto_sign_open(opened, &m2len, sm2, sm2len, pk) : -1;
        if (sr == 0 && vr == 0 && m2len == sizeof(msg2) - 1 &&
            memcmp(opened, msg2, sizeof(msg2) - 1) == 0) {
            recon_verify_ok = 1;
        }
        explicit_bzero(recon_sk, CRYPTO_SECRETKEYBYTES);
        __real_free(recon_sk);
    }

    const uint8_t *sig = sm1 + (sizeof(msg1) - 1);
    const uint8_t *x_o1 = sig + _V_BYTE;
    uint8_t o_mul_xo1[_V_BYTE];
    uint8_t true_vinegar[_V_BYTE];
    gfmat_prod(o_mul_xo1, ref_sk->O, _V_BYTE, _O, x_o1);
    for (size_t i = 0; i < _V_BYTE; i++) {
        true_vinegar[i] = sig[i] ^ o_mul_xo1[i];
    }

    size_t sg_stack_O_hits = count_subslice(dead_snap, j_sg.dead_len, ref_sk->O, sizeof(ref_sk->O));
    size_t sg_stack_xo1_hits = count_subslice(dead_snap, j_sg.dead_len, x_o1, _O_BYTE);
    size_t sg_stack_vinegar_hits = count_subslice(dead_snap, j_sg.dead_len, true_vinegar, _V_BYTE);
    size_t sg_stack_ox_hits = count_subslice(dead_snap, j_sg.dead_len, o_mul_xo1, _V_BYTE);

    printf("{\"sizeof_sk_t\": %zu, \"sizeof_O\": %zu, "
           "\"prefill_seed_hits\": %zu, \"prefill_O_hits\": %zu, "
           "\"kp_heap_seed_eq\": %d, \"kp_heap_O_eq\": %d, "
           "\"kp_stack_seed_hits\": %zu, \"kp_stack_O_hits\": %zu, "
           "\"recon_verify_ok\": %d, "
           "\"sg_heap_seed_eq\": %d, \"sg_heap_O_eq\": %d, "
           "\"sg_stack_O_hits\": %zu, \"sg_stack_xo1_hits\": %zu, "
           "\"sg_stack_vinegar_hits\": %zu, \"sg_stack_ox_hits\": %zu, "
           "\"pk_prefix\": \"",
           sizeof(sk_t), sizeof(ref_sk->O),
           prefill_seed_hits, prefill_O_hits,
           kp_heap_seed_eq, kp_heap_O_eq,
           kp_stack_seed_hits, kp_stack_O_hits,
           recon_verify_ok,
           sg_heap_seed_eq, sg_heap_O_eq,
           sg_stack_O_hits, sg_stack_xo1_hits,
           sg_stack_vinegar_hits, sg_stack_ox_hits);
    hex_out(pk, 32);
    printf("\", \"sig_hex\": \"");
    hex_out(sig, OV_SIGNATUREBYTES);
    printf("\"}\n");

    explicit_bzero(ref_sk, sizeof(sk_t));
    __real_free(ref_sk);
    __real_free(g_heap_snap);
    __real_free(opened);
    __real_free(sm2);
    __real_free(sm1);
    __real_free(sk);
    __real_free(pk);
    __real_free(dead_snap);
    __real_free(stack_mem);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_sources() -> dict:
    dirs = [tree / var for tree in TREES for var in VARIANTS]
    all_exist = len(dirs) == 60 and all(d.is_dir() for d in dirs)
    hash_matches = True
    for fname, expected in PINNED_ALL60.items():
        for d in dirs:
            if sha256_file(d / fname) != expected:
                hash_matches = False
                break

    zero_calls = []
    for p in BASE.rglob("*"):
        if p.is_file() and p.suffix in {".c", ".h", ".S", ".s"}:
            text = p.read_text(errors="replace")
            for m in ZERO_RE.finditer(text):
                zero_calls.append(f"{p.relative_to(SCHEME)}:{m.group(0)}")

    malloc_lines = (REF / "Ip_pkc_skc/utils_malloc.h").read_text().splitlines()
    ov_free_snippet = "\n".join(malloc_lines[13:17])
    return {
        "directory_count": len(dirs),
        "all_60_exist": all_exist,
        "pinned_hashes_match_all_60": hash_matches,
        "zeroization_calls_found": zero_calls,
        "ov_free_ignores_len": "(void) len;" in ov_free_snippet and "free(ptr);" in ov_free_snippet,
    }


def apply_wipe_patch(src_dir: Path) -> None:
    um = src_dir / "utils_malloc.h"
    um_txt = um.read_text()
    assert "(void) len;" in um_txt
    um.write_text(
        "#include <strings.h>\n"
        + um_txt.replace(
            "(void) len;\n    free(ptr);",
            "if (ptr && len) explicit_bzero(ptr, len);\n    free(ptr);",
            1,
        )
    )

    sc = src_dir / "sign.c"
    sc_txt = sc.read_text()
    assert "    return r;\n}" in sc_txt
    sc.write_text(
        "#include <strings.h>\n"
        + sc_txt.replace(
            "    return r;\n}",
            "    explicit_bzero(sk_seed, sizeof(sk_seed));\n    return r;\n}",
            1,
        )
    )

    ok = src_dir / "ov_keypair.c"
    ok_txt = ok.read_text()
    for anchor in (
        "    calculate_F2_P3( sk->S, rpk_P3, sk->P1, rpk_P2, sk->O );\n    return 0;",
        "    prng_release_publicinputs(&prng1);\n}",
        "    calculate_F2_P3( sk->S, pk->P3, sk->P1, sk->S, sk->O );\n    #endif\n    return 0;",
    ):
        assert anchor in ok_txt, f"missing anchor in ov_keypair.c: {anchor}"
    ok_txt = ok_txt.replace(
        "    calculate_F2_P3( sk->S, rpk_P3, sk->P1, rpk_P2, sk->O );\n    return 0;",
        "    calculate_F2_P3( sk->S, rpk_P3, sk->P1, rpk_P2, sk->O );\n    explicit_bzero(buf, sizeof(buf));\n    return 0;",
        1,
    )
    ok_txt = ok_txt.replace(
        "    prng_release_publicinputs(&prng1);\n}",
        "    prng_release_publicinputs(&prng1);\n    explicit_bzero(buf, sizeof(buf));\n}",
        1,
    )
    ok_txt = ok_txt.replace(
        "    calculate_F2_P3( sk->S, pk->P3, sk->P1, sk->S, sk->O );\n    #endif\n    return 0;",
        "    calculate_F2_P3( sk->S, pk->P3, sk->P1, sk->S, sk->O );\n    #endif\n    explicit_bzero(buf, sizeof(buf));\n    return 0;",
        1,
    )
    ok.write_text("#include <strings.h>\n" + ok_txt)

    ov = src_dir / "ov.c"
    ov_txt = ov.read_text()
    target = "    memcpy( signature + _PUB_N_BYTE, salt, _SALT_BYTE );\n\n    return 0;"
    assert target in ov_txt
    replacement = (
        "    memcpy( signature + _PUB_N_BYTE, salt, _SALT_BYTE );\n"
        "    explicit_bzero(mat_l1, sizeof(mat_l1));\n"
        "    explicit_bzero(vinegar, sizeof(vinegar));\n"
        "    explicit_bzero(r_l1_F1, sizeof(r_l1_F1));\n"
        "    explicit_bzero(y, sizeof(y));\n"
        "    explicit_bzero(x_o1, sizeof(x_o1));\n"
        "    return 0;"
    )
    ov.write_text("#include <strings.h>\n" + ov_txt.replace(target, replacement, 1))


def build_and_run(cc: str, work: Path, variant: str, patched: bool) -> tuple[int, dict | str]:
    vdir = work / f"{variant}_{'patched' if patched else 'unmod'}"
    shutil.copytree(REF / variant, vdir)
    if patched:
        apply_wipe_patch(vdir)
    driver = work / f"driver_{variant}_{'patched' if patched else 'unmod'}.c"
    driver.write_text(DRIVER_C)
    exe = work / f"run_{variant}_{'patched' if patched else 'unmod'}"
    cmd = [
        cc,
        "-O2",
        "-std=gnu99",
        "-pthread",
        "-D_NIST_KAT_",
        f"-I{vdir}",
        f"-I{REF / 'nistkat'}",
        *[str(vdir / s) for s in SOURCES],
        str(REF / "nistkat/rng.c"),
        str(driver),
        "-Wl,--wrap=free",
        "-lcrypto",
        "-o",
        str(exe),
    ]
    comp = subprocess.run(cmd, capture_output=True, text=True)
    if comp.returncode != 0:
        return comp.returncode, comp.stderr
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    if run.returncode != 0:
        return run.returncode, run.stderr or run.stdout
    return 0, json.loads(run.stdout.strip())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional JSON output path")
    args = parser.parse_args()

    cc = shutil.which(os.environ.get("CC", "cc")) or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        print("SKIP UOV-8: no C compiler found", file=sys.stderr)
        return 77

    src_checks = check_sources()

    with tempfile.TemporaryDirectory(prefix="uov8-") as tmp:
        work = Path(tmp)
        probe_c = work / "probe.c"
        probe_c.write_text(
            "#include <openssl/evp.h>\n#include <stdlib.h>\n"
            "extern void __real_free(void *p);\nvoid __wrap_free(void *p){__real_free(p);}\n"
            "int main(void){EVP_MD_CTX *c=EVP_MD_CTX_new();EVP_MD_CTX_free(c);free(NULL);return 0;}\n"
        )
        probe = subprocess.run(
            [cc, str(probe_c), "-Wl,--wrap=free", "-lcrypto", "-o", str(work / "probe")],
            capture_output=True,
            text=True,
        )
        if probe.returncode != 0:
            print(f"SKIP UOV-8: OpenSSL or linker --wrap unavailable: {probe.stderr.strip()}", file=sys.stderr)
            return 77

        jobs = [
            ("Ip_pkc_skc", False),
            ("Ip_pkc_skc", True),
            ("Ip", False),
            ("Ip", True),
        ]
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda item: build_and_run(cc, work, item[0], item[1]), jobs))

    (rc1, pkc_skc_unmod), (rc2, pkc_skc_patch), (rc3, ip_unmod), (rc4, ip_patch) = results
    if any(rc != 0 for rc in (rc1, rc2, rc3, rc4)):
        print(f"FAIL UOV-8 build/run: {results}")
        return 1

    assert isinstance(pkc_skc_unmod, dict) and isinstance(pkc_skc_patch, dict)
    assert isinstance(ip_unmod, dict) and isinstance(ip_patch, dict)

    checks = {
        "all_60_dirs_checked": src_checks["all_60_exist"] and src_checks["pinned_hashes_match_all_60"],
        "zero_secret_wipes_in_package": len(src_checks["zeroization_calls_found"]) == 0,
        "ov_free_ignores_len": src_checks["ov_free_ignores_len"],
        "sizeof_sk_t_ip": pkc_skc_unmod["sizeof_sk_t"] == 278087 and pkc_skc_unmod["sizeof_O"] == 3330,
        "prefill_control_zero_matches": (
            pkc_skc_unmod["prefill_seed_hits"] == 0
            and pkc_skc_unmod["prefill_O_hits"] == 0
            and ip_unmod["prefill_seed_hits"] == 0
            and ip_unmod["prefill_O_hits"] == 0
        ),
        "pkc_skc_freed_heap_holds_seed_and_O_after_keypair": (
            pkc_skc_unmod["kp_heap_seed_eq"] == 1 and pkc_skc_unmod["kp_heap_O_eq"] == 1
        ),
        "pkc_skc_freed_heap_holds_seed_and_O_after_sign": (
            pkc_skc_unmod["sg_heap_seed_eq"] == 1 and pkc_skc_unmod["sg_heap_O_eq"] == 1
        ),
        "pkc_skc_dead_stack_holds_seed_and_signing_vectors": (
            pkc_skc_unmod["kp_stack_seed_hits"] >= 1
            and pkc_skc_unmod["sg_stack_xo1_hits"] >= 1
            and pkc_skc_unmod["sg_stack_vinegar_hits"] >= 1
            and pkc_skc_unmod["sg_stack_ox_hits"] >= 1
        ),
        "classic_ip_dead_stack_holds_seed_O_and_signing_vectors": (
            ip_unmod["kp_stack_seed_hits"] >= 1
            and ip_unmod["kp_stack_O_hits"] >= 1
            and ip_unmod["sg_stack_xo1_hits"] >= 1
            and ip_unmod["sg_stack_vinegar_hits"] >= 1
            and ip_unmod["sg_stack_ox_hits"] >= 1
        ),
        "reconstructed_key_signs_and_verifies_fresh_message": (
            pkc_skc_unmod["recon_verify_ok"] == 1 and ip_unmod["recon_verify_ok"] == 1
        ),
        "patched_control_wipes_heap_and_stack": (
            pkc_skc_patch["kp_heap_seed_eq"] == 0
            and pkc_skc_patch["kp_heap_O_eq"] == 0
            and pkc_skc_patch["sg_heap_seed_eq"] == 0
            and pkc_skc_patch["sg_heap_O_eq"] == 0
            and pkc_skc_patch["kp_stack_seed_hits"] == 0
            and pkc_skc_patch["kp_stack_O_hits"] == 0
            and pkc_skc_patch["sg_stack_O_hits"] == 0
            and pkc_skc_patch["sg_stack_xo1_hits"] == 0
            and pkc_skc_patch["sg_stack_vinegar_hits"] == 0
            and pkc_skc_patch["sg_stack_ox_hits"] == 0
            and ip_patch["kp_stack_seed_hits"] == 0
            and ip_patch["kp_stack_O_hits"] == 0
            and ip_patch["sg_stack_xo1_hits"] == 0
            and ip_patch["sg_stack_vinegar_hits"] == 0
            and ip_patch["sg_stack_ox_hits"] == 0
        ),
        "patched_control_outputs_identical": (
            pkc_skc_unmod["pk_prefix"] == pkc_skc_patch["pk_prefix"]
            and pkc_skc_unmod["sig_hex"] == pkc_skc_patch["sig_hex"]
            and ip_unmod["pk_prefix"] == ip_patch["pk_prefix"]
            and ip_unmod["sig_hex"] == ip_patch["sig_hex"]
        ),
    }

    report = {
        "finding": "UOV-8",
        "source_checks": src_checks,
        "Ip_pkc_skc_unmodified": pkc_skc_unmod,
        "Ip_pkc_skc_patched_control": pkc_skc_patch,
        "Ip_unmodified": ip_unmod,
        "Ip_patched_control": ip_patch,
        "checks": checks,
        "status": "PASS" if all(checks.values()) else "FAIL",
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    print("PASS UOV-8" if all(checks.values()) else f"FAIL UOV-8: {checks}")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
