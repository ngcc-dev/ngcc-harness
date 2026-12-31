#!/usr/bin/env python3
"""SQIsign-27: Unvalidated secret-key decoding lets malformed keys crash, time out, abort, or emit invalid signatures in crypto_sign.

Verifies on unmodified pinned SQIsign sources (with all builds confined to a
temporary directory and all malformed-key calls isolated in child processes):

1. Three-tree source pins:
   - Pins sqisign.c, encode_secret.c, sign.c, ideal.c, lattice.c, protocol.c,
     mp.c, and dim2id2iso.c across Reference_Implementation, broadwell, and
     arm64 (24 file digests) and checks the unvalidated secret_key_from_bytes
     unpack, NDEBUG-stripped division assertions, uncapped rejection loops, and
     unconditional abort() site.
2. Honest-signing timing baseline per level (Reference builds):
   - Times three honest crypto_sign calls per level in-process, verifies each
     result outside the timed region, and uses the slowest as the baseline.
     Mode 2 and sweep timeouts are at least 20x that baseline; other raw-child
     cases also use baseline-scaled timeouts, and fork/wait cases record actual
     elapsed time so a slow honest host is not misclassified.
3. Malformed-secret-key runtime outcomes through crypto_sign (Reference only;
   broadwell and arm64 share the pinned files but are not executed):
   - Mode 1 (N_sk = 0): raw OS SIGFPE divide-by-zero at all three levels. This
     check requires a trapping x86 host; on any other host it is reported as
     SKIP (never as PASS). AArch64 non-trapping udiv behaviour is
     source-derived only.
   - Mode 2 (single-byte x_sk / y_sk perturbation breaking
     (2*x_sk)^2 + (2*y_sk + 1)^2 + p == 0 mod 4*N_sk with N_sk > 1 odd):
     observed timeout (>= 20x the honest baseline) at all three levels. This
     is a timeout observation, not a proof of non-termination.
   - Mode 3 (odd N_sk interior byte corruption, p324_3 only): quat_qlapoty
     returns 0 and dim2id2iso_ideal_to_isogeny_qlapoty terminates with raw OS
     SIGABRT. The abort site itself is SQIsign-25's dim2id2iso.c:40; only its
     reachability from a malformed secret key is new here.
   - Mode 4 (M_sk[0][0] ^= 2 preserving valid I_sk and odd det(M_sk)):
     crypto_sign returns 0 while crypto_sign_open rejects (-1) at all three
     levels.
4. Deterministic 28-case single-byte and boundary corruption sweep + repaired
   validation control on p324_3:
   - Unmodified p324_3 exhibits all four outcome classes across the 28-case
     corpus (SIGFPE counted only on trapping hosts).
   - A temporary repaired p324_3 build enforcing pre-sign structural secret-key
     validation (canonical pk + curve check, N_sk > 1 odd, 0 <= x_sk, y_sk < N_sk,
     (2*x_sk)^2 + (2*y_sk + 1)^2 + p == 0 mod 4*N_sk, normalized odd-det M_sk)
     plus a post-sign protocols_verify self-check rejects 28/28 corpus keys
     cleanly with -1 while passing 4/4 honest keygen/sign/open round-trips.
     The pre-sign checks are what prevent crashes and timeouts; the post-sign
     self-check only catches invalid successful signatures. Passing this corpus
     does not prove the structural checks complete for every cross-field
     malformed key.

Exit status: 0 PASS or PASS_WITH_SKIP (Mode 1 SIGFPE check skipped on a
non-trapping host), 1 FAIL, 77 SKIP (missing C compiler, make, POSIX fork, or
submission tree).
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
PACKAGE = SCHEME / "submission/SQIsign"
REF = PACKAGE / "Reference_Implementation"

TREES = (
    "Reference_Implementation",
    "Additional_Implementations/broadwell",
    "Additional_Implementations/arm64",
)
PINNED_FILES = {
    "src/sqisign.c": "05181678099047318c2e52c57c8f655b85314dc745c0752b2fd55352e38ca95e",
    "src/signature/ref/lvlx/encode_secret.c": "2e47ab585a63451aa6d3bf162329a4c502d04c44edbc9ab7055a7cd2cd150c16",
    "src/signature/ref/lvlx/sign.c": "bd85afe08014ce00bd2f839257735eb9c302bd2271044b644b06588474a21dd8",
    "src/quaternion/ref/lvlx/ideal.c": "1cd3bbfd3d098fac7e061c3285705a53ea62b4625f125009d141df6e1560acc3",
    "src/quaternion/ref/lvlx/lattice.c": "c0b856a89743ee1db266960d487b10863bbde3bdf8c1518487b25c2e1261fb1b",
    "src/quaternion/ref/lvlx/protocol.c": "ebe26e91ba2e7167787f320ac67fc3baad13dcdbb36d54b02a96b041e548dcb9",
    "src/mp/ref/lvlx/mp.c": "08da97fe30cd2c2801f580502557013015722c1897f18c5db58dbcbca99ed318",
    "src/id2iso/ref/lvlx/dim2id2iso.c": "094a5446ecbcc684e2dc9bcd66430c7aa70cef2113851f3fdb18424c860673ee",
}

LEVELS = {
    "p324_3": {"p": 3 * (1 << 324) - 1, "fp_bytes": 41, "pk_bytes": 83, "chl_bytes": 16, "sk_bytes": 270, "sig_bytes": 200, "timeout_offset": 152},
    "p500_27": {"p": 27 * (1 << 500) - 1, "fp_bytes": 64, "pk_bytes": 129, "chl_bytes": 24, "sk_bytes": 417, "sig_bytes": 306, "timeout_offset": 300},
    "p664_17": {"p": 17 * (1 << 664) - 1, "fp_bytes": 84, "pk_bytes": 169, "chl_bytes": 32, "sk_bytes": 549, "sig_bytes": 406, "timeout_offset": 301},
}

MESSAGE = b"SQIsign-27 malformed secret-key validation check"
# Timeouts are reported only as observed timeouts at >= TIMEOUT_FACTOR x the
# slowest of three honest crypto_sign calls at the same level.
TIMEOUT_FACTOR = 20.0
SIGN_SEED = bytes((5 + 13 * i) & 255 for i in range(48))

# Helper installed only inside fast-sweep child processes so SIGFPE/SIGABRT/SIGALRM
# exit immediately with 128+sig without triggering slow system core-dump helpers.
FAST_CHILD_HELPER_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <stdint.h>
#include <sys/time.h>
#include <unistd.h>

static void sq27_fast_sig_handler(int sig)
{
    _exit(128 + sig);
}

__attribute__((visibility("default")))
void sq27_arm_fast_child_traps(int timeout_ms)
{
    struct sigaction sa;
    sa.sa_handler = sq27_fast_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGFPE, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);

    struct itimerval it;
    it.it_interval.tv_sec = 0;
    it.it_interval.tv_usec = 0;
    it.it_value.tv_sec = timeout_ms / 1000;
    it.it_value.tv_usec = (timeout_ms % 1000) * 1000;
    setitimer(ITIMER_REAL, &it, NULL);
}
"""

REPAIRED_VALIDATE_C = r"""
int
secret_key_validate_and_unpack(secret_key_t *sk, public_key_t *pk, const unsigned char *enc)
{
    /* (i) Canonical field encoding, valid Montgomery curve A != +/-2, and bounded hint check */
    fp2_t A_chk;
    if (fp2_decode(&A_chk, enc) != 0xFFFFFFFF)
        return 0;
    if (!ec_curve_verify_A(&A_chk))
        return 0;
    uint8_t hint = enc[FP2_ENCODED_BYTES];
    /* Guard against SQIsign-14 Re(A^2) == 2 fallback non-termination on hint_P == 0, hA == 1 */
    if ((hint >> 1) == 0 && (hint & 1) == 1) {
        fp2_t A2, two;
        fp2_sqr(&A2, &A_chk);
        fp2_set_small(&two, 2);
        if (fp_is_equal(&A2.re, &two.re))
            return 0;
    }

    secret_key_from_bytes(sk, pk, enc);

    ec_curve_t curve_chk = pk->curve;
    ec_basis_t B_chk;
    if (!ec_curve_to_basis_2f_from_hint(&B_chk, &curve_chk, CHALLENGE_BITS + EC_EXTRA_TORSION, pk->hint_pk))
        return 0;

    /* (ii) N_sk > 1 and N_sk odd */
    const ibz_t *N = &sk->secret_ideal.norm;
    const ibz_t *x = &sk->secret_ideal.x;
    const ibz_t *y = &sk->secret_ideal.y;
    if (ibz_cmp(N, &ibz_const_one) <= 0 || !ibz_is_odd(N))
        return 0;

    /* (iii) 0 <= x_sk < N_sk and 0 <= y_sk < N_sk */
    if (ibz_cmp(x, &ibz_const_zero) < 0 || ibz_cmp(x, N) >= 0)
        return 0;
    if (ibz_cmp(y, &ibz_const_zero) < 0 || ibz_cmp(y, N) >= 0)
        return 0;

    /* (iv) Inert O_0-ideal norm congruence: (2*x_sk)^2 + (2*y_sk + 1)^2 + p == 0 (mod 4*N_sk) */
    ibz_t tx, ty, sum, t1, fourN, rem;
    ibz_init(&tx);
    ibz_init(&ty);
    ibz_init(&sum);
    ibz_init(&t1);
    ibz_init(&fourN);
    ibz_init(&rem);
    ibz_add(&tx, x, x);
    ibz_mul(&sum, &tx, &tx);
    ibz_add(&ty, y, y);
    ibz_add(&ty, &ty, &ibz_const_one);
    ibz_mul(&t1, &ty, &ty);
    ibz_add(&sum, &sum, &t1);
    ibz_add(&sum, &sum, &QUATALG_PINFTY.p);
    ibz_mul_2exp(&fourN, N, 2);
    ibz_mod(&rem, &sum, &fourN);
    if (!ibz_is_zero(&rem))
        return 0;

    /* (v) M_sk canonical in [0, 2^CHALLENGE_BITS), normalized, and det(M_sk) odd */
    ibz_t mid, bound, det, ad, bc;
    ibz_init(&mid);
    ibz_init(&bound);
    ibz_init(&det);
    ibz_init(&ad);
    ibz_init(&bc);
    ibz_mul_2exp(&mid, &ibz_const_one, CHALLENGE_BITS - 1);
    ibz_mul_2exp(&bound, &mid, 1);
    int normal = 0;
    for (int i = 0; i < 2; ++i) {
        for (int j = 0; j < 2; ++j) {
            const ibz_t *e = &sk->mat_BAcan_to_BA0_two.m[i][j];
            if (ibz_cmp(e, &ibz_const_zero) < 0 || ibz_cmp(e, &bound) >= 0)
                return 0;
            if (!normal) {
                int r = ibz_cmp(e, &mid);
                if (r > 0)
                    return 0;
                normal = (r < 0 && !ibz_is_zero(e));
            }
        }
    }
    ibz_mul(&ad, &sk->mat_BAcan_to_BA0_two.m[0][0], &sk->mat_BAcan_to_BA0_two.m[1][1]);
    ibz_mul(&bc, &sk->mat_BAcan_to_BA0_two.m[0][1], &sk->mat_BAcan_to_BA0_two.m[1][0]);
    ibz_sub(&det, &ad, &bc);
    if (!ibz_is_odd(&det))
        return 0;

    return 1;
}
"""


class ApiMeta(ctypes.Structure):
    _fields_ = [
        ("abi", ctypes.c_uint32),
        ("scheme", ctypes.c_char_p),
        ("parameter", ctypes.c_char_p),
        ("implementation", ctypes.c_char_p),
        ("pk", ctypes.c_uint64),
        ("sk", ctypes.c_uint64),
        ("sig", ctypes.c_uint64),
    ]


def cbuf(data: bytes | int):
    if isinstance(data, int):
        return (ctypes.c_ubyte * data)()
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


def find_compiler() -> str | None:
    for cand in (os.environ.get("CC"), "cc", "gcc", "clang"):
        if cand and shutil.which(cand):
            return cand
    return None


def load_lib(path: Path):
    lib = ctypes.CDLL(str(path))
    bp = ctypes.POINTER(ctypes.c_ubyte)
    lib.nist_sig_get_api.restype = ctypes.POINTER(ApiMeta)
    lib.nist_sig_seed.argtypes = [bp]
    lib.nist_sig_seed.restype = ctypes.c_int
    lib.nist_sig_keypair.argtypes = [bp, bp]
    lib.nist_sig_keypair.restype = ctypes.c_int
    lib.nist_sig_sign.argtypes = [bp, ctypes.POINTER(ctypes.c_uint64), bp, ctypes.c_uint64, bp]
    lib.nist_sig_sign.restype = ctypes.c_int
    lib.nist_sig_open.argtypes = [bp, ctypes.POINTER(ctypes.c_uint64), bp, ctypes.c_uint64, bp]
    lib.nist_sig_open.restype = ctypes.c_int
    lib.sq27_arm_fast_child_traps.argtypes = [ctypes.c_int]
    lib.sq27_arm_fast_child_traps.restype = None
    return lib


def apply_repaired_patch(rep_ref: Path) -> None:
    sig_h = rep_ref / "src/signature/ref/include/signature.h"
    enc_c = rep_ref / "src/signature/ref/lvlx/encode_secret.c"
    sqi_c = rep_ref / "src/sqisign.c"

    h_txt = sig_h.read_text(encoding="utf-8")
    target_h = "void secret_key_from_bytes(secret_key_t *sk, public_key_t *pk, const unsigned char *enc);"
    if h_txt.count(target_h) != 1:
        raise RuntimeError("unexpected signature.h layout")
    sig_h.write_text(
        h_txt.replace(
            target_h,
            target_h + "\nint secret_key_validate_and_unpack(secret_key_t *sk, public_key_t *pk, const unsigned char *enc);",
            1,
        ),
        encoding="utf-8",
    )

    e_txt = enc_c.read_text(encoding="utf-8")
    enc_c.write_text(e_txt + "\n" + REPAIRED_VALIDATE_C, encoding="utf-8")

    s_txt = sqi_c.read_text(encoding="utf-8")
    old_block = (
        "    secret_key_init(&skt);\n"
        "    secret_key_from_bytes(&skt, &pkt, sk);\n\n"
        "    ret = -!protocols_sign(&sigt, &pkt, &skt, m, mlen);\n"
        "    if (ret != 0) {\n"
        "        *siglen = 0;\n"
        "        return ret;\n"
        "    }"
    )
    new_block = (
        "    secret_key_init(&skt);\n"
        "    if (!secret_key_validate_and_unpack(&skt, &pkt, sk)) {\n"
        "        *siglen = 0;\n"
        "        return -1;\n"
        "    }\n\n"
        "    ret = -!protocols_sign(&sigt, &pkt, &skt, m, mlen);\n"
        "    if (ret != 0 || !protocols_verify(&sigt, &pkt, m, mlen)) {\n"
        "        *siglen = 0;\n"
        "        return -1;\n"
        "    }"
    )
    if s_txt.count(old_block) != 1:
        raise RuntimeError("unexpected sqisign.c layout")
    sqi_c.write_text(s_txt.replace(old_block, new_block, 1), encoding="utf-8")


def make_compile_cmd(parameter: str, out_so: Path, helper_c: Path, ref_override: Path | None = None) -> list[str]:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), f"lib/{parameter}.so"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if dry.returncode != 0:
        raise RuntimeError(dry.stdout + dry.stderr)
    line = next((item for item in dry.stdout.splitlines() if " -shared " in item), None)
    if line is None:
        raise RuntimeError(f"could not obtain compile command for {parameter}")
    cmd = shlex.split(line)
    if ref_override is not None:
        cmd = [tok.replace("submission/SQIsign/Reference_Implementation", str(ref_override)) for tok in cmd]
    cmd[cmd.index("-o") + 1] = str(out_so)
    cmd.insert(cmd.index("-lm"), str(helper_c))
    return cmd


def check_honest_key_invariants(sk_bytes: bytes, params: dict) -> bool:
    p = params["p"]
    fp_len = params["fp_bytes"]
    pk_len = params["pk_bytes"]
    chl_len = params["chl_bytes"]
    lam = 8 * chl_len

    a_re = int.from_bytes(sk_bytes[:fp_len], "little")
    a_im = int.from_bytes(sk_bytes[fp_len : 2 * fp_len], "little")
    n_sk = int.from_bytes(sk_bytes[pk_len : pk_len + fp_len], "little")
    x_sk = int.from_bytes(sk_bytes[pk_len + fp_len : pk_len + 2 * fp_len], "little")
    y_sk = int.from_bytes(sk_bytes[pk_len + 2 * fp_len : pk_len + 3 * fp_len], "little")
    m_off = pk_len + 3 * fp_len
    m_entries = [
        int.from_bytes(sk_bytes[m_off + k * chl_len : m_off + (k + 1) * chl_len], "little")
        for k in range(4)
    ]
    det_m = m_entries[0] * m_entries[3] - m_entries[1] * m_entries[2]
    norm_lhs = (2 * x_sk) ** 2 + (2 * y_sk + 1) ** 2 + p
    return (
        0 <= a_re < p
        and 0 <= a_im < p
        and n_sk > 1
        and (n_sk & 1) == 1
        and 0 <= x_sk < n_sk
        and 0 <= y_sk < n_sk
        and norm_lhs % (4 * n_sk) == 0
        and all(0 <= val < (1 << lam) for val in m_entries)
        and (det_m & 1) == 1
    )


def run_raw_signal_case(lib, pk_bytes: bytes, bad_sk: bytes, sig_len: int, timeout_s: float = 2.5) -> dict:
    """Run one malformed-key sign call WITHOUT catching SIGFPE/SIGABRT so waitpid observes raw OS WIFSIGNALED."""
    r_fd, w_fd = os.pipe()
    started = time.monotonic()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 2)
        os.close(devnull)
        lib.nist_sig_seed(cbuf(SIGN_SEED))
        sm = cbuf(sig_len + len(MESSAGE))
        smlen = ctypes.c_uint64()
        rc_sign = lib.nist_sig_sign(sm, ctypes.byref(smlen), cbuf(MESSAGE), len(MESSAGE), cbuf(bad_sk))
        rc_open = -99
        if rc_sign == 0:
            m_out = cbuf(sig_len + len(MESSAGE))
            mlen = ctypes.c_uint64()
            rc_open = lib.nist_sig_open(m_out, ctypes.byref(mlen), sm, smlen.value, cbuf(pk_bytes))
        os.write(w_fd, f"{rc_sign},{rc_open}".encode("ascii"))
        os.close(w_fd)
        os._exit(0)

    os.close(w_fd)
    deadline = started + timeout_s
    st = None
    while time.monotonic() < deadline:
        wpid, status = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            st = status
            break
        time.sleep(0.01)
    if st is None:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        os.close(r_fd)
        return {"outcome": "TIMEOUT", "signal": None, "rc_sign": None, "rc_open": None,
                "elapsed_s": time.monotonic() - started}

    payload = os.read(r_fd, 64).decode("ascii", errors="replace")
    os.close(r_fd)
    if os.WIFSIGNALED(st):
        sig_num = os.WTERMSIG(st)
        sig_name = signal.Signals(sig_num).name
        return {"outcome": sig_name, "signal": sig_num, "rc_sign": None, "rc_open": None,
                "elapsed_s": time.monotonic() - started}
    parts = payload.split(",")
    rc_s = int(parts[0]) if len(parts) == 2 and parts[0] else -999
    rc_o = int(parts[1]) if len(parts) == 2 and parts[1] else -999
    outcome = (
        "VALID_OK"
        if (rc_s == 0 and rc_o == 0)
        else "FAIL_OPEN_INVALID_SIG"
        if (rc_s == 0 and rc_o != 0)
        else "CLEAN_REJECT"
    )
    return {"outcome": outcome, "signal": None, "rc_sign": rc_s, "rc_open": rc_o,
            "elapsed_s": time.monotonic() - started}


def run_parallel_fast_sweep(lib, pk_bytes: bytes, cases: list[tuple[str, bytes]], sig_len: int, timeout_ms: int = 550, concurrency: int = 8) -> dict[str, str]:
    """Single-threaded POSIX fork batch runner using C setitimer/sigaction traps for sub-second sweeps."""
    results: dict[str, str] = {}
    queue = list(cases)
    active: dict[int, tuple[str, int]] = {}

    def classify_exit(code: int, payload: str) -> str:
        if code == 128 + signal.SIGFPE:
            return "SIGFPE"
        if code == 128 + signal.SIGABRT:
            return "SIGABRT"
        if code == 128 + signal.SIGALRM:
            return "TIMEOUT"
        if code > 128:
            return f"SIG_{code - 128}"
        parts = payload.split(",")
        rc_s = int(parts[0]) if len(parts) == 2 and parts[0] else -999
        rc_o = int(parts[1]) if len(parts) == 2 and parts[1] else -999
        if rc_s == 0 and rc_o == 0:
            return "VALID_OK"
        if rc_s == 0 and rc_o != 0:
            return "FAIL_OPEN_INVALID_SIG"
        if rc_s == -1:
            return "CLEAN_REJECT"
        return f"RET_{rc_s}"

    while queue or active:
        while queue and len(active) < concurrency:
            name, bad_sk = queue.pop(0)
            r_fd, w_fd = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(r_fd)
                for other_fd in [fd for _, fd in active.values()]:
                    os.close(other_fd)
                devnull = os.open(os.devnull, os.O_WRONLY)
                os.dup2(devnull, 2)
                os.close(devnull)
                lib.sq27_arm_fast_child_traps(timeout_ms)
                lib.nist_sig_seed(cbuf(SIGN_SEED))
                sm = cbuf(sig_len + len(MESSAGE))
                smlen = ctypes.c_uint64()
                rc_sign = lib.nist_sig_sign(sm, ctypes.byref(smlen), cbuf(MESSAGE), len(MESSAGE), cbuf(bad_sk))
                rc_open = -99
                if rc_sign == 0:
                    m_out = cbuf(sig_len + len(MESSAGE))
                    mlen = ctypes.c_uint64()
                    rc_open = lib.nist_sig_open(m_out, ctypes.byref(mlen), sm, smlen.value, cbuf(pk_bytes))
                os.write(w_fd, f"{rc_sign},{rc_open}".encode("ascii"))
                os.close(w_fd)
                os._exit(0)
            os.close(w_fd)
            active[pid] = (name, r_fd)

        wpid, st = os.waitpid(-1, 0)
        name, r_fd = active.pop(wpid)
        payload = os.read(r_fd, 64).decode("ascii", errors="replace")
        os.close(r_fd)
        if os.WIFSIGNALED(st):
            sig_num = os.WTERMSIG(st)
            results[name] = "TIMEOUT" if sig_num == signal.SIGALRM else signal.Signals(sig_num).name
        else:
            results[name] = classify_exit(os.WEXITSTATUS(st), payload)

    return results


def build_p324_corpus(sk_b: bytes) -> list[tuple[str, bytes]]:
    p = LEVELS["p324_3"]["p"]
    n_sk = int.from_bytes(sk_b[83:124], "little")
    cases: list[tuple[str, bytes]] = [
        ("pk_re_noncanonical_p", p.to_bytes(41, "little") + sk_b[41:]),
        ("pk_singular_A_eq_2", (2).to_bytes(41, "little") + (0).to_bytes(41, "little") + sk_b[82:]),
        ("pk_invalid_hint_0xff", sk_b[:82] + b"\xff" + sk_b[83:]),
        ("N_sk_zero", sk_b[:83] + b"\x00" * 41 + sk_b[124:]),
        ("N_sk_one", sk_b[:83] + (1).to_bytes(41, "little") + sk_b[124:]),
        ("N_sk_two", sk_b[:83] + (2).to_bytes(41, "little") + sk_b[124:]),
        ("N_sk_even_clear_lsb", sk_b[:83] + bytes([sk_b[83] & 0xFE]) + sk_b[84:]),
        ("x_sk_eq_N_sk", sk_b[:124] + n_sk.to_bytes(41, "little") + sk_b[165:]),
        ("y_sk_eq_N_sk", sk_b[:165] + n_sk.to_bytes(41, "little") + sk_b[206:]),
        ("M_sk_all_zero", sk_b[:206] + b"\x00" * 64),
        ("M_sk_00_xor_2_odd_det", sk_b[:206] + bytes([sk_b[206] ^ 0x02]) + sk_b[207:]),
        ("M_sk_unnormalized_high_bit", sk_b[:221] + bytes([sk_b[221] | 0x80]) + sk_b[222:]),
        ("all_zero_sk", b"\x00" * 270),
        ("all_ff_sk", b"\xff" * 270),
    ]
    for off in (90, 100, 120, 123, 124, 130, 152, 158, 164, 166, 170, 206, 222, 238):
        mut = bytearray(sk_b)
        mut[off] ^= 0x01
        cases.append((f"byte_{off}_xor_01", bytes(mut)))
    return cases


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="optional path to write JSON report")
    args = parser.parse_args()

    result: dict = {
        "id": "SQIsign-27",
        "scheme": "SQIsign",
        "severity": "Low",
        "status": "SKIP",
    }

    missing = []
    if find_compiler() is None:
        missing.append("C compiler (cc/gcc/clang)")
    if shutil.which("make") is None:
        missing.append("make")
    if not hasattr(os, "fork"):
        missing.append("POSIX os.fork")
    if missing or not REF.is_dir():
        reason = (
            "missing required tool(s): " + ", ".join(missing)
            if missing
            else "missing official SQIsign submission sources"
        )
        result["reason"] = reason
        rendered = json.dumps(result, indent=2) + "\n"
        sys.stdout.write(f"SKIP: {reason}\n")
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        return 77

    checks: dict[str, bool] = {}
    skipped: dict[str, str] = {}

    # 1. Three-tree source pins and structural checks
    pins_ok = True
    for tree in TREES:
        for rel, expected in PINNED_FILES.items():
            fp = PACKAGE / tree / rel
            if not fp.is_file() or hashlib.sha256(fp.read_bytes()).hexdigest() != expected:
                pins_ok = False
    checks["all_24_three_tree_source_digests_match"] = pins_ok

    makefile_txt = (SCHEME / "Makefile").read_text(encoding="utf-8")
    enc_txt = (REF / "src/signature/ref/lvlx/encode_secret.c").read_text(encoding="utf-8")
    ideal_txt = (REF / "src/quaternion/ref/lvlx/ideal.c").read_text(encoding="utf-8")
    lat_txt = (REF / "src/quaternion/ref/lvlx/lattice.c").read_text(encoding="utf-8")
    mp_txt = (REF / "src/mp/ref/lvlx/mp.c").read_text(encoding="utf-8")
    dim2_txt = (REF / "src/id2iso/ref/lvlx/dim2id2iso.c").read_text(encoding="utf-8")
    sqi_txt = (REF / "src/sqisign.c").read_text(encoding="utf-8")

    checks["source_secret_key_from_bytes_is_void_and_unchecked"] = (
        "void\nsecret_key_from_bytes(secret_key_t *sk, public_key_t *pk, const byte_t *enc)" in enc_txt
        and "secret_key_from_bytes(&skt, &pkt, sk);\n\n    ret = -!protocols_sign(" in sqi_txt
    )
    checks["source_ndebug_strips_zero_divisor_asserts_and_retains_loop_and_abort"] = (
        "-DNDEBUG" in makefile_txt
        and "assert(!ibz_is_zero(b));" in mp_txt
        and "assert(v[vlen - 1] != 0);" in mp_txt
        and "q[i] = (digit_t)(num / d);" in mp_txt
        and "while (!found) {" in ideal_txt[ideal_txt.index("quat_ideal_small_equivalent_coprime_enumeration"):]
        and "} while ((ibz_get(&tmp) % 4 == 0) || (ibz_cmp(&tmp, &rad) > 0));" in lat_txt
        and 'fprintf(stderr, "Qlapoty failed.' in dim2_txt
        and "abort();" in dim2_txt
    )

    arch = platform.machine().lower()
    traps_div_zero = arch in ("x86_64", "amd64", "i386", "i686")
    measurements: dict = {"host_arch": arch, "levels": {}}

    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        helper_c = td / "fast_child_helper.c"
        helper_c.write_text(FAST_CHILD_HELPER_C, encoding="utf-8")

        repaired_ref = td / "repaired_ref"
        shutil.copytree(REF, repaired_ref)
        apply_repaired_patch(repaired_ref)

        build_specs = [
            ("p324_3", td / "p324_3.so", None),
            ("p500_27", td / "p500_27.so", None),
            ("p664_17", td / "p664_17.so", None),
            ("p324_3", td / "p324_3_repaired.so", repaired_ref),
        ]
        procs = []
        for param, out_so, override in build_specs:
            cmd = make_compile_cmd(param, out_so, helper_c, override)
            procs.append((out_so.name, subprocess.Popen(cmd, cwd=SCHEME, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)))
        for label, proc in procs:
            out, err = proc.communicate()
            if proc.returncode != 0:
                raise RuntimeError(f"build failed for {label}:\n{out}\n{err}")

        keygen_seed = bytes(range(48))
        p324_honest_pair: tuple[bytes, bytes] | None = None
        p324_baseline_s = 0.0

        # 2. All-level honest controls + Modes 1, 2, and 4 (plus Mode 3 raw SIGABRT on p324_3)
        for level, params in LEVELS.items():
            lib = load_lib(td / f"{level}.so")
            meta = lib.nist_sig_get_api().contents
            pk_len, sk_len, sig_len = int(meta.pk), int(meta.sk), int(meta.sig)
            fp_len = params["fp_bytes"]
            if (pk_len, sk_len, sig_len) != (params["pk_bytes"], params["sk_bytes"], params["sig_bytes"]):
                raise RuntimeError(f"unexpected {level} API sizes")

            if lib.nist_sig_seed(cbuf(keygen_seed)) != 0:
                raise RuntimeError(f"{level}: keygen seed failed")
            pk_buf, sk_buf = cbuf(pk_len), cbuf(sk_len)
            if lib.nist_sig_keypair(pk_buf, sk_buf) != 0:
                raise RuntimeError(f"{level}: keypair failed")
            pk_b, sk_b = bytes(pk_buf), bytes(sk_buf)

            honest_inv = check_honest_key_invariants(sk_b, params)
            honest_times = []
            for _ in range(3):
                lib.nist_sig_seed(cbuf(SIGN_SEED))
                sm_h = cbuf(sig_len + len(MESSAGE))
                smlen_h = ctypes.c_uint64()
                t0 = time.monotonic()
                rc_h = lib.nist_sig_sign(sm_h, ctypes.byref(smlen_h), cbuf(MESSAGE), len(MESSAGE), sk_buf)
                honest_times.append(time.monotonic() - t0)
                if rc_h != 0:
                    raise RuntimeError(f"{level}: honest baseline signing failed")
                # Verify outside the timed region so a slow/invalid baseline cannot set the timeout gate.
                mout_h = cbuf(sig_len + len(MESSAGE))
                mlen_h = ctypes.c_uint64()
                rc_open_h = lib.nist_sig_open(mout_h, ctypes.byref(mlen_h), sm_h, smlen_h.value, pk_buf)
                if rc_open_h != 0 or bytes(mout_h[: mlen_h.value]) != MESSAGE:
                    raise RuntimeError(f"{level}: honest baseline verification failed")
            baseline_s = max(honest_times)
            raw_timeout_s = max(2.5, TIMEOUT_FACTOR * baseline_s)
            mode2_timeout_s = max(0.75, TIMEOUT_FACTOR * baseline_s)
            honest_run = run_raw_signal_case(lib, pk_b, sk_b, sig_len, timeout_s=raw_timeout_s)

            # Mode 1: N_sk = 0 -> SIGFPE on x86-64 (or non-zero / timeout on non-trapping arch)
            sk_mode1 = sk_b[:pk_len] + (b"\x00" * fp_len) + sk_b[pk_len + fp_len :]
            res_mode1 = run_raw_signal_case(lib, pk_b, sk_mode1, sig_len, timeout_s=raw_timeout_s)
            if traps_div_zero:
                checks[f"{level}_mode1_zero_N_sk_raises_raw_sigfpe_on_trapping_x86"] = res_mode1["signal"] == signal.SIGFPE
            else:
                skipped[f"{level}_mode1_zero_N_sk_raises_raw_sigfpe_on_trapping_x86"] = (
                    f"host architecture {arch} does not trap integer division by zero; observed {res_mode1['outcome']}"
                )

            # Mode 2: single-byte x_sk / y_sk flip breaking inert norm congruence -> uncapped loop
            sk_mode2 = bytearray(sk_b)
            sk_mode2[params["timeout_offset"]] ^= 0x01
            res_mode2 = run_raw_signal_case(lib, pk_b, bytes(sk_mode2), sig_len, timeout_s=mode2_timeout_s)
            mode2_ok = (res_mode2["outcome"] == "TIMEOUT"
                        and res_mode2.get("elapsed_s", 0.0) >= TIMEOUT_FACTOR * baseline_s)

            # Mode 4: M_sk[0][0] ^= 2 -> valid I_sk and odd det(M_sk), fail-open sign == 0 / open == -1
            m00_off = pk_len + 3 * fp_len
            sk_mode4 = bytearray(sk_b)
            sk_mode4[m00_off] ^= 0x02
            res_mode4 = run_raw_signal_case(lib, pk_b, bytes(sk_mode4), sig_len, timeout_s=raw_timeout_s)
            mode4_ok = res_mode4["outcome"] == "FAIL_OPEN_INVALID_SIG" and res_mode4["rc_sign"] == 0 and res_mode4["rc_open"] == -1

            checks[f"{level}_honest_key_satisfies_invariants_and_roundtrips"] = (
                honest_inv and honest_run["outcome"] == "VALID_OK"
            )
            checks[f"{level}_mode2_broken_norm_congruence_times_out_at_20x_honest_baseline"] = mode2_ok
            checks[f"{level}_mode4_corrupted_M_sk_returns_0_with_unverifiable_signature"] = mode4_ok

            level_meas = {
                "honest_sign_baseline_s": [round(t, 4) for t in honest_times],
                "honest_sign_baseline_max_s": round(baseline_s, 4),
                "mode2_timeout_s": round(mode2_timeout_s, 3),
                "honest": honest_run,
                "mode1_N_sk_zero": res_mode1,
                "mode2_norm_congruence_timeout": res_mode2,
                "mode4_M_sk_bit1_flip": res_mode4,
            }

            if level == "p324_3":
                p324_honest_pair = (pk_b, sk_b)
                p324_baseline_s = baseline_s
                # Mode 3: interior byte flip on odd N_sk -> quat_qlapoty == 0 -> raw OS SIGABRT at dim2id2iso.c:40
                sk_mode3 = bytearray(sk_b)
                sk_mode3[120] ^= 0x01
                res_mode3 = run_raw_signal_case(lib, pk_b, bytes(sk_mode3), sig_len, timeout_s=raw_timeout_s)
                checks["p324_3_mode3_corrupted_N_sk_aborts_with_raw_sigabrt"] = (
                    res_mode3["signal"] == signal.SIGABRT
                )
                level_meas["mode3_N_sk_byte120_flip"] = res_mode3

            measurements["levels"][level] = level_meas

        # 3. Deterministic 28-case sweep on unmodified vs repaired p324_3
        if p324_honest_pair is None:
            raise RuntimeError("missing honest p324_3 keypair")
        pk_324, sk_324 = p324_honest_pair
        corpus = build_p324_corpus(sk_324)

        lib_unmod = load_lib(td / "p324_3.so")
        lib_rep = load_lib(td / "p324_3_repaired.so")

        sweep_timeout_ms = max(550, int(1000 * TIMEOUT_FACTOR * p324_baseline_s) + 1)
        unmod_sweep = run_parallel_fast_sweep(lib_unmod, pk_324, corpus, 200, timeout_ms=sweep_timeout_ms, concurrency=8)
        rep_sweep = run_parallel_fast_sweep(lib_rep, pk_324, corpus, 200, timeout_ms=sweep_timeout_ms, concurrency=8)

        unmod_counts: dict[str, int] = {}
        for outcome in unmod_sweep.values():
            unmod_counts[outcome] = unmod_counts.get(outcome, 0) + 1
        rep_counts: dict[str, int] = {}
        for outcome in rep_sweep.values():
            rep_counts[outcome] = rep_counts.get(outcome, 0) + 1

        expected_bad_modes = {"TIMEOUT", "SIGABRT", "FAIL_OPEN_INVALID_SIG"}
        if traps_div_zero:
            expected_bad_modes.add("SIGFPE")
        checks["p324_3_sweep_unmodified_exhibits_all_four_failure_modes"] = (
            len(corpus) == 28 and expected_bad_modes.issubset(set(unmod_counts))
        )
        checks["p324_3_sweep_repaired_cleanly_rejects_all_28_malformed_keys"] = (
            rep_counts == {"CLEAN_REJECT": len(corpus)}
        )

        # Verify repaired p324_3 accepts honest keys across 4 deterministic seeds
        repaired_honest_ok = True
        for idx in range(4):
            seed_i = bytes(((17 * idx + 29 * j + 3) & 255) for j in range(48))
            if lib_rep.nist_sig_seed(cbuf(seed_i)) != 0:
                repaired_honest_ok = False
                break
            pk_i, sk_i = cbuf(83), cbuf(270)
            if lib_rep.nist_sig_keypair(pk_i, sk_i) != 0:
                repaired_honest_ok = False
                break
            sm_i = cbuf(200 + len(MESSAGE))
            smlen_i = ctypes.c_uint64()
            if lib_rep.nist_sig_sign(sm_i, ctypes.byref(smlen_i), cbuf(MESSAGE), len(MESSAGE), sk_i) != 0:
                repaired_honest_ok = False
                break
            mout_i = cbuf(200 + len(MESSAGE))
            mlen_i = ctypes.c_uint64()
            if lib_rep.nist_sig_open(mout_i, ctypes.byref(mlen_i), sm_i, smlen_i.value, pk_i) != 0:
                repaired_honest_ok = False
                break
            if bytes(mout_i[: mlen_i.value]) != MESSAGE:
                repaired_honest_ok = False
                break
        checks["p324_3_repaired_accepts_4_of_4_honest_keypairs_and_signatures"] = repaired_honest_ok

        measurements["p324_3_corpus_28_summary"] = {
            "sweep_timeout_ms": sweep_timeout_ms,
            "unmodified_outcome_counts": unmod_counts,
            "repaired_outcome_counts": rep_counts,
            "unmodified_per_case": unmod_sweep,
            "repaired_per_case": rep_sweep,
            "repaired_honest_4_seeds_ok": repaired_honest_ok,
        }

    all_ok = bool(checks) and all(checks.values())
    status = ("PASS_WITH_SKIP" if skipped else "PASS") if all_ok else "FAIL"
    result.update(
        status=status,
        checks=checks,
        skipped=skipped,
        measurements=measurements,
        limitations=[
            "Only Reference libraries are built and executed; broadwell and arm64 share the 8 pinned files byte-for-byte but were not run.",
            "Mode 2 and sweep TIMEOUT outcomes are observed timeouts at >= 20x the honest signing baseline, not proofs of non-termination; fork/wait cases record actual elapsed_s.",
            "All raw-case timeouts are baseline-scaled; every timed honest baseline signature is verified outside the timed region.",
            "Mode 1 SIGFPE requires a trapping x86 host; AArch64 non-trapping udiv behaviour is source-derived only.",
            "Mode 3 SIGABRT is executed on p324_3 only; the abort site is shared with SQIsign-25.",
            "The repaired control's structural checks pass this corpus but are not proven complete for every cross-field malformed key.",
        ],
    )

    rendered = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
