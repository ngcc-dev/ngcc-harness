#!/usr/bin/env python3
"""FAEST-12: Reference unpacked-key signing accepts inconsistent unpacked private-key structs without validation.

Checks:
  1. Pinned SHA-256 hashes and source structure across all 12
     Reference_Implementation directories: faest_<set>.h exposes public fields
     (owf_input, owf_key, owf_output, witness) in
     faest_<set>_unpacked_private_key_t; faest_<set>_unpacked_sign_with_randomness
     passes them directly to void faest_sign() and returns 0 with no consistency
     check; faest_impl.c:172-188 is the sole consumer of owf_key via H3
     (random_oracle.c:107-115); AVX2/AArch64 expose no unpacked-key API.
  2. Live runtime witness on unmodified Reference_Implementation/faest_128f:
       - Honest control: faest_128f_unpack_private_key produces a consistent
         struct whose unpacked signature matches faest_128f_sign_with_randomness,
         verifies under both faest_128f_verify and crypto_sign_open, and binds
         iv_pre to H3(real_owf_key || mu)[16:32].
       - Swapped/zeroed owf_key (valid witness/owf_input/owf_output):
         (a) zeroed owf_key with deterministic rho=NULL returns 0 and emits a
             VALID signature (faest_128f_verify == 0, crypto_sign_open == 0)
             whose iv_pre equals H3(0^128 || mu)[16:32] (publicly computable
             from (pk, msg) alone, along with root seed r);
         (b) owf_key swapped to an unrelated key sk2 with supplied rho returns
             0 and emits a VALID signature under pk1 whose iv_pre equals
             H3(sk2_owf_key || mu || rho)[16:32], proving (r, iv_pre) is bound
             to the mismatched owf_key rather than the signing key in witness.
       - Corrupted witness (1-bit flip in witness[3]): returns 0 with a
         non-verifying signature (faest_128f_verify != 0, crypto_sign_open != 0),
         matching the honest signature on all fields before d and on iv_pre,
         differing first at d_offset + 3 by 0x01.
       - Cleared struct (after faest_128f_clear_unpacked_private_key): returns 0
         with a non-verifying signature.
  3. Repaired control in a temporary copy adding key-domain and full unpacked
     consistency validation inside faest_128f_unpacked_sign_with_randomness:
     honest struct yields the byte-identical valid signature, while zeroed
     owf_key, swapped owf_key, corrupted witness, and cleared struct are all
     rejected with -1.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
SUBMISSION = HERE / "submission/nist_submission_round3"
REF_ROOT = SUBMISSION / "Reference_Implementation"
AVX2_128F = SUBMISSION / "Additional_Implementations/avx2/faest_128f"
AARCH64_128F = SUBMISSION / "Additional_Implementations/aarch64/faest_128f"
CANDIDATE = "FAEST-12"
JOBS = min(16, os.cpu_count() or 8)
TIMEOUT = 120

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

PINNED_SHA256 = {
    "Reference_Implementation/*/faest_impl.c":
        "90fd42dc5982ebd7107e0c26af6cf8bfe374298c69fc91dc354cfc607717af71",
    "Reference_Implementation/*/random_oracle.c":
        "94d8a959b985fbe955b76c62989b6a0ce6c006fb4eede1cfe85c0a5b27afc227",
    "Reference_Implementation/faest_128f/faest_128f.h":
        "00c33a851dcd81cc736552d10b6fc494e601c3da74aea756a2f25c3f5c49e4c6",
    "Reference_Implementation/faest_128f/faest_128f.c":
        "65e29537bf587a46ff35f1392f29729655a0ddb611a246f635f50829e2fd4880",
}

OPENSSL_PROBE_C = """\
#include <openssl/evp.h>
int main(void) { return EVP_aes_128_ecb() == NULL; }
"""

UNPACKED_SIGN_OLD = """\
  const faest_paramset_t* params = faest_get_paramset(FAEST_128F);
  faest_sign(signature, message, message_len, sk->owf_key, sk->owf_input, sk->owf_output, sk->witness, rho, rho_len, params);
  *signature_len = FAEST_128F_SIGNATURE_SIZE;

  return 0;"""

UNPACKED_SIGN_NEW = """\
  if ((ptr_get_bit(sk->owf_key, 0) & ptr_get_bit(sk->owf_key, 1)) != 0) {
    return -1;
  }
  uint8_t packed_sk[FAEST_128F_PRIVATE_KEY_SIZE];
  memcpy(SK_INPUT(packed_sk), sk->owf_input, sizeof(sk->owf_input));
  memcpy(SK_KEY(packed_sk), sk->owf_key, sizeof(sk->owf_key));
  faest_128f_unpacked_private_key_t expected;
  int chk = faest_128f_unpack_private_key(&expected, packed_sk);
  faest_explicit_bzero(packed_sk, sizeof(packed_sk));
  int mismatch = (chk != 0) || (faest_timingsafe_bcmp(&expected, sk, sizeof(expected)) != 0);
  faest_128f_clear_unpacked_private_key(&expected);
  if (mismatch) {
    return -1;
  }

  const faest_paramset_t* params = faest_get_paramset(FAEST_128F);
  faest_sign(signature, message, message_len, sk->owf_key, sk->owf_input, sk->owf_output, sk->witness, rho, rho_len, params);
  *signature_len = FAEST_128F_SIGNATURE_SIZE;

  return 0;"""

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "faest_128f.h"
#include "instances.h"

static uint64_t rng_state = UINT64_C(0xFAE5701200000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

static void print_hex(const char* name, const uint8_t* p, size_t n) {
  printf("%s=", name);
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
  printf("\n");
}

static int check_open(const uint8_t* pk, const uint8_t* msg, size_t ml,
                      const uint8_t* sig, size_t sl) {
  unsigned char* sm = malloc(ml + sl);
  unsigned char* out = malloc(ml + sl);
  if (!sm || !out) return -99;
  memcpy(sm, msg, ml);
  memcpy(sm + ml, sig, sl);
  unsigned long long outlen = 0;
  int rc = crypto_sign_open(out, &outlen, sm, ml + sl, pk);
  int ok = (rc == 0 && outlen == ml && memcmp(out, msg, ml) == 0);
  free(sm);
  free(out);
  return rc == 0 ? (ok ? 0 : -98) : rc;
}

int main(void) {
  uint8_t pk1[FAEST_128F_PUBLIC_KEY_SIZE], sk1[FAEST_128F_PRIVATE_KEY_SIZE];
  uint8_t pk2[FAEST_128F_PUBLIC_KEY_SIZE], sk2[FAEST_128F_PRIVATE_KEY_SIZE];
  if (faest_128f_keygen(pk1, sk1) != 0) return 2;
  if (faest_128f_keygen(pk2, sk2) != 0) return 3;

  const uint8_t msg[] = "FAEST-12 unpacked API consistency test";
  const size_t ml = sizeof(msg) - 1;
  const uint8_t rho[16] = {
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
    0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f
  };

  const faest_paramset_t* p = faest_get_paramset(FAEST_128F);
  const size_t ell_bytes = p->ell / 8;
  const size_t d_offset = (p->tau - 1) * ell_bytes + 10 * ((p->n_mult + 7) / 8) + 4 * (p->lambda / 8);
  const size_t iv_pre_offset = FAEST_128F_SIGNATURE_SIZE - sizeof(uint32_t) - 16;
  printf("d_offset=%zu\niv_pre_offset=%zu\nsig_size=%d\n",
         d_offset, iv_pre_offset, FAEST_128F_SIGNATURE_SIZE);

  faest_128f_unpacked_private_key_t hon, u;
  if (faest_128f_unpack_private_key(&hon, sk1) != 0) return 4;
  int hon_consistent =
      memcmp(hon.owf_key, hon.witness, 16) == 0 &&
      memcmp(hon.owf_input, pk1, 16) == 0 &&
      memcmp(hon.owf_output, pk1 + 16, 16) == 0;
  printf("hon_consistent=%d\n", hon_consistent);

  uint8_t sig_hon[FAEST_128F_SIGNATURE_SIZE];
  uint8_t sig_packed[FAEST_128F_SIGNATURE_SIZE];
  uint8_t sig_zero[FAEST_128F_SIGNATURE_SIZE];
  uint8_t sig_swap[FAEST_128F_SIGNATURE_SIZE];
  uint8_t sig_wit[FAEST_128F_SIGNATURE_SIZE];
  uint8_t sig_clr[FAEST_128F_SIGNATURE_SIZE];
  size_t sl = 0;

  /* Control: honest unpacked vs packed sign (deterministic rho=NULL,0). */
  sl = sizeof(sig_hon);
  int hon_rc = faest_128f_unpacked_sign_with_randomness(&hon, msg, ml, NULL, 0, sig_hon, &sl);
  size_t slp = sizeof(sig_packed);
  int packed_rc = faest_128f_sign_with_randomness(sk1, msg, ml, NULL, 0, sig_packed, &slp);
  int hon_ver = (hon_rc == 0) ? faest_128f_verify(pk1, msg, ml, sig_hon, sl) : -99;
  int hon_open = (hon_rc == 0) ? check_open(pk1, msg, ml, sig_hon, sl) : -99;
  int hon_eq_packed = (hon_rc == 0 && packed_rc == 0 && sl == slp && memcmp(sig_hon, sig_packed, sl) == 0);
  printf("hon_rc=%d\nhon_ver=%d\nhon_open=%d\nhon_eq_packed=%d\n",
         hon_rc, hon_ver, hon_open, hon_eq_packed);

  /* Case 1a: owf_key zeroed, witness/owf_input/owf_output intact, rho=NULL. */
  u = hon;
  memset(u.owf_key, 0, sizeof(u.owf_key));
  memset(sig_zero, 0xA5, sizeof(sig_zero));
  sl = sizeof(sig_zero);
  int zero_rc = faest_128f_unpacked_sign_with_randomness(&u, msg, ml, NULL, 0, sig_zero, &sl);
  int zero_ver = (zero_rc == 0) ? faest_128f_verify(pk1, msg, ml, sig_zero, sl) : -99;
  int zero_open = (zero_rc == 0) ? check_open(pk1, msg, ml, sig_zero, sl) : -99;
  printf("zero_rc=%d\nzero_ver=%d\nzero_open=%d\n", zero_rc, zero_ver, zero_open);

  /* Case 1b: owf_key swapped to sk2's owf_key, witness/owf_input/owf_output intact, rho supplied. */
  u = hon;
  memcpy(u.owf_key, sk2 + 16, 16);
  memset(sig_swap, 0xA5, sizeof(sig_swap));
  sl = sizeof(sig_swap);
  int swap_rc = faest_128f_unpacked_sign_with_randomness(&u, msg, ml, rho, sizeof(rho), sig_swap, &sl);
  int swap_ver = (swap_rc == 0) ? faest_128f_verify(pk1, msg, ml, sig_swap, sl) : -99;
  int swap_open = (swap_rc == 0) ? check_open(pk1, msg, ml, sig_swap, sl) : -99;
  printf("swap_rc=%d\nswap_ver=%d\nswap_open=%d\n", swap_rc, swap_ver, swap_open);

  /* Case 2: witness corrupted by 1 bit (witness[3] ^= 1), rho=NULL. */
  u = hon;
  u.witness[3] ^= 1;
  memset(sig_wit, 0xA5, sizeof(sig_wit));
  sl = sizeof(sig_wit);
  int wit_rc = faest_128f_unpacked_sign_with_randomness(&u, msg, ml, NULL, 0, sig_wit, &sl);
  int wit_ver = (wit_rc == 0) ? faest_128f_verify(pk1, msg, ml, sig_wit, sl) : -99;
  int wit_open = (wit_rc == 0) ? check_open(pk1, msg, ml, sig_wit, sl) : -99;
  int wit_first_diff = -1;
  int wit_diff_xor = 0;
  int wit_ivpre_eq_hon = 0;
  if (wit_rc == 0 && hon_rc == 0) {
    for (size_t i = 0; i < FAEST_128F_SIGNATURE_SIZE; i++) {
      if (sig_wit[i] != sig_hon[i]) {
        wit_first_diff = (int)i;
        wit_diff_xor = sig_wit[i] ^ sig_hon[i];
        break;
      }
    }
    wit_ivpre_eq_hon = (memcmp(sig_wit + iv_pre_offset, sig_hon + iv_pre_offset, 16) == 0);
  }
  printf("wit_rc=%d\nwit_ver=%d\nwit_open=%d\nwit_first_diff=%d\nwit_diff_xor=%d\nwit_ivpre_eq_hon=%d\n",
         wit_rc, wit_ver, wit_open, wit_first_diff, wit_diff_xor, wit_ivpre_eq_hon);

  /* Case 3: signing after faest_128f_clear_unpacked_private_key. */
  u = hon;
  faest_128f_clear_unpacked_private_key(&u);
  memset(sig_clr, 0xA5, sizeof(sig_clr));
  sl = sizeof(sig_clr);
  int clr_rc = faest_128f_unpacked_sign_with_randomness(&u, msg, ml, NULL, 0, sig_clr, &sl);
  int clr_ver = (clr_rc == 0) ? faest_128f_verify(pk1, msg, ml, sig_clr, sl) : -99;
  int clr_open = (clr_rc == 0) ? check_open(pk1, msg, ml, sig_clr, sl) : -99;
  printf("clr_rc=%d\nclr_ver=%d\nclr_open=%d\n", clr_rc, clr_ver, clr_open);

  print_hex("pk1", pk1, sizeof(pk1));
  print_hex("sk1_key", sk1 + 16, 16);
  print_hex("sk2_key", sk2 + 16, 16);
  print_hex("msg", msg, ml);
  print_hex("rho", rho, sizeof(rho));
  print_hex("hon_iv_pre", sig_hon + iv_pre_offset, 16);
  print_hex("zero_iv_pre", sig_zero + iv_pre_offset, 16);
  print_hex("swap_iv_pre", sig_swap + iv_pre_offset, 16);
  print_hex("sig_hon_head", sig_hon, 32);

  faest_128f_clear_unpacked_private_key(&hon);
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
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def h3_iv_pre_128(owf_key: bytes, pk: bytes, msg: bytes, rho: bytes) -> bytes:
    """Spec §3.3 / random_oracle.c: mu = H2_0(pk || msg), (r, iv_pre) = H3(k || mu || rho)."""
    mu = hashlib.shake_128(pk + msg + b"\x08").digest(32)
    h3 = hashlib.shake_128(owf_key + mu + rho + b"\x03").digest(32)
    return h3[16:32]


def check_sources() -> tuple[dict[str, bool], dict[str, str]]:
    checks: dict[str, bool] = {}
    hashes: dict[str, str] = {}

    pinned_ok = True
    for pattern, expected in PINNED_SHA256.items():
        if "/*/" in pattern:
            prefix, rel = pattern.split("/*/")
            seen = set()
            for s in SETS:
                h_val = sha256(SUBMISSION / prefix / s / rel)
                seen.add(h_val)
                if h_val != expected:
                    pinned_ok = False
            hashes[pattern] = next(iter(seen)) if len(seen) == 1 else "MISMATCH"
        else:
            actual = sha256(SUBMISSION / pattern)
            hashes[pattern] = actual
            if actual != expected:
                pinned_ok = False
    checks["pinned_sources"] = pinned_ok

    all_12_unpacked_unchecked = True
    for s in SETS:
        h_txt = (REF_ROOT / s / f"{s}.h").read_text()
        c_txt = (REF_ROOT / s / f"{s}.c").read_text()
        fields_ok = all(
            tok in h_txt
            for tok in (
                f"{s}_unpacked_private_key_t;",
                "owf_input[",
                "owf_key[",
                "owf_output[",
                "witness[",
                f"{s}_unpacked_sign(",
                f"{s}_unpacked_sign_with_randomness(",
            )
        )
        body = c_txt.split(f"{s}_unpacked_sign_with_randomness(")[-1].split(f"{s}_verify(")[0]
        body_ok = (
            "faest_sign(signature, message, message_len, sk->owf_key, sk->owf_input, sk->owf_output, sk->witness, rho, rho_len, params);"
            in body
            and "return 0;" in body
            and "memcmp" not in body
            and "timingsafe" not in body
            and "_owf(" not in body
        )
        if not (fields_ok and body_ok):
            all_12_unpacked_unchecked = False
    checks["source_all_12_ref_sets_unpacked_sign_lacks_consistency_check"] = all_12_unpacked_unchecked

    fi = (REF_ROOT / "faest_128f/faest_impl.c").read_text()
    ro = (REF_ROOT / "faest_128f/random_oracle.c").read_text()
    # In faest_sign, owf_key appears only in the signature and the single hash_r_iv call.
    fsign_body = fi.split("void faest_sign(")[1].split("int faest_verify(")[0]
    checks["source_faest_sign_uses_owf_key_only_in_hash_r_iv_H3"] = (
        fsign_body.count("owf_key") == 2  # parameter + hash_r_iv call
        and "H3_update(&h3_ctx, owf_key, lambda_bytes);" in fi
        and "hash_squeeze(ctx, digest, len);" in ro
        and "hash_squeeze(ctx, iv, IV_SIZE);" in ro
    )

    avx_txt = (AVX2_128F / "api.hpp").read_text() + (AVX2_128F / "faest.hpp").read_text()
    arm_txt = (AARCH64_128F / "api.hpp").read_text() + (AARCH64_128F / "faest.hpp").read_text()
    checks["source_avx2_and_aarch64_have_no_unpacked_sign_api"] = (
        "unpacked_sign" not in avx_txt and "unpacked_sign" not in arm_txt
    )
    return checks, hashes


def build_variant(gcc: str, src_dir: Path, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    drv = out_dir / "driver.c"
    drv.write_text(DRIVER_C)
    flags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{src_dir}", f"-I{src_dir / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
    ]
    sources = [*sorted(src_dir.glob("*.c")), *sorted((src_dir / "sha3").glob("*.c")), drv]
    cmds = []
    objs = []
    for s in sources:
        obj = out_dir / f"{s.parent.name}_{s.stem}.o"
        cmds.append([gcc, *flags, "-c", str(s), "-o", str(obj)])
        objs.append(obj)

    def one(cmd: list[str]) -> None:
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-4:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, cmds))

    exe = out_dir / "witness"
    link = run([gcc, *[str(o) for o in objs], "-o", str(exe), "-lcrypto"], timeout=TIMEOUT)
    if link.returncode != 0:
        raise RuntimeError(f"link failed:\n{link.stderr[-1500:]}")
    return exe


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Verifies across all 12 Reference_Implementation sets that "
            "faest_<set>_unpacked_sign_with_randomness forwards caller-held "
            "faest_<set>_unpacked_private_key_t fields directly to void "
            "faest_sign() without checking consistency between owf_key, "
            "owf_input, owf_output, and witness. Demonstrates live on "
            "faest_128f that (1) zeroing or swapping owf_key returns 0 with a "
            "valid signature whose (r, iv_pre) = H3(owf_key || mu || rho) is "
            "bound to the mismatched owf_key rather than the signing key in "
            "witness (publicly computable from (pk, msg) alone when owf_key=0 "
            "and rho=NULL), (2) corrupting witness or clearing the struct "
            "returns 0 with a non-verifying signature (crypto_sign_open != 0), "
            "and (3) honest faest_128f_unpack_private_key is consistent while "
            "adding a consistency check rejects all mismatched structs with -1."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        gcc = shutil.which("gcc")
        if gcc is None:
            raise Skip("gcc is required")

        s_checks, hashes = check_sources()
        checks = result["checks"]
        measurements = result["measurements"]
        assert isinstance(checks, dict) and isinstance(measurements, dict)
        checks.update(s_checks)
        result["source_sha256"] = hashes

        with tempfile.TemporaryDirectory(prefix="faest_12_") as td:
            tmp = Path(td)
            (tmp / "op.c").write_text(OPENSSL_PROBE_C)
            if run([gcc, str(tmp / "op.c"), "-o", str(tmp / "op"), "-lcrypto"]).returncode != 0:
                raise Skip("OpenSSL headers or libcrypto unavailable")

            # 1) Unmodified Reference_Implementation/faest_128f.
            exe_raw = build_variant(gcc, REF_ROOT / "faest_128f", tmp / "build_raw")
            res_raw = run([str(exe_raw)], timeout=TIMEOUT)
            if res_raw.returncode != 0:
                raise RuntimeError(f"unmodified witness failed: {res_raw.stderr}")
            kv_raw = parse_kv(res_raw.stdout)

            # 2) Repaired temporary copy with unpacked-key consistency validation.
            rep_src = tmp / "src_repaired"
            shutil.copytree(REF_ROOT / "faest_128f", rep_src)
            c_path = rep_src / "faest_128f.c"
            c_txt = c_path.read_text()
            if UNPACKED_SIGN_OLD not in c_txt:
                raise RuntimeError("expected faest_128f.c snippet missing")
            c_path.write_text(c_txt.replace(UNPACKED_SIGN_OLD, UNPACKED_SIGN_NEW, 1))
            exe_fix = build_variant(gcc, rep_src, tmp / "build_repaired")
            res_fix = run([str(exe_fix)], timeout=TIMEOUT)
            if res_fix.returncode != 0:
                raise RuntimeError(f"repaired witness failed: {res_fix.stderr}")
            kv_fix = parse_kv(res_fix.stdout)

        pk1 = bytes.fromhex(kv_raw["pk1"])
        sk1_key = bytes.fromhex(kv_raw["sk1_key"])
        sk2_key = bytes.fromhex(kv_raw["sk2_key"])
        msg = bytes.fromhex(kv_raw["msg"])
        rho = bytes.fromhex(kv_raw["rho"])

        hon_iv_pre = bytes.fromhex(kv_raw["hon_iv_pre"])
        zero_iv_pre = bytes.fromhex(kv_raw["zero_iv_pre"])
        swap_iv_pre = bytes.fromhex(kv_raw["swap_iv_pre"])

        exp_hon_iv_pre = h3_iv_pre_128(sk1_key, pk1, msg, b"")
        exp_zero_iv_pre = h3_iv_pre_128(bytes(16), pk1, msg, b"")
        exp_swap_iv_pre = h3_iv_pre_128(sk2_key, pk1, msg, rho)
        exp_real_rho_iv_pre = h3_iv_pre_128(sk1_key, pk1, msg, rho)

        d_offset = int(kv_raw["d_offset"])

        checks["control_honest_unpacked_consistent_valid_and_matches_packed"] = (
            kv_raw["hon_consistent"] == "1"
            and kv_raw["hon_rc"] == "0"
            and kv_raw["hon_ver"] == "0"
            and kv_raw["hon_open"] == "0"
            and kv_raw["hon_eq_packed"] == "1"
            and hon_iv_pre == exp_hon_iv_pre
            and hon_iv_pre != exp_zero_iv_pre
        )
        checks["unmodified_zeroed_owf_key_returns_0_valid_sig_with_public_H3_iv_pre"] = (
            kv_raw["zero_rc"] == "0"
            and kv_raw["zero_ver"] == "0"
            and kv_raw["zero_open"] == "0"
            and zero_iv_pre == exp_zero_iv_pre
            and zero_iv_pre != hon_iv_pre
        )
        checks["unmodified_swapped_owf_key_returns_0_valid_sig_bound_to_mismatched_key"] = (
            kv_raw["swap_rc"] == "0"
            and kv_raw["swap_ver"] == "0"
            and kv_raw["swap_open"] == "0"
            and swap_iv_pre == exp_swap_iv_pre
            and swap_iv_pre != exp_real_rho_iv_pre
        )
        checks["unmodified_corrupted_witness_returns_0_and_fails_verify_and_open"] = (
            kv_raw["wit_rc"] == "0"
            and kv_raw["wit_ver"] != "0"
            and kv_raw["wit_open"] != "0"
            and int(kv_raw["wit_first_diff"]) == d_offset + 3
            and kv_raw["wit_diff_xor"] == "1"
            and kv_raw["wit_ivpre_eq_hon"] == "1"
        )
        checks["unmodified_cleared_struct_returns_0_and_fails_verify_and_open"] = (
            kv_raw["clr_rc"] == "0"
            and kv_raw["clr_ver"] != "0"
            and kv_raw["clr_open"] != "0"
        )
        checks["control_repaired_consistency_check_rejects_mismatched_and_preserves_honest"] = (
            kv_fix["hon_rc"] == "0"
            and kv_fix["hon_ver"] == "0"
            and kv_fix["hon_open"] == "0"
            and kv_fix["hon_eq_packed"] == "1"
            and kv_fix["sig_hon_head"] == kv_raw["sig_hon_head"]
            and kv_fix["zero_rc"] == "-1"
            and kv_fix["swap_rc"] == "-1"
            and kv_fix["wit_rc"] == "-1"
            and kv_fix["clr_rc"] == "-1"
        )

        measurements["unmodified_faest_128f"] = {
            "d_offset": d_offset,
            "iv_pre_offset": int(kv_raw["iv_pre_offset"]),
            "hon_rc": int(kv_raw["hon_rc"]),
            "hon_ver": int(kv_raw["hon_ver"]),
            "hon_open": int(kv_raw["hon_open"]),
            "zero_rc": int(kv_raw["zero_rc"]),
            "zero_ver": int(kv_raw["zero_ver"]),
            "zero_open": int(kv_raw["zero_open"]),
            "zero_iv_pre_eq_H3_zero": int(zero_iv_pre == exp_zero_iv_pre),
            "swap_rc": int(kv_raw["swap_rc"]),
            "swap_ver": int(kv_raw["swap_ver"]),
            "swap_open": int(kv_raw["swap_open"]),
            "swap_iv_pre_eq_H3_sk2": int(swap_iv_pre == exp_swap_iv_pre),
            "wit_rc": int(kv_raw["wit_rc"]),
            "wit_ver": int(kv_raw["wit_ver"]),
            "wit_open": int(kv_raw["wit_open"]),
            "wit_first_diff": int(kv_raw["wit_first_diff"]),
            "clr_rc": int(kv_raw["clr_rc"]),
            "clr_ver": int(kv_raw["clr_ver"]),
            "clr_open": int(kv_raw["clr_open"]),
        }
        measurements["repaired_control"] = {
            "hon_rc": int(kv_fix["hon_rc"]),
            "hon_ver": int(kv_fix["hon_ver"]),
            "hon_open": int(kv_fix["hon_open"]),
            "zero_rc": int(kv_fix["zero_rc"]),
            "swap_rc": int(kv_fix["swap_rc"]),
            "wit_rc": int(kv_fix["wit_rc"]),
            "clr_rc": int(kv_fix["clr_rc"]),
        }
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
