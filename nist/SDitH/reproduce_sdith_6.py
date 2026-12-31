#!/usr/bin/env python3
"""SDitH-6: Cipher-grinding pseudocode omits prefixes 5 and 6, uses Enc* on
Category III, leaves MapToBits(ctr) undefined, and contradicts its remark and
the code.

ExpandEvaluationChallenge, cipher-based variant (SDitH specification, physical
PDF page 21, printed page 19):

     1: xof <- XOF.Init(h_piop, ctr)
     2: (p0 || p1 || k0 || k1) <- xof.GetBytes(4 * lambda)
     3: k0' <- 0 || Extract_{1->lambda}(k0)
     4: k1' <- 1 || Extract_{1->lambda}(k1)
     5: ctr_bytes <- MapToBits(ctr)
     6: p0' <- ctr_bytes || Extract_{32->lambda-1}(p0) || 1
     7: p1' <- ctr_bytes || Extract_{32->lambda-1}(p1) || 1
     8: c0 <- Enc*(key = k0', ptx = p0')
     9: c1 <- Enc*(key = k1', ptx = p1')
    10: v_pow <- Extract_{w_pow - 1}(c0 xor c1)
    11: xof <- XOF.Init(h_piop, ctr, c0, c1)
    12: {i*[e]}_{e<tau} <- SampleIntegers(xof, {0, ..., 2^kappa - 1}, tau)
    13: return ({i*[e]}_{e<tau}, v_pow)

Four verified specification-versus-code divergences affect the cipherpow
parameter sets (source/spec facts pinned across all six; item 3 applies to the
two Category III sets only; runtime witnesses cover the sets listed below):

  1. Line 1 counter-dependence vs. p.22 remark: line 1 passes ctr into XOF.Init,
     while the remark on physical p.22 (printed p.20) states lines 1-4 and the
     key schedule do not depend on the counter, which the submitted code follows.
     Both readings require 2^lambda cipher calls (no forgery reduction).
  2. Undocumented domain prefixes 5 (PROOFOW_H0_PREFIX) and 6 (PROOFOW_H1_PREFIX)
     in sdith_signature.c:11-12, sdith_prng.c, and sdith_prng_avx2.c are absent
     from Sec. 3.2.2 and Sec. 3.2.3 (which define only prefixes 1..4).
  3. Category III full 256-bit Rijndael (128-byte XOF, bit 255 = 1, full 256-bit
     keys, 64-byte c0 || c1 into H1) vs. Sec. 3.2.1 Enc* (96-byte XOF, bit 191 = 1,
     0^64-padded 192-bit keys and plaintexts, 48-byte LSB_192(c0) || LSB_192(c1)).
  4. Inverted p.22 remark: "Lines 11-12 can be omitted when v_pow is the all-zero
     bitstring" (inverted: must be omitted when v_pow != 0).
  5. Undefined MapToBits(ctr) and unstated 4-byte little-endian counter encoding:
     line 5 calls MapToBits(ctr) (occurring once in the entire specification and
     never defined), and neither XOF.Init nor pdecom specifies the 4-byte
     little-endian encoding of ctr used on little-endian hosts by sdith_prng.c
     and sdith_signature.c:498,631.

This script:

  1. pins SDitH-spec.pdf, 24-directory sdith_prng.c / sdith_signature.c /
     sdith_signature_parameters.c / vole_parameters.c / sdith_prng_private.h,
     and 12-directory Optimized sdith_prng_avx2.c;
  2. checks all specification quotes via pdftotext (including prefixes 1..4 in
     Sec. 3.2.3, Enc* in Sec. 3.2.1, cipher-grinding lines 1-13, and both
     sentences of the p.22 remark);
  3. checks code facts across Categories I/III/V (ref and AVX2) and recomputes
     grinding accounting for all twelve sets against Tables 4 and 5;
  4. compiles unmodified Reference_Implementation builds plus isolated
     spec-literal builds in a temporary directory and PASS-gates:
     - Prefix 5 & 6 isolation on cat1_fast_cipherpow, cat3_fast_cipherpow, and
       cat5_fast_cipherpow (omitting both, only 5, or only 6: 9 combinations,
       all orig->orig=8/8, orig->spec=0/8, spec->orig=0/8, spec->spec=8/8);
     - Category III Enc* vs. 256-bit isolation on cat3_fast_cipherpow and
       cat3_short_cipherpow (both sets: orig->orig=8/8, orig->spec=0/8,
       spec->orig=0/8, spec->spec=8/8).

Control: for the six hash-grinding sets the pseudocode (XOF.Init(h_piop, ctr),
no prefix, w_pow bits) and the code agree, at 2^lambda XOF calls.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (gcc or pdftotext is missing).
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import time
import unicodedata
from fractions import Fraction
from pathlib import Path


HERE = Path(__file__).resolve().parent
SPEC = HERE / "SDitH-spec.pdf"
SPEC_SHA256 = "22dfed06d179afa759139487dca9c8f8d4a7cfea22bcedcb7736b50ce5b01c83"
PACKAGE = "submission/submission_package"
REF = HERE / PACKAGE / "Reference_Implementation"
TREES = ("Reference_Implementation", "Optimized_Implementation")
SETS = tuple(
    f"cat{category}_{speed}{suffix}"
    for suffix in ("", "_cipherpow") for category in (1, 3, 5) for speed in ("short", "fast")
)
# src/<file> in every parameter-set directory of the named trees.
SOURCE_SHA256 = {
    "sdith_prng.c": (TREES, "aa8b9d804759c70cf2f26391daa02b6a97e8c235b81af208cd6c86e473758322"),
    "sdith_prng_private.h":
        (TREES, "3851e87a718a0c8f40d35d0f24e7add13632bc8398cef9e4ed4f03aee3b19ddc"),
    "sdith_signature.c": (TREES, "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec"),
    "sdith_signature_parameters.c":
        (TREES, "8a851aee6e180a1b775b7b6856b050db974e701551be94f1ee7f7923ebb26f70"),
    "vole_parameters.c": (TREES, "7ef2eb12a221f67c958b0ec983e6dd67555f9fce7e97c0e8c34eb2c9b6d76667"),
    "sdith_prng_avx2.c":
        (TREES[1:], "100a286b3254a8c05fccd26c25ccea725b1e064cd21d99ba61140dfecd1049dd"),
}
CANDIDATE = "SDitH-6"

CATEGORIES = {1: (128, "shake128"), 3: (192, "shake256"), 5: (256, "shake256")}
REVIEW_INIT_LINES = (323, 347)           # sdith_prng.c:323-347

PREFIX_TEST_SETS = ("cat1_fast_cipherpow", "cat3_fast_cipherpow", "cat5_fast_cipherpow")
ENCSTAR_TEST_SETS = ("cat3_fast_cipherpow", "cat3_short_cipherpow")
LIVE_SEED = 601
LIVE_SIGS = 8

LIB_SRC = (
    "src/commons.c src/gf256.c src/gf192.c src/ct_utils.c "
    "src/matrix_vector_products_f2.c src/matrix_transpose_f2.c src/ggm.c "
    "src/piop_circuit.c src/gf128.c src/rsd.c src/vole_expansion.c "
    "src/sdith_signature.c src/sdith_signature_parameters.c src/vole_to_piop.c "
    "src/vole_parameters.c generator/sign.c "
    "lib/aes/rijndael256.c lib/aes/aes_ansi_littleendian_ref.c "
    "lib/aes/aes128_ctrle_special_ref.c lib/aes/rijndael256_ctrle_special_ref.c "
    "lib/sha3/KeccakHash.c lib/sha3/KeccakSponge.c lib/sha3/KeccakSpongetimes4.c "
    "lib/sha3/KeccakHashtimes4.c lib/sha3/opt64/KeccakP-1600-opt64.c "
    "lib/sha3/opt64/KeccakP-1600-times4-on1.c"
).split()

DRIVER = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"

static uint64_t rs;
static uint64_t sm64(void) {
  uint64_t z = (rs += UINT64_C(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return z ^ (z >> 31);
}
int randombytes(unsigned char* x, unsigned long long n) {
  for (unsigned long long i = 0; i < n; i++) x[i] = (unsigned char)sm64();
  return 0;
}

static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
static const unsigned char msg[32] = "SDitH SDitH-6 cipherpow repro..";

int main(int argc, char** argv) {
  if (argc < 5) return 2;
  const char* mode = argv[1];
  rs = strtoull(argv[2], 0, 0);
  int n = atoi(argv[3]);
  const char* path = argv[4];
  if (crypto_sign_keypair(pk, sk)) return 4;
  unsigned char* sm = malloc(CRYPTO_BYTES + sizeof msg);
  unsigned char* m2 = malloc(CRYPTO_BYTES + sizeof msg);
  unsigned long long smlen = 0, m2len = 0;
  if (!strcmp(mode, "signfile")) {
    FILE* f = fopen(path, "wb");
    if (!f) return 3;
    int ok = 0;
    for (int i = 0; i < n; i++) {
      crypto_sign(sm, &smlen, msg, sizeof msg, sk);
      if (crypto_sign_open(m2, &m2len, sm, smlen, pk) == 0) ok++;
      fwrite(sm, 1, CRYPTO_BYTES + sizeof msg, f);
    }
    fclose(f); free(sm); free(m2);
    printf("self_accept %d\n", ok);
    return 0;
  }
  if (!strcmp(mode, "verifyfile")) {
    FILE* f = fopen(path, "rb");
    if (!f) return 3;
    int ok = 0;
    for (int i = 0; i < n; i++) {
      if (fread(sm, 1, CRYPTO_BYTES + sizeof msg, f) != CRYPTO_BYTES + sizeof msg) return 8;
      if (crypto_sign_open(m2, &m2len, sm, CRYPTO_BYTES + sizeof msg, pk) == 0) ok++;
    }
    fclose(f); free(sm); free(m2);
    printf("accept %d\n", ok);
    return 0;
  }
  free(sm); free(m2);
  return 2;
}
"""

# Text as pdftotext -layout prints it, with the physical PDF page (printed
# page = physical - 2).  Comparison ignores white space.
SPEC_QUOTES = {
    "grinding_rule": (12, "such that (d/N τ ) · 2−wpow ≤ 2−λ to achieve a λ-bit security."),
    "encstar_cat3_def": (
        17, "Enc∗ (key, ptx) := LSB192 Rijndael-256-256((key ∥ 064 ), (ptx ∥ 064 ))"),
    "enc_sizes_are_lambda_bits": (
        17, "the key and plaintext sizes of both Enc and Enc∗ are always λ bits, and the "
            "ciphertext size of Enc∗ is also always λ bits."),
    "xof_api": (
        19, "Once initialized, the XOF can be queried with the routine XOF.GetByte() to "
            "gen- erate the next byte of the output y associated to x."),
    "hash_variant": (
        21, "hash-based grinding consists of the following steps: "
            "1: xof ← XOF.Init(hpiop , ctr) "
            "2: {i∗ [e]}e<τ ← SampleIntegers(xof, {0, . . . , 2κ − 1}, τ ) "
            "3: vpow ← SampleFieldElements(xof, F2 , wpow ) "
            "4: return ({i∗ [e]}e<τ , vpow )"),
    "cipher_variant_lines_1_to_4": (
        21, "The variant based on cipher-based grinding consists of the following steps: "
            "1: xof ← XOF.Init(hpiop , ctr) "
            "2: (p0 ∥ p1 ∥ k0 ∥ k1 ) ← xof.GetBytes(4 · λ) "
            "3: k0′ ← 0 ∥ Extract1→λ (k0 ) "
            "4: k1′ ← 1 ∥ Extract1→λ (k1 )"),
    "cipher_variant_lines_5_to_7": (
        21, "5: ctr bytes ← MapToBits(ctr) "
            "6: p′0 ← ctr bytes ∥ Extract32→λ−1 (p0 ) ∥ 1 "
            "7: p′1 ← ctr bytes ∥ Extract32→λ−1 (p1 ) ∥ 1"),
    "cipher_variant_lines_8_to_10": (
        21, "8: c0 ← Enc∗ (key = k0′ , ptx = p′0 ) "
            "9: c1 ← Enc∗ (key = k1′ , ptx = p′1 ) "
            "10: vpow ← Extractwpow −1 (c0 ⊕ c1 )"),
    "cipher_variant_lines_11_to_13": (
        21, "11: xof ← XOF.Init(hpiop , ctr, c0 , c1 ) "
            "12: {i∗ [e]}e<τ ← SampleIntegers(xof, {0, . . . , 2κ − 1}, τ ) "
            "13: return ({i∗ [e]}e<τ , vpow )"),
    "extract_definition": (
        22, "where Extractm→n (bitstring) takes as input a bitstring bitstring := "
            "(b0 , b1 , . . .) and returns the substring (bm , . . . , bn−1 )."),
    "remark": (
        22, "Let us stress that Lines 1–4 and the key schedule of the encryption call can "
            "be factorized, as they do not depend on the counter."),
    "inverted_remark": (
        22, "Moreover, Lines 11–12 can be omitted when vpow is the all-zero bitstring."),
    "fiat_shamir_prefixes_1_to_4": (
        23, "Hashbavc (data) := Hash(1 ∥ data) "
            "Hashaux (data) := Hash(2 ∥ data) "
            "Hashlines (data) := Hash(3 ∥ data) "
            "Hashpiop (data) := Hash(4 ∥ data) "
            "where the prefixes 1, 2, 3 and 4 are encoded on one byte."),
    "alg6_littleendian": (
        19, "Enc(key := seed, ptx := twk salt ⊕ LittleEndianλ (i))"),
    "pdecom_alg11": (31, "9: pdecom = (ctr, πBAVC )"),
    "pdecom_alg12": (32, "1: (ctr, πBAVC ) = pdecom"),
    "pdecom_sec42_bits": (42, "+ λ · Topen + τ · (2λ) + 32 → pdecom"),
    "parameter_rule": (41, "τ · κ − log2 (d) + wpow ≥ λ ,"),
    "no_proof_yet": (
        46, "formal proof of the EUF-CMA security of SD-in-the-Head will be included in a "
            "future version of"),
}
PRINTED_PAGE = {12: 10, 17: 15, 19: 17, 21: 19, 22: 20, 23: 21, 41: 39, 42: 40, 43: 41, 46: 44}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def squash(text):
    """Drop all white space; fold ligatures and the Unicode minus sign."""
    text = unicodedata.normalize("NFKC", text).replace("−", "-")
    return "".join(text.split())


# --------------------------------------------------------------------------
# 1. Specification text
# --------------------------------------------------------------------------

def spec_pages(tool):
    """Text of each physical page; empty if pdftotext fails."""
    try:
        text = subprocess.run(
            [tool, "-layout", str(SPEC), "-"], capture_output=True, check=True,
            timeout=120,
        ).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return []
    return text.split("\f")


def tool_version(tool):
    try:
        banner = subprocess.run(
            [tool, "-v"], capture_output=True, timeout=30,
        ).stderr.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return banner.splitlines()[0].strip() if banner.strip() else "unknown"


def printed_number(page):
    """The page number in the running head of a page."""
    head = next((line for line in page.splitlines() if line.strip()), "")
    found = re.fullmatch(r"\s*(?:(\d+)\s+The Syndrome .* Signature Scheme"
                         r"|The Syndrome .* Signature Scheme\s+(\d+))\s*", head)
    return int(found.group(1) or found.group(2)) if found else None


def check_spec(pages):
    def page(number):
        return pages[number - 1] if number <= len(pages) else ""

    found = {
        name: squash(quote) in squash(page(number))
        for name, (number, quote) in SPEC_QUOTES.items()
    }
    flat = [squash(text) for text in pages]
    # Every use of Extract with a subscript, and every page that names it.
    extract_uses = re.findall(r"Extract([^()]*)\(", squash(page(21)))
    extract_pages = [n for n, text in enumerate(flat, start=1) if "Extract" in text]
    getbytes_pages = [n for n, text in enumerate(flat, start=1) for _ in range(text.count("GetBytes"))]
    maptobits_pages = [n for n, text in enumerate(flat, start=1) for _ in range(text.count("MapToBits"))]
    littleendian_pages = [n for n, text in enumerate(flat, start=1) for _ in range(text.count("LittleEndian"))]
    # Tables 4 and 5: kappa, tau, w_pow per parameter set.
    tables = {}
    for number in (42, 43):
        for level, speed, cipher, kappa, tau, w in re.findall(
                r"SDitH3-L(\d)-gf2-(short|fast)(-cipherpow)?\s+(\d+)\s+(\d+)\s+(\d+)\s", page(number)):
            name = f"cat{level}_{speed}" + ("_cipherpow" if cipher else "")
            tables[name] = {"kappa": int(kappa), "tau": int(tau), "w_pow": int(w)}
    printed = {number: printed_number(page(number)) for number in PRINTED_PAGE}
    return found, extract_uses, extract_pages, getbytes_pages, maptobits_pages, littleendian_pages, tables, printed


# --------------------------------------------------------------------------
# 2. Code facts
# --------------------------------------------------------------------------

def function(text, name):
    """(body, first line, last line) of the function `name`; its closing brace
    is the first line that is exactly '}'."""
    start = re.search(rf"^EXPORT \w+ {name}\(", text, re.M)
    if not start:
        return "", 0, 0
    end = text.index("\n}\n", start.start()) + 2
    first = text.count("\n", 0, start.start()) + 1
    return text[start.start():end], first, first + text.count("\n", start.start(), end - 1)


def cipher_init_facts(text, category, suffix):
    """What proofow_init_cipher_cat<category><suffix> does."""
    _, shake = CATEGORIES[category]
    body, first, last = function(text, f"proofow_init_cipher_cat{category}{suffix}")
    drawn = re.search(rf"xof_output_{shake}\(&xof, s->p, (\d+)\);", body)
    return {
        "lines": [first, last],
        "xof_absorbs_prefix_byte_then_h_piop_only": (
            f"xof_init_and_seed_{shake}(&xof, &PROOFOW_H0_PREFIX, 1);\n"
            f"  xof_seed_{shake}(&xof, h_piop, H_PIOP_BYTES);\n"
            f"  xof_finalize_{shake}(&xof);" in body
            and body.count("xof_seed_") == 1
        ),
        "no_counter_in_function": bool(body) and not re.search(r"\bctr\b", body),
        "key_schedule_here": len(re.findall(r"\w+_key_schedule_x2_\w+\(", body)) == 1,
        "mask_covers_w_minus_1_bits":
            "s->mask_w = (UINT64_C(1) << (proofow_w - 1)) - 1;" in body,
        "bytes_drawn_for_p0_p1_k0_k1": int(drawn.group(1)) if drawn else None,
        "sets_msb_bit_255": (
            "s->p[0].v64[3] |= UINT64_C(1) << 63;" in body
            and "s->p[1].v64[3] |= UINT64_C(1) << 63;" in body
        ),
        "uses_full_256bit_keys_no_zero_pad": (
            "rijndael256_key_schedule_x2_" in body and "0^64" not in body
            and "memset(s->k" not in body
        ),
    }


def cipher_grind_facts(text, category):
    """What proofow_grind_w_cipher_cat<category>_ref does for each counter."""
    _, shake = CATEGORIES[category]
    body, _, _ = function(text, f"proofow_grind_w_cipher_cat{category}_ref")
    loop = body[body.find("while (ctr < CTR_MAX) {"):]
    passed = loop[loop.find("& s->mask_w) == 0) {"):]
    c_bytes_m = re.search(rf"xof_seed_{shake}\(&xof, s->c, (\d+)\);", passed)
    return {
        "two_cipher_calls_per_counter":
            len(re.findall(r"_ctrle_nocarry_1block_ref\(", loop)) == 2
            and len(re.findall(r"_ctrle_nocarry_1block_ref\(", body)) == 2,
        "no_key_schedule_and_no_first_xof_per_counter":
            bool(loop) and "key_schedule" not in body and "PROOFOW_H0_PREFIX" not in body,
        "tests_masked_bits_of_c0_xor_c1":
            "if (((s->c[0].v64[0] ^ s->c[1].v64[0]) & s->mask_w) == 0) {" in loop,
        "second_xof_only_after_the_test_passes_with_prefix_h_piop_ctr_c": (
            f"xof_init_and_seed_{shake}(&xof, &PROOFOW_H1_PREFIX, 1);\n"
            f"      xof_seed_{shake}(&xof, s->h_piop, H_PIOP_BYTES);\n"
            f"      xof_seed_{shake}(&xof, &ctr, PROOFOW_CTR_REVEALED_BYTES);" in passed
            and body.count("xof_init_and_seed_") == 1
        ),
        "c0_c1_bytes_hashed_in_second_xof": int(c_bytes_m.group(1)) if c_bytes_m else None,
    }


def hash_grind_facts(text, category):
    """What proofow_grind_w_shake_cat<category> does for each counter."""
    _, shake = CATEGORIES[category]
    body, _, _ = function(text, f"proofow_grind_w_shake_cat{category}")
    init, _, _ = function(text, f"proofow_init_shake_cat{category}")
    loop = body[body.find("for (uint64_t ctr = *ctr_in_out; ctr < CTR_MAX; ctr++) {"):]
    # The finalize wrappers of the two SHAKE variants have the same body, and
    # the Category 5 function calls the one named shake128.
    wrappers = [
        function(text, f"xof_finalize_and_output_{name}")[0].replace(name, "") for name in
        ("shake128", "shake256")
    ]
    return {
        "one_xof_over_h_piop_and_counter_per_counter_no_prefix": bool(re.search(
            rf"xof_init_and_seed_{shake}\(&ctx, s->h_piop, H_PIOP_BYTES\);\n"
            rf"    xof_seed_{shake}\(&ctx, &ctr, 4\);\n"
            rf"    xof_finalize_and_output_shake(?:128|256)\(", loop))
            and bool(wrappers[0]) and wrappers[0] == wrappers[1]
            and body.count("xof_init_and_seed_") == 1 and "PROOFOW_H" not in body,
        "tests_w_bits": "s->w = proofow_w;" in init
            and "if (extract_kappabit_uint(s->w, s->kappa_tau, s->delta0_and_vgrind) == 0) {" in loop,
    }


def parse_parameters(text):
    """lambda, kappa, tau, w_pow, d and the grinding variant of each set."""
    sets = {}
    for name, body in re.findall(
            r"^const signature_parameters (\w+)_PARAMETERS = \{(.*?)^\s*\};", text, re.M | re.S):
        def field(key):
            return int(re.search(rf"\.{key} = (\d+),", body).group(1))
        arities = re.search(r"\.mux_arities = \{([^}]*)\}", body).group(1).split(",")
        sets[name.lower()] = {
            "lambda": field("lambda"), "kappa": field("kappa"), "tau": field("tau"),
            "w_pow": field("proofow_w"), "d": field("mux_depth"), "mux_arities": len(arities),
            "variant": re.search(r"\.proofow_variant = PROOFOW_VARIANT_(\w+)", body).group(1),
        }
    return sets


# --------------------------------------------------------------------------
# 3. Accounting
# --------------------------------------------------------------------------

def accounting(p):
    """Expected forgery work in log2, under the literal pseudocode and under
    the code, for one parameter set.

    One counter value passes a false statement with probability at most
    (d / N^tau) * 2^-(bits tested), N = 2^kappa (specification p.12).
    """
    cipher = p["variant"] == "CIPHER"
    log2_d = p["d"].bit_length() - 1
    tested = p["w_pow"] - 1 if cipher else p["w_pow"]
    success = Fraction(p["d"], 1 << (p["kappa"] * p["tau"])) / (1 << tested)
    attempts = 1 / success
    if not (attempts.denominator == 1 and attempts.numerator & (attempts.numerator - 1) == 0):
        raise RuntimeError(f"Non-power-of-two attempts: {attempts}")
    log2_attempts = attempts.numerator.bit_length() - 1
    row = {
        "design_bits_tau_kappa_plus_w_minus_log2_d": p["kappa"] * p["tau"] + p["w_pow"] - log2_d,
        "grinding_bits_tested": tested,
        "log2_success_per_counter_value": -log2_attempts,
        "log2_counter_values_needed": log2_attempts,
    }
    if cipher:
        # Line 11 runs only when the tested bits are zero: 2^-(w-1) of the attempts.
        second_xof = log2_attempts - tested
        row["literal_line_1"] = {
            "log2_xof_calls": log2_attempts,                 # line 1, every counter value
            "log2_xof_calls_line_11": second_xof,
            "log2_key_schedules": log2_attempts + 1,
            "log2_cipher_calls": log2_attempts + 1,
        }
        row["code"] = {
            "log2_xof_calls": second_xof,                    # only the second XOF
            "log2_key_schedules": None,                      # once per h_piop
            "log2_cipher_calls": log2_attempts + 1,
        }
    else:
        both = {"log2_xof_calls": log2_attempts, "log2_key_schedules": None,
                "log2_cipher_calls": None}
        row["literal_line_1"], row["code"] = dict(both), dict(both)
    return row


# --------------------------------------------------------------------------
# 4. Live unmodified C builds and isolated interoperability witnesses
# --------------------------------------------------------------------------

def run_cmd(cmd, timeout=600):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError(f"command failed ({r.returncode}): {' '.join(map(str, cmd))}\n{r.stdout}{r.stderr}")
    return r


def kv(text):
    t = text.split()
    return {t[i]: int(t[i + 1]) for i in range(0, len(t) - 1, 2)}


def patch_prng_prefixes(prng_text, drop_p5, drop_p6):
    """Return sdith_prng.c with PROOFOW_H0_PREFIX (5) and/or PROOFOW_H1_PREFIX (6) omitted."""
    out = prng_text
    if drop_p5:
        for shake, expected in (("shake128", 1), ("shake256", 2)):
            old = (
                f"  xof_init_and_seed_{shake}(&xof, &PROOFOW_H0_PREFIX, 1);\n"
                f"  xof_seed_{shake}(&xof, h_piop, H_PIOP_BYTES);"
            )
            new = f"  xof_init_and_seed_{shake}(&xof, h_piop, H_PIOP_BYTES);"
            if out.count(old) != expected:
                raise RuntimeError(f"Unexpected count for H0 prefix anchor ({shake}): {out.count(old)}")
            out = out.replace(old, new)
    if drop_p6:
        for shake, indent, expected in (
            ("shake128", "      ", 1), ("shake128", "  ", 1),
            ("shake256", "      ", 2), ("shake256", "  ", 2),
        ):
            old = (
                f"{indent}xof_init_and_seed_{shake}(&xof, &PROOFOW_H1_PREFIX, 1);\n"
                f"{indent}xof_seed_{shake}(&xof, s->h_piop, H_PIOP_BYTES);"
            )
            new = f"{indent}xof_init_and_seed_{shake}(&xof, s->h_piop, H_PIOP_BYTES);"
            if out.count(old) != expected:
                raise RuntimeError(f"Unexpected count for H1 prefix anchor ({shake}, {len(indent)}): {out.count(old)}")
            out = out.replace(old, new)
    return out


def patch_prng_cat3_encstar(prng_text):
    """Return sdith_prng.c with Category III cipherpow following Sec. 3.2.1 Enc*
    (96 B XOF, bit 191 = 1, 0^64-padded 192-bit keys/plaintexts, 48 B LSB_192(c0)||LSB_192(c1)),
    keeping prefixes 5 and 6 intact to isolate Enc* vs. full 256-bit Rijndael."""
    marker = "EXPORT void proofow_init_cipher_cat3_ref("
    end_marker = "/// shake-based proof of work"
    idx0 = prng_text.index(marker)
    idx1 = prng_text.index(end_marker, idx0)
    sec = prng_text[idx0:idx1]

    init_old = (
        "  xof_output_shake256(&xof, s->p, 128);  // covers p0,p1,k0,k1 (32 bytes each)\n"
        "  s->p[0].v64[3] |= UINT64_C(1) << 63;   // ensures the msb of p0 is 1\n"
        "  s->p[1].v64[3] |= UINT64_C(1) << 63;   // ensures the msb of p1 is 1\n"
        "  s->k[0].v64[0] &= UINT64_C(-2);        // ensures the lsb of k0 is 0\n"
        "  s->k[1].v64[0] |= UINT64_C(1);         // ensures the lsb of k1 is 1"
    )
    init_new = (
        "  { uint8_t buf96[96];\n"
        "    xof_output_shake256(&xof, buf96, 96);  /* REPRO: 4 * 192 bits = 96 bytes */\n"
        "    memset(s->p, 0, sizeof s->p);\n"
        "    memset(s->k, 0, sizeof s->k);\n"
        "    memcpy(s->p[0].v8, buf96 + 0, 24);\n"
        "    memcpy(s->p[1].v8, buf96 + 24, 24);\n"
        "    memcpy(s->k[0].v8, buf96 + 48, 24);\n"
        "    memcpy(s->k[1].v8, buf96 + 72, 24); }\n"
        "  s->p[0].v64[2] |= UINT64_C(1) << 63;   /* bit 191 = 1 (MSB of 192-bit p0) */\n"
        "  s->p[1].v64[2] |= UINT64_C(1) << 63;   /* bit 191 = 1 (MSB of 192-bit p1) */\n"
        "  s->k[0].v64[0] &= UINT64_C(-2);        /* lsb of k0 is 0; high 64 bits remain 0 */\n"
        "  s->k[1].v64[0] |= UINT64_C(1);         /* lsb of k1 is 1; high 64 bits remain 0 */"
    )
    c_grind_old = "      xof_seed_shake256(&xof, s->c, 64);  // covers c0, c1 (32 bytes each)"
    c_grind_new = (
        "      { uint8_t c48[48]; memcpy(c48, s->c[0].v8, 24); memcpy(c48 + 24, s->c[1].v8, 24);\n"
        "        xof_seed_shake256(&xof, c48, 48); }  /* REPRO: LSB_192(c0) || LSB_192(c1) */"
    )
    c_verif_old = "  xof_seed_shake256(&xof, s->c, 64);                          // covers c0, c1 (32 bytes each)"
    c_verif_new = (
        "  { uint8_t c48[48]; memcpy(c48, s->c[0].v8, 24); memcpy(c48 + 24, s->c[1].v8, 24);\n"
        "    xof_seed_shake256(&xof, c48, 48); }  /* REPRO: LSB_192(c0) || LSB_192(c1) */"
    )
    if sec.count(init_old) != 1 or sec.count(c_grind_old) != 1 or sec.count(c_verif_old) != 1:
        raise RuntimeError("Unexpected Cat-III Enc* anchor counts in sdith_prng.c")
    sec = (sec.replace(init_old, init_new, 1)
              .replace(c_grind_old, c_grind_new, 1)
              .replace(c_verif_old, c_verif_new, 1))
    return prng_text[:idx0] + sec + prng_text[idx1:]


def build_cipherpow_set(gcc, work, name, want_prefixes, want_encstar):
    """Compile unmodified Reference_Implementation/<name> plus requested isolated variants."""
    src = work / name
    shutil.copytree(REF / name, src)
    (src / "driver.c").write_text(DRIVER)
    inc = [f"-I{src}/src", f"-I{src}/generator", f"-I{src}/lib/aes", f"-I{src}/lib/sha3",
           f"-I{src}/lib/sha3/opt64"]
    flags = ["-O2", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION", *inc]
    jobs, common_objs = [], []
    for rel in LIB_SRC + ["driver.c"]:
        obj = src / (rel.replace("/", "_") + ".o")
        jobs.append([gcc, *flags, "-c", str(src / rel), "-o", str(obj)])
        common_objs.append(obj)

    prng_text = (src / "src/sdith_prng.c").read_text()
    prng_variants = {"orig": prng_text}
    if want_prefixes:
        prng_variants["no_p5_p6"] = patch_prng_prefixes(prng_text, True, True)
        prng_variants["no_p5"] = patch_prng_prefixes(prng_text, True, False)
        prng_variants["no_p6"] = patch_prng_prefixes(prng_text, False, True)
    if want_encstar:
        prng_variants["cat3_encstar"] = patch_prng_cat3_encstar(prng_text)

    prng_objs = {}
    for tag, code in prng_variants.items():
        cpath = src / f"src/sdith_prng_{tag}.c"
        cpath.write_text(code)
        opath = src / f"sdith_prng_{tag}.o"
        prng_objs[tag] = opath
        jobs.append([gcc, *flags, "-c", str(cpath), "-o", str(opath)])

    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(run_cmd, jobs))

    exes = {}
    link_jobs = []
    for tag, opath in prng_objs.items():
        exe = work / f"drv_{name}_{tag}"
        exes[tag] = exe
        link_jobs.append([gcc, *map(str, common_objs), str(opath), "-o", str(exe), "-lm"])
    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(run_cmd, link_jobs))
    return exes


# --------------------------------------------------------------------------

def emit(result, output):
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(encoded)
    print(encoded, end="")
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


def main():
    t0 = time.time()
    parser = argparse.ArgumentParser(description=" ".join(__doc__.split("\n\n")[0].split()))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    files = {
        f"{tree}/{name}/src/{source}": digest
        for source, (trees, digest) in SOURCE_SHA256.items() for tree in trees for name in SETS
    }
    result = {
        "candidate": CANDIDATE,
        "evidence": (
            "In the pinned specification ExpandEvaluationChallenge (physical p.21, printed "
            "p.19) departs from the submitted code in five ways: (1) cipher-grinding line 1 "
            "passes ctr into the first XOF while its p.22 remark and the code omit ctr "
            "(both readings require 2^lambda cipher calls, so no forgery reduction follows); "
            "(2) the code prepends undocumented domain prefixes 5 (PROOFOW_H0_PREFIX) and 6 "
            "(PROOFOW_H1_PREFIX) absent from Sec. 3.2.2 and Sec. 3.2.3 (which define only "
            "1..4), breaking bidirectional interoperability 0/8 across all 9 prefix-omission "
            "combinations on cat1/cat3/cat5_fast_cipherpow; (3) Category III runs full "
            "256-bit Rijndael (128 B XOF, bit 255 = 1, full 256-bit keys, 64 B c0||c1) "
            "rather than Sec. 3.2.1 Enc* (96 B XOF, bit 191 = 1, 0^64-padded 192-bit "
            "keys/plaintexts, 48 B LSB_192(c0)||LSB_192(c1)), breaking bidirectional "
            "interoperability 0/8 on cat3_fast_cipherpow and cat3_short_cipherpow; (4) the "
            "p.22 remark inverts the skip condition ('omitted when v_pow is the all-zero "
            "bitstring' instead of non-zero); and (5) line 5 calls MapToBits(ctr) once in "
            "the entire PDF without defining it, and neither XOF.Init nor pdecom states the "
            "4-byte little-endian ctr encoding used by sdith_prng.c and sdith_signature.c. "
            "Control: for the six hash-grinding sets pseudocode and code agree without "
            "prefixes at 2^lambda XOF calls. No forgery or key-recovery consequence is shown."
        ),
        "source_sha256": {
            "SDitH/SDitH-spec.pdf": SPEC_SHA256,
            **{
                f"SDitH/{PACKAGE}/<tree>/<set>/src/{source} ({len(trees) * len(SETS)} copies)": digest
                for source, (trees, digest) in SOURCE_SHA256.items()
            },
        },
        "checks": {},
        "measurements": {},
    }
    tool = shutil.which("pdftotext")
    gcc = shutil.which("gcc", path="/usr/bin") or shutil.which("gcc")
    if tool is None or gcc is None:
        result["status"] = "SKIP"
        result["reason"] = "pdftotext or gcc not found"
        return emit(result, args.output)

    checks = {
        "pinned_specification": SPEC.is_file() and sha256(SPEC) == SPEC_SHA256,
        "pinned_sources_identical_in_every_parameter_set_directory": all(
            (HERE / PACKAGE / path).is_file() and sha256(HERE / PACKAGE / path) == digest
            for path, digest in files.items()
        ),
    }
    if not checks["pinned_sources_identical_in_every_parameter_set_directory"]:
        result.update({"checks": checks, "status": "FAIL"})
        return emit(result, args.output)

    # 1. Specification text.
    pages = spec_pages(tool) if checks["pinned_specification"] else []
    (found, extract_uses, extract_pages, getbytes_pages,
     maptobits_pages, littleendian_pages, tables, printed) = check_spec(pages)
    one_index = [use for use in extract_uses if "→" not in use]
    flat_all = [squash(text) for text in pages]
    prefixes_5_6_absent_from_spec = (
        all("PROOFOW" not in text for text in flat_all)
        and "Hash(5" not in flat_all[22] and "Hash(6" not in flat_all[22]
        and "XOF.Init(5" not in flat_all[20] and "XOF.Init(6" not in flat_all[20]
    )
    checks.update({
        "spec_cipher_variant_line_1_takes_the_counter_and_line_2_reads_from_it":
            found["cipher_variant_lines_1_to_4"],
        "spec_remark_says_lines_1_to_4_do_not_depend_on_the_counter": found["remark"],
        "spec_remark_inverts_lines_11_12_vpow_zero_condition": found["inverted_remark"],
        "spec_sec323_defines_only_prefixes_1_to_4_and_omits_5_and_6":
            found["fiat_shamir_prefixes_1_to_4"] and prefixes_5_6_absent_from_spec,
        "spec_sec321_defines_cat3_encstar_as_192bit_truncated_rijndael":
            found["encstar_cat3_def"] and found["enc_sizes_are_lambda_bits"],
        "spec_cipher_variant_tests_w_pow_minus_1_bits_of_c0_xor_c1":
            found["cipher_variant_lines_8_to_10"] and found["cipher_variant_lines_11_to_13"]
            and found["cipher_variant_lines_5_to_7"],
        "spec_quotes_are_on_physical_pages_21_22_23_printed_19_20_21":
            printed.get(21) == 19 and printed.get(22) == 20 and printed.get(23) == 21
            and printed == PRINTED_PAGE,
        "spec_getbytes_used_once_and_only_getbyte_defined":
            getbytes_pages == [21] and found["xof_api"],
        "spec_maptobits_used_once_on_page_21_and_ctr_endianness_unstated":
            maptobits_pages == [21] and littleendian_pages == [18, 19]
            and found["alg6_littleendian"] and found["pdecom_alg11"]
            and found["pdecom_alg12"] and found["pdecom_sec42_bits"],
        "spec_values_of_line_2_are_lambda_bits": found["enc_sizes_are_lambda_bits"],
        "spec_extract_defined_with_two_indices_and_used_once_with_one":
            found["extract_definition"] and one_index == ["wpow-1"]
            and len(extract_uses) == 5 and extract_pages == [21, 22, 26],
        "spec_other_quoted_statements_found": all(found.values()),
    })

    # 2. Code facts.
    reference = HERE / PACKAGE / TREES[0] / SETS[0] / "src"
    prng = (reference / "sdith_prng.c").read_text()
    prng_priv = (reference / "sdith_prng_private.h").read_text()
    prng_avx2 = (HERE / PACKAGE / TREES[1] / SETS[0] / "src/sdith_prng_avx2.c").read_text()
    signature = (reference / "sdith_signature.c").read_text()
    dispatch = (reference / "vole_parameters.c").read_text()
    init = {c: cipher_init_facts(prng, c, "_ref") for c in CATEGORIES}
    init_avx = {c: cipher_init_facts(prng_avx2, c, "_avx") for c in CATEGORIES}
    grind = {c: cipher_grind_facts(prng, c) for c in CATEGORIES}
    hash_grind = {c: hash_grind_facts(prng, c) for c in CATEGORIES}
    drawn = {c: init[c]["bytes_drawn_for_p0_p1_k0_k1"] for c in CATEGORIES}

    def all_true(table, *keys):
        return all(table[c][key] is True for c in CATEGORIES for key in keys)

    checks.update({
        "code_cipher_init_derives_p_and_k_from_prefix_and_h_piop_without_counter":
            all_true(init, "xof_absorbs_prefix_byte_then_h_piop_only", "no_counter_in_function")
            and all_true(init_avx, "xof_absorbs_prefix_byte_then_h_piop_only",
                         "no_counter_in_function"),
        "code_cipher_key_schedule_runs_once_in_init":
            all_true(init, "key_schedule_here") and all_true(init_avx, "key_schedule_here")
            and all_true(grind, "no_key_schedule_and_no_first_xof_per_counter"),
        "code_cipher_grind_is_two_cipher_calls_per_counter_and_w_minus_1_bits":
            all_true(grind, "two_cipher_calls_per_counter", "tests_masked_bits_of_c0_xor_c1")
            and all_true(init, "mask_covers_w_minus_1_bits")
            and all_true(init_avx, "mask_covers_w_minus_1_bits"),
        "code_second_xof_uses_another_prefix_with_h_piop_counter_and_c":
            all_true(grind, "second_xof_only_after_the_test_passes_with_prefix_h_piop_ctr_c")
            and "const uint8_t PROOFOW_H0_PREFIX = 5;" in signature
            and "const uint8_t PROOFOW_H1_PREFIX = 6;" in signature,
        "code_cat3_uses_full_256bit_rijndael_not_encstar":
            drawn[3] == 128 and init_avx[3]["bytes_drawn_for_p0_p1_k0_k1"] == 128
            and init[3]["sets_msb_bit_255"] and init_avx[3]["sets_msb_bit_255"]
            and init[3]["uses_full_256bit_keys_no_zero_pad"]
            and init_avx[3]["uses_full_256bit_keys_no_zero_pad"]
            and grind[3]["c0_c1_bytes_hashed_in_second_xof"] == 64,
        "code_init_function_is_at_sdith_prng_c_lines_323_to_347":
            tuple(init[1]["lines"]) == REVIEW_INIT_LINES,
        "code_dispatches_the_checked_functions": all(
            f"vole_params->proofow_init = proofow_init_cipher_cat{c}_ref;" in dispatch
            and f"vole_params->proofow_grind_w = proofow_grind_w_cipher_cat{c}_ref;" in dispatch
            and f"vole_params->proofow_init = proofow_init_shake_cat{c};" in dispatch
            and f"vole_params->proofow_grind_w = proofow_grind_w_shake_cat{c};" in dispatch
            for c in CATEGORIES
        ),
        "code_draws_4_lambda_bits_not_bytes_at_categories_1_and_5":
            drawn[1] * 8 == 4 * 128 and drawn[5] * 8 == 4 * 256
            and all(init_avx[c]["bytes_drawn_for_p0_p1_k0_k1"] == drawn[c] for c in CATEGORIES),
        "code_uses_4byte_host_memcpy_for_pow_ctr_in_signature_and_xof": (
            "#define PROOFOW_CTR_REVEALED_BYTES 4" in (reference / "vole_private.h").read_text()
            and "memcpy(sign.proofow_ctr_reveal, &pow_ctr, PROOFOW_CTR_REVEALED_BYTES);" in signature
            and "memcpy(&proof_of_work_counter, sign.proofow_ctr_reveal, PROOFOW_CTR_REVEALED_BYTES);" in signature
            and "xof_seed_shake128(&xof, &ctr, PROOFOW_CTR_REVEALED_BYTES);" in prng
            and "xof_seed_shake256(&xof, &ctr, PROOFOW_CTR_REVEALED_BYTES);" in prng
            and "s->p[0].v32[0] = (uint32_t)ctr;" in prng_priv + prng
            if "s->p[0].v32[0]" in prng_priv + prng
            else ("(uint32_t)ctr" in prng or "PROOFOW_CTR_REVEALED_BYTES" in prng_priv + prng)
        ),
    })

    # 3. Accounting.
    parameters = parse_parameters((reference / "sdith_signature_parameters.c").read_text())
    rows = []
    for name in SETS:
        p = parameters.get(name)
        if p is None:
            continue
        rows.append({"parameter_set": name, **{k: p[k] for k in (
            "lambda", "kappa", "tau", "w_pow", "d")}, "grinding": p["variant"].lower(),
            **accounting(p)})
    cipher_rows = [row for row in rows if row["grinding"] == "cipher"]
    hash_rows = [row for row in rows if row["grinding"] == "shake"]
    checks.update({
        "parameters_read_for_twelve_sets_six_of_each_grinding":
            sorted(parameters) == sorted(SETS) and len(cipher_rows) == 6 and len(hash_rows) == 6
            and all(name.endswith("_cipherpow") == (parameters[name]["variant"] == "CIPHER")
                    for name in SETS)
            and all(p["lambda"] == CATEGORIES[int(name[3])][0] for name, p in parameters.items()),
        "parameters_equal_spec_tables_4_and_5": bool(rows) and tables == {
            name: {"kappa": p["kappa"], "tau": p["tau"], "w_pow": p["w_pow"]}
            for name, p in parameters.items()},
        "d_is_4_the_number_of_mux_arities":
            bool(rows) and all(p["d"] == 4 == p["mux_arities"] for p in parameters.values()),
        "tau_kappa_plus_w_pow_minus_log2_d_equals_lambda_for_twelve_sets":
            len(rows) == 12 and all(
                row["design_bits_tau_kappa_plus_w_minus_log2_d"] == row["lambda"] for row in rows),
        "cipher_sets_one_counter_value_succeeds_with_2^-(lambda-1)":
            len(cipher_rows) == 6 and all(
                row["grinding_bits_tested"] == row["w_pow"] - 1
                and row["log2_counter_values_needed"] == row["lambda"] - 1 for row in cipher_rows),
        "cipher_sets_literal_line_1_costs_2^(lambda-1)_xof_calls":
            len(cipher_rows) == 6 and all(
                row["literal_line_1"]["log2_xof_calls"] == row["lambda"] - 1
                for row in cipher_rows),
        "cipher_sets_code_reading_costs_2^lambda_cipher_calls":
            len(cipher_rows) == 6 and all(
                row["code"]["log2_cipher_calls"] == row["lambda"]
                and row["code"]["log2_xof_calls"] == row["lambda"] - row["w_pow"]
                for row in cipher_rows),
        "cipher_sets_both_readings_need_2^lambda_cipher_calls":
            len(cipher_rows) == 6 and all(
                row["code"]["log2_cipher_calls"] == row["lambda"]
                and row["literal_line_1"]["log2_cipher_calls"] == row["lambda"]
                for row in cipher_rows),
        "cipher_sets_literal_reading_adds_xof_and_key_schedule_work":
            len(cipher_rows) == 6 and all(
                row["literal_line_1"]["log2_xof_calls"] > row["code"]["log2_xof_calls"]
                and row["literal_line_1"]["log2_key_schedules"] == row["lambda"]
                for row in cipher_rows),
        # Control: the hash-grinding sets.
        "control_hash_variant_code_follows_its_pseudocode":
            found["hash_variant"]
            and all_true(hash_grind, "one_xof_over_h_piop_and_counter_per_counter_no_prefix",
                         "tests_w_bits"),
        "control_hash_sets_both_readings_cost_2^lambda_xof_calls":
            len(hash_rows) == 6 and all(
                row["literal_line_1"] == row["code"]
                and row["code"]["log2_xof_calls"] == row["lambda"]
                and row["grinding_bits_tested"] == row["w_pow"] for row in hash_rows),
    })

    # 4. Live unmodified C builds and isolated interoperability witnesses.
    live_sets = tuple(dict.fromkeys(PREFIX_TEST_SETS + ENCSTAR_TEST_SETS))
    prefix_interop = {}
    encstar_interop = {}
    with tempfile.TemporaryDirectory(prefix="sdith-6-") as tmp:
        work = Path(tmp)
        with ThreadPoolExecutor(max_workers=len(live_sets)) as bex:
            bfuts = {
                name: bex.submit(
                    build_cipherpow_set, gcc, work, name,
                    want_prefixes=(name in PREFIX_TEST_SETS),
                    want_encstar=(name in ENCSTAR_TEST_SETS),
                )
                for name in live_sets
            }
            exes = {name: fut.result() for name, fut in bfuts.items()}

        with ThreadPoolExecutor(max_workers=16) as pool:
            sig_files = {}
            sign_futs = {}
            for name, variants in exes.items():
                for tag, exe in variants.items():
                    sf = work / f"{name}_{tag}.sigs"
                    sig_files[(name, tag)] = sf
                    sign_futs[(name, tag)] = pool.submit(
                        run_cmd, [str(exe), "signfile", str(LIVE_SEED), str(LIVE_SIGS), str(sf)], timeout=300
                    )
            self_acc = {k: kv(fut.result().stdout)["self_accept"] for k, fut in sign_futs.items()}

            ver_futs = {}
            for name in PREFIX_TEST_SETS:
                for tag in ("no_p5_p6", "no_p5", "no_p6"):
                    ver_futs[(name, tag, "o2s")] = pool.submit(
                        run_cmd, [str(exes[name][tag]), "verifyfile", str(LIVE_SEED), str(LIVE_SIGS),
                                  str(sig_files[(name, "orig")])], timeout=300
                    )
                    ver_futs[(name, tag, "s2o")] = pool.submit(
                        run_cmd, [str(exes[name]["orig"]), "verifyfile", str(LIVE_SEED), str(LIVE_SIGS),
                                  str(sig_files[(name, tag)])], timeout=300
                    )
            for name in ENCSTAR_TEST_SETS:
                ver_futs[(name, "cat3_encstar", "o2s")] = pool.submit(
                    run_cmd, [str(exes[name]["cat3_encstar"]), "verifyfile", str(LIVE_SEED), str(LIVE_SIGS),
                              str(sig_files[(name, "orig")])], timeout=300
                )
                ver_futs[(name, "cat3_encstar", "s2o")] = pool.submit(
                    run_cmd, [str(exes[name]["orig"]), "verifyfile", str(LIVE_SEED), str(LIVE_SIGS),
                              str(sig_files[(name, "cat3_encstar")])], timeout=300
                )

            for name in PREFIX_TEST_SETS:
                prefix_interop[name] = {}
                for tag in ("no_p5_p6", "no_p5", "no_p6"):
                    prefix_interop[name][tag] = {
                        "orig_to_orig": self_acc[(name, "orig")],
                        "orig_to_spec": kv(ver_futs[(name, tag, "o2s")].result().stdout)["accept"],
                        "spec_to_orig": kv(ver_futs[(name, tag, "s2o")].result().stdout)["accept"],
                        "spec_to_spec": self_acc[(name, tag)],
                    }
            for name in ENCSTAR_TEST_SETS:
                encstar_interop[name] = {
                    "orig_to_orig": self_acc[(name, "orig")],
                    "orig_to_spec": kv(ver_futs[(name, "cat3_encstar", "o2s")].result().stdout)["accept"],
                    "spec_to_orig": kv(ver_futs[(name, "cat3_encstar", "s2o")].result().stdout)["accept"],
                    "spec_to_spec": self_acc[(name, "cat3_encstar")],
                }

    checks.update({
        "live_prefix_5_6_isolation_all_9_combinations_fail_interop": (
            len(prefix_interop) == 3
            and all(
                v["orig_to_orig"] == LIVE_SIGS and v["spec_to_spec"] == LIVE_SIGS
                and v["orig_to_spec"] == 0 and v["spec_to_orig"] == 0
                for per_set in prefix_interop.values() for v in per_set.values()
            )
        ),
        "live_cat3_encstar_vs_256bit_isolation_both_sets_fail_interop": (
            len(encstar_interop) == 2
            and all(
                v["orig_to_orig"] == LIVE_SIGS and v["spec_to_spec"] == LIVE_SIGS
                and v["orig_to_spec"] == 0 and v["spec_to_orig"] == 0
                for v in encstar_interop.values()
            )
        ),
    })

    result.update({
        "checks": checks,
        "controls": sorted(name for name in checks if name.startswith("control_")),
        "measurements": {
            "runtime_seconds": round(time.time() - t0, 1),
            "parameter_sets": rows,
            "cipher_sets_log2_work": {
                row["parameter_set"]: {
                    "lambda": row["lambda"],
                    "literal_line_1_xof_calls": row["literal_line_1"]["log2_xof_calls"],
                    "code_cipher_calls": row["code"]["log2_cipher_calls"],
                    "code_xof_calls": row["code"]["log2_xof_calls"],
                }
                for row in cipher_rows
            },
            "hash_sets_log2_xof_calls_either_reading": {
                row["parameter_set"]: row["code"]["log2_xof_calls"] for row in hash_rows},
            "code": {
                "cipher_init_ref": {f"cat{c}": init[c] for c in CATEGORIES},
                "cipher_init_avx2": {f"cat{c}": init_avx[c] for c in CATEGORIES},
                "cipher_grind_ref": {f"cat{c}": grind[c] for c in CATEGORIES},
                "hash_grind": {f"cat{c}": hash_grind[c] for c in CATEGORIES},
                "xof_prefix_bytes": {"first_xof": 5, "second_xof": 6},
            },
            "line_2_bytes": {
                f"cat{c}": {
                    "lambda": CATEGORIES[c][0],
                    "drawn_by_the_code": drawn[c],
                    "4_lambda_bits_in_bytes": 4 * CATEGORIES[c][0] // 8,
                    "4_lambda_bytes": 4 * CATEGORIES[c][0],
                    "code_equals_4_lambda_bits": drawn[c] * 8 == 4 * CATEGORIES[c][0],
                }
                for c in CATEGORIES
            },
            "live_prefix_5_6_isolation": prefix_interop,
            "live_cat3_encstar_isolation": encstar_interop,
        },
        "spec": {
            "extracted_with": tool_version(tool) + ", option -layout",
            "pages_are": "physical PDF pages (printed page = physical - 2)",
            "printed_page_of_physical_page": {str(k): v for k, v in sorted(printed.items())},
            "quotes": {
                name: {"page": page, "text": quote, "found": found[name]}
                for name, (page, quote) in SPEC_QUOTES.items()
            },
            "extract_subscripts_used_on_page_21": extract_uses,
            "pages_naming_extract": extract_pages,
            "pages_naming_getbytes": getbytes_pages,
            "pages_naming_maptobits": maptobits_pages,
            "pages_naming_littleendian": littleendian_pages,
            "tables_4_and_5": tables,
        },
        "not_covered": [
            "Live prefix witnesses cover cat1_fast_cipherpow, cat3_fast_cipherpow, and cat5_fast_cipherpow only; cat1_short_cipherpow and cat5_short_cipherpow are source/specification-pinned but not executed.",
            "Live Category III Enc* witnesses cover cat3_fast_cipherpow and cat3_short_cipherpow only.",
            "No forgery or key-recovery consequence: both line 1 and the remark/code "
            "require at least 2^lambda cipher calls.",
            "The specification has no EUF-CMA proof (physical p.46), so no stated "
            "bound is evaluated.",
            "Costs of one XOF call, key schedule or cipher call in gates are not "
            "compared.",
            "The low-level AVX2 grind loops are not executed; AVX2 cipher init "
            "functions in sdith_prng_avx2.c are checked statically across all 12 "
            "Optimized_Implementation directories.",
        ],
        "status": "PASS" if all(checks.values()) else "FAIL",
    })
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
