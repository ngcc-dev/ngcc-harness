#!/usr/bin/env python3
"""Reproduce SNOVA-25: vectorized SHAKE public-key expander non-multiple-of-8 seed misplacement and exact-remainder duplicate-byte bug.

SNOVA specification §1.8.1 Eq. (1.4) and Algorithm 5 (pp. 17–18) define the
SHAKE128 public-key XOF for seed `s` and byte index `n` as:
    XOF_P(s, n) = SHAKE128(s || le64(floor(n / 168)))[n mod 168].

Both vectorized SHAKE public-key expanders in the NIST On-Ramp Round 3 package
store `PARALLELISM` (`P` in `{1, 4, 8}`) 1600-bit Keccak states word-interleaved
(`uint64_t[25 * P]`), where logical byte `b` of lane `idx` sits at byte offset
`((b / 8) * P + idx) * 8 + (b % 8)`, yet compute the SHAKE domain byte (`0x1F`
at `b = input_bytes + 8`) and 64-bit block counter (`b = input_bytes .. input_bytes + 7`)
with expressions valid only when `input_bytes % 8 == 0`:

1. `Optimized_Implementation/SNOVA_*/symmetric.c:169,206` and
   `Additional_Implementations/generic/symmetric.c:169,206`:
   - `prepared_state8[idx * 8 + (input_bytes + 8) * PARALLELISM] ^= 0x1F;`
   - `buffer[instance->input_bytes * PARALLELISM / 8 + idx] ^= instance->block;` (`P > 1`).
   Separately, incremental `snova_pk_expander()` (`symmetric.c:179-192`) uses
   strict `>` (`if (instance->bytes_left > (int64_t)num_bytes)`) at line 183 and
   never resets `instance->bytes_left = 0` when `num_bytes == bytes_left`, so
   the next incremental call re-emits the stale buffered remainder bytes.
2. `Additional_Implementations/{AVX2,GFNI}/SNOVA_*/src/third_party/shake_xkcp/snova_shake_opt.c`:
   - one-shot `snova_shake_squeeze` (`:58,:68`, called from `snova_shake_opt` `:184`)
   - streaming `snova_shake_stream_init` (`:134`) and `snova_shake_stream_next` (`:153`).

The seed/incremental defects are latent in shipped builds because the balanced
caller audit finds 16-byte seeds (`SEED_LENGTH_PUBLIC = 16` or literal `16`),
either one-shot or through the AVX2/GFNI full-batch streaming reader. These are
internal helpers, not documented public APIs; no shipped-caller impact is claimed.

This script modifies zero files in `SNOVA/submission/`, builds all test binaries
in a temporary directory, and PASS-gates:
1. SHA-256 pinning across all 73 C directories (9 SHAKE + 9 `*_AES` in
   `Optimized_Implementation`, 1 `generic`, 9 SHAKE + 9 `*_AES` in
   `Reference_Implementation`, and 36 `AVX2`/`GFNI` directories) plus balanced
   full-file call parsing that rejects unparsed calls and checks 16-byte seeds;
2. Differential tests against Python's `hashlib.shake_128` Eq. (1.4) oracle over
   all `input_bytes in 0..152`, with exact versus padded output tests labelled:
   - (A) `Optimized` `symmetric.c`: `x1` (`0/153`), `x4` (`133/153` non-multiple-of-8
     mismatches, `0/20` multiple-of-8 matches), simulated `x8` (`SIMULATE_AVX512`,
     `133/153`), and native `x8` when `avx512f` is available (`133/153`,
     byte-identical to simulated `x8`), `Reference` `symmetric_ref.c` (`0/153`),
     exact `0/4033` agreement at `inlen = 16` over `outlen in 0..4032`, plus the
     chunked incremental `bytes_left` duplicate-byte witness (`1349` x 1-byte
     calls failing at byte `168`, `672`, and `1344` for `x1`, `x4`, `x8`, and
     `84+84+168` multi-byte exact-remainder calls failing at byte `168`);
   - (B) AVX2 `snova_shake_opt.c` vs `snova_shake_ref.c` (GFNI source-pinned):
     one-shot and streaming `133/153`, forced `-DPARALLELISM=1` (`133/153`),
     reference `0/153`, padded one-shot and exact truncating-stream output
     checks at `inlen = 16`, plus original x1/x4 unaligned output-tail canaries;
3. Deliberate captured-C-output corruption detected by the comparator, and
   repaired seed-lane-offset + `>=` remainder controls achieving zero mismatches.
   The local repair does not claim to fix the one-shot output tail.

Exit status: 0 PASS/PASS_WITH_SKIP, 1 FAIL, 77 SKIP (compiler/AVX2 unavailable).
Native AVX-512 absence is a visible PASS_WITH_SKIP; x8 is then simulated only.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ROUND3 = ROOT / "SNOVA/submission/SNOVA_Round3"
OPT_TREE = ROUND3 / "Optimized_Implementation"
REF_TREE = ROUND3 / "Reference_Implementation"
GENERIC_DIR = ROUND3 / "Additional_Implementations/generic"
ADD_IMPL = ROUND3 / "Additional_Implementations"

PINNED_SHA256 = {
    "opt_generic/symmetric.c": "4d970520416d66d291a1a4b12bc324ce6a1ba5b6810c9c149d4167b390fdf7cc",
    "ref_generic/symmetric_ref.c": "88af5829f0bd9dfbff74b58abda0fa18abc5835c45be304bb26d2edab02e204e",
    "avx_gfni/snova_shake_opt.c": "ab13b7ae38164059ff310ef51036e985526d190462840d7a318821403a3d325a",
    "avx_gfni/snova_shake_ref.c": "cb3e24f48bca0964d0a913364011b1ac1f8cdc6baa248a57370916cfacbb7110",
    "avx_gfni/snova_shake.h": "b84cb8bf3620de9d4ec1a91b91e5ab9582ffca47c469fce9b7b6ef7bc82ca57e",
    "avx_gfni/snova_rect.h": "c4aadde75c026b58973b83f5aae3059f4335b62705083ab44ac65d557f4a71d4",
    "avx_gfni/pgen.h": "07bf63d89957af41cde287f9a0005788e0f98398429315aa369de1d8855f9e34",
}

SEED_200 = bytes((i * 37 + 11) & 0xFF for i in range(200))
SWEEP_OUTLEN = 1400  # > 8 * 168 = 1344, spans multiple batches for P in {1, 4, 8}
CHUNK_1B_LEN = 1349  # > 8 * 168 = 1344
MAX_16B_OUTLEN = 4032

OPT_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "symmetric.h"

#if !defined(IS_REF_BUILD)
typedef struct {
    uint64_t state[406];
} test_pk_expander_t;
void snova_pk_expander_init(void *instance, const uint8_t *seed, size_t input_bytes);
void snova_pk_expander(uint8_t *data, size_t num_bytes, void *instance);
#endif

static void print_hex(const uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        printf("%02x", buf[i]);
    }
    putchar('\n');
}

int main(int argc, char **argv) {
    uint8_t in[200];
    for (int i = 0; i < 200; i++) {
        in[i] = (uint8_t)(i * 37 + 11);
    }

    if (argc > 1 && strcmp(argv[1], "sweep") == 0) {
        static uint8_t out[1408];
        for (size_t il = 0; il <= 152; il++) {
            memset(out, 0, sizeof(out));
            snova_pk_expand(out, 1400, in, il);
            print_hex(out, 1400);
        }
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "inlen16") == 0) {
        static uint8_t full[4032];
        static uint8_t sub[4040];
        snova_pk_expand(full, 4032, in, 16);
        int bad_prefix = 0;
        for (size_t len = 0; len <= 4032; len++) {
            sub[len] = 0xA5;
            snova_pk_expand(sub, len, in, 16);
            if (memcmp(sub, full, len) != 0 || sub[len] != 0xA5) {
                bad_prefix++;
            }
        }
        printf("%d ", bad_prefix);
        print_hex(full, 4032);
        return 0;
    }

#if !defined(IS_REF_BUILD)
    if (argc > 1 && strcmp(argv[1], "chunk1") == 0) {
        _Alignas(64) test_pk_expander_t st;
        static uint8_t out[1349];
        memset(&st, 0, sizeof(st));
        memset(out, 0, sizeof(out));
        snova_pk_expander_init(&st, in, 16);
        for (size_t i = 0; i < 1349; i++) {
            snova_pk_expander(out + i, 1, &st);
        }
        print_hex(out, 1349);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "chunk_exact_half") == 0) {
        /* Drain one full batch in two equal halves, then request one more batch. */
        size_t batch = (size_t)EXPECTED_P * 168u;
        size_t half = batch / 2u;
        _Alignas(64) test_pk_expander_t st;
        static uint8_t out[2688];
        memset(&st, 0, sizeof(st));
        memset(out, 0, sizeof(out));
        snova_pk_expander_init(&st, in, 16);
        snova_pk_expander(out, half, &st);
        snova_pk_expander(out + half, half, &st);
        snova_pk_expander(out + batch, batch, &st);
        print_hex(out, 2 * batch);
        return 0;
    }
#endif

    return 2;
}
"""

XKCP_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "snova_shake.h"

static void print_hex(const uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        printf("%02x", buf[i]);
    }
    putchar('\n');
}

static void run_stream(const uint8_t *seed, size_t inlen, uint8_t *out, size_t outlen) {
    snova_xof_stream_t ctx;
    _Alignas(64) uint8_t batch[8 * 168];
    snova_shake_stream_init(&ctx, seed, inlen);
    size_t pos = 0;
    while (pos < outlen) {
        size_t got = snova_shake_stream_next(&ctx, batch);
        size_t take = outlen - pos;
        if (take > got) {
            take = got;
        }
        memcpy(out + pos, batch, take);
        pos += take;
    }
}

int main(int argc, char **argv) {
    uint8_t in[200];
    for (int i = 0; i < 200; i++) {
        in[i] = (uint8_t)(i * 37 + 11);
    }
    if (argc < 3) {
        return 2;
    }
    const char *impl = argv[1]; /* ref | opt | stream */
    const char *cmd = argv[2];  /* sweep | inlen16 */

    if (strcmp(cmd, "sweep") == 0) {
        _Alignas(64) static uint64_t out64[1400 / 8];
        for (size_t il = 0; il <= 152; il++) {
            memset(out64, 0, sizeof(out64));
            if (strcmp(impl, "ref") == 0) {
                snova_shake_ref(in, il, out64, 1400);
            } else if (strcmp(impl, "opt") == 0) {
                snova_shake_opt(in, il, out64, 1400);
            } else {
                run_stream(in, il, (uint8_t *)out64, 1400);
            }
            print_hex((const uint8_t *)out64, 1400);
        }
        return 0;
    }

    if (strcmp(cmd, "inlen16") == 0) {
        _Alignas(64) static uint64_t full64[4032 / 8];
        _Alignas(64) static uint64_t sub64[(4032 + 8) / 8];
        if (strcmp(impl, "ref") == 0) {
            snova_shake_ref(in, 16, full64, 4032);
        } else if (strcmp(impl, "opt") == 0) {
            snova_shake_opt(in, 16, full64, 4032);
        } else {
            run_stream(in, 16, (uint8_t *)full64, 4032);
        }

        int bad_prefix = 0;
        for (size_t len = 0; len <= 4032; len++) {
            size_t padded = (len + 7u) & ~(size_t)7u;
            memset(sub64, 0xA5, sizeof sub64);
            if (strcmp(impl, "ref") == 0) {
                snova_shake_ref(in, 16, sub64, padded);
            } else if (strcmp(impl, "opt") == 0) {
                snova_shake_opt(in, 16, sub64, padded);
            } else {
                run_stream(in, 16, (uint8_t *)sub64, len);
            }
            size_t compare = (strcmp(impl, "stream") == 0) ? len : padded;
            if (memcmp(sub64, full64, compare) != 0) {
                bad_prefix++;
            }
            if (((const uint8_t *)sub64)[padded] != 0xA5) return 4;
            if (strcmp(impl, "stream") == 0) {
                for (size_t j = len; j < padded; j++) {
                    if (((const uint8_t *)sub64)[j] != 0xA5) return 5;
                }
            }
        }
        printf("%d ", bad_prefix);
        print_hex((const uint8_t *)full64, 4032);
        return 0;
    }
    if (strcmp(cmd, "tail") == 0 && strcmp(impl, "opt") == 0) {
        _Alignas(64) static uint64_t full64[64 / 8];
        _Alignas(64) static uint64_t sub64[(64 + 8) / 8];
        memset(full64, 0, sizeof full64);
        snova_shake_ref(in, 16, full64, 64);
        int untouched = 0, expected = 0, prefix_bad = 0, guard_bad = 0;
        for (size_t len = 0; len <= 64; len++) {
            size_t padded = (len + 7u) & ~(size_t)7u;
            memset(sub64, 0xA5, sizeof sub64);
            snova_shake_opt(in, 16, sub64, len);
            /* Compare only complete words actually written; bytes len..padded
             * are checked separately as the untouched tail canary. */
            if (memcmp(sub64, full64, (len / 8) * 8) != 0) prefix_bad++;
            int tail_ok = 1;
            for (size_t j = len; j < padded; j++) {
                if (((const uint8_t *)sub64)[j] != 0xA5) tail_ok = 0;
            }
            if (len % 8) {
                expected++;
                if (tail_ok) untouched++;
            }
            if (((const uint8_t *)sub64)[padded] != 0xA5) guard_bad++;
        }
        printf("tail_untouched=%d tail_expected=%d prefix_bad=%d guard_bad=%d\n",
               untouched, expected, prefix_bad, guard_bad);
        return 0;
    }

    return 2;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def host_cpu_flags() -> set[str]:
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return set()
    for line in cpuinfo.read_text(errors="replace").splitlines():
        if line.lower().startswith("flags"):
            return set(line.split(":", 1)[-1].split())
    return set()


def xof_p_oracle(seed: bytes, nbytes: int) -> bytes:
    """Specification §1.8.1 Eq. (1.4): SHAKE128(s || le64(floor(n/168)))[n mod 168]."""
    out = bytearray()
    block = 0
    while len(out) < nbytes:
        out += hashlib.shake_128(seed + block.to_bytes(8, "little")).digest(168)
        block += 1
    return bytes(out[:nbytes])


def mask_c_comments(text: str) -> str:
    """Blank C comments while preserving strings, characters, and newlines."""
    out = list(text)
    state = "code"
    i = 0
    while i < len(text):
        pair = text[i:i + 2]
        ch = text[i]
        if state == "code":
            if pair == "/*":
                out[i] = out[i + 1] = " "
                state = "block"
                i += 2
                continue
            if pair == "//":
                out[i] = out[i + 1] = " "
                state = "line"
                i += 2
                continue
            if ch == '"':
                state = "string"
            elif ch == "'":
                state = "char"
        elif state == "block":
            if pair == "*/":
                out[i] = out[i + 1] = " "
                state = "code"
                i += 2
                continue
            if ch != "\n":
                out[i] = " "
        elif state == "line":
            if ch == "\n":
                state = "code"
            else:
                out[i] = " "
        elif state in {"string", "char"}:
            if ch == "\\":
                i += 2
                continue
            if (state == "string" and ch == '"') or (state == "char" and ch == "'"):
                state = "code"
        i += 1
    if state == "block":
        raise RuntimeError("unterminated C block comment in caller audit")
    return "".join(out)


def matching_c_paren(text: str, open_index: int) -> int:
    depth = 0
    state = "code"
    i = open_index
    while i < len(text):
        ch = text[i]
        if state == "code":
            if ch == '"':
                state = "string"
            elif ch == "'":
                state = "char"
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return i
        else:
            if ch == "\\":
                i += 2
                continue
            if (state == "string" and ch == '"') or (state == "char" and ch == "'"):
                state = "code"
        i += 1
    raise RuntimeError("unparsed unbalanced C call in caller audit")


def split_c_arguments(text: str) -> list[str]:
    args: list[str] = []
    start = 0
    stack: list[str] = []
    state = "code"
    pairs = {")": "(", "]": "[", "}": "{"}
    i = 0
    while i < len(text):
        ch = text[i]
        if state == "code":
            if ch == '"':
                state = "string"
            elif ch == "'":
                state = "char"
            elif ch in "([{":
                stack.append(ch)
            elif ch in ")]}":
                if not stack or stack.pop() != pairs[ch]:
                    raise RuntimeError("unbalanced C argument expression")
            elif ch == "," and not stack:
                args.append(text[start:i].strip())
                start = i + 1
        else:
            if ch == "\\":
                i += 2
                continue
            if (state == "string" and ch == '"') or (state == "char" and ch == "'"):
                state = "code"
        i += 1
    if stack or state != "code":
        raise RuntimeError("unterminated C argument expression")
    args.append(text[start:].strip())
    return args


def pin_and_audit_callers() -> dict:
    opt_dirs = sorted(d for d in OPT_TREE.iterdir() if d.is_dir() and d.name.startswith("SNOVA_"))
    ref_dirs = sorted(d for d in REF_TREE.iterdir() if d.is_dir() and d.name.startswith("SNOVA_"))
    if len(opt_dirs) != 18 or len(ref_dirs) != 18:
        raise RuntimeError(f"expected 18 Opt and 18 Ref dirs, got {len(opt_dirs)} and {len(ref_dirs)}")

    opt_shake, opt_aes = [], []
    for d in opt_dirs:
        if sha256_file(d / "symmetric.c") != PINNED_SHA256["opt_generic/symmetric.c"]:
            raise RuntimeError(f"symmetric.c hash mismatch in Opt/{d.name}")
        params = (d / "snova_params.h").read_text(encoding="utf-8")
        has_aes = "#define AESCTR" in params
        if d.name.endswith("_AES"):
            if not has_aes:
                raise RuntimeError(f"expected #define AESCTR in Opt/{d.name}/snova_params.h")
            opt_aes.append(d.name)
        else:
            if has_aes:
                raise RuntimeError(f"unexpected AESCTR in Opt/{d.name}/snova_params.h")
            opt_shake.append(d.name)
    require((len(opt_shake) == 9 and len(opt_aes) == 9), 'len(opt_shake) == 9 and len(opt_aes) == 9')

    ref_shake, ref_aes = [], []
    for d in ref_dirs:
        if sha256_file(d / "symmetric_ref.c") != PINNED_SHA256["ref_generic/symmetric_ref.c"]:
            raise RuntimeError(f"symmetric_ref.c hash mismatch in Ref/{d.name}")
        params = (d / "snova_params.h").read_text(encoding="utf-8")
        has_aes = "#define AESCTR" in params
        if d.name.endswith("_AES"):
            if not has_aes:
                raise RuntimeError(f"expected #define AESCTR in Ref/{d.name}/snova_params.h")
            ref_aes.append(d.name)
        else:
            if has_aes:
                raise RuntimeError(f"unexpected AESCTR in Ref/{d.name}/snova_params.h")
            ref_shake.append(d.name)
    require((len(ref_shake) == 9 and len(ref_aes) == 9), 'len(ref_shake) == 9 and len(ref_aes) == 9')

    if sha256_file(GENERIC_DIR / "symmetric.c") != PINNED_SHA256["opt_generic/symmetric.c"]:
        raise RuntimeError("generic/symmetric.c hash mismatch")
    if sha256_file(GENERIC_DIR / "symmetric_ref.c") != PINNED_SHA256["ref_generic/symmetric_ref.c"]:
        raise RuntimeError("generic/symmetric_ref.c hash mismatch")

    avx_gfni_count = 0
    for tree in ("AVX2", "GFNI"):
        dirs = sorted(d for d in (ADD_IMPL / tree).iterdir() if d.is_dir() and d.name.startswith("SNOVA_"))
        if len(dirs) != 18:
            raise RuntimeError(f"expected 18 dirs in {tree}, got {len(dirs)}")
        for d in dirs:
            avx_gfni_count += 1
            for key, rel in (
                ("avx_gfni/snova_shake_opt.c", "src/third_party/shake_xkcp/snova_shake_opt.c"),
                ("avx_gfni/snova_shake_ref.c", "src/third_party/shake_xkcp/snova_shake_ref.c"),
                ("avx_gfni/snova_shake.h", "src/third_party/shake_xkcp/snova_shake.h"),
                ("avx_gfni/snova_rect.h", "src/snova_core/snova_rect.h"),
                ("avx_gfni/pgen.h", "src/snova_core/pgen.h"),
            ):
                if sha256_file(d / rel) != PINNED_SHA256[key]:
                    raise RuntimeError(f"hash mismatch in {tree}/{d.name}/{rel}")
    require((avx_gfni_count == 36), 'avx_gfni_count == 36')

    # Audit every shipped caller across Reference, Optimized, generic, AVX2, and GFNI.
    # Parse complete files with balanced parentheses/arguments; reject rather than
    # skip any call whose argument list cannot be parsed.
    call_pat = re.compile(
        r"\b(snova_pk_expand|snova_pk_expander|snova_pk_expander_init|"
        r"snova_shake_opt|snova_shake_ref|snova_shake_stream_init)\s*\("
    )
    seed_len_defs = set()
    xof_call_sites = set()
    for p in sorted(ROUND3.rglob("*.[ch]")):
        rel = p.relative_to(ROUND3)
        txt = p.read_text(errors="replace")
        for m in re.finditer(r"#define\s+SEED_LENGTH_PUBLIC\s+(\d+)", txt):
            seed_len_defs.add(int(m.group(1)))
        if p.name in {"symmetric.c", "symmetric_ref.c", "symmetric.h", "snova_shake.h", "snova_shake_opt.c", "snova_shake_ref.c"}:
            continue
        masked = mask_c_comments(txt)
        for m in call_pat.finditer(masked):
            fn = m.group(1)
            open_index = m.end() - 1
            close_index = matching_c_paren(masked, open_index)
            following = close_index + 1
            while following < len(masked) and masked[following].isspace():
                following += 1
            if following < len(masked) and masked[following] == "{":
                continue  # function definition, not a call
            raw_args = masked[open_index + 1:close_index]
            args_list = split_c_arguments(raw_args)
            args_str = " ".join(raw_args.split())
            # Note: AVX2/GFNI `int snova_pk_expand(uint8_t *pkx, const uint8_t *pk)` is a 2-arg public-key unpacker, not the 4-arg XOF.
            if fn == "snova_pk_expand" and len(args_list) == 2:
                continue
            norm_rel = re.sub(r"/(SNOVA_[A-Z0-9_]+)/", "/SNOVA_*/", str(rel))
            xof_call_sites.add((norm_rel, fn, args_str))
            if fn in {"snova_pk_expander", "snova_pk_expander_init"}:
                raise RuntimeError(f"unexpected external incremental expander call in {rel}: {fn}({args_str})")
            if fn == "snova_pk_expand":
                if len(args_list) != 4 or args_list[3] != "SEED_LENGTH_PUBLIC":
                    raise RuntimeError(f"non-16-byte snova_pk_expand call in {rel}: {args_str}")
            elif fn in {"snova_shake_opt", "snova_shake_ref"}:
                if len(args_list) != 4 or args_list[1] != "16":
                    raise RuntimeError(f"non-16-byte {fn} call in {rel}: {args_str}")
            elif fn == "snova_shake_stream_init":
                if len(args_list) != 3 or args_list[2] != "16":
                    raise RuntimeError(f"non-16-byte snova_shake_stream_init call in {rel}: {args_str}")

    if seed_len_defs != {16}:
        raise RuntimeError(f"expected SEED_LENGTH_PUBLIC == 16 everywhere, got {seed_len_defs}")
    if not any(fn == "snova_shake_opt" for _r, fn, _a in xof_call_sites):
        raise RuntimeError("expected snova_shake_opt caller in snova_rect.h")
    if not any(fn == "snova_shake_stream_init" for _r, fn, _a in xof_call_sites):
        raise RuntimeError("expected snova_shake_stream_init caller in pgen.h")

    return {
        "optimized_shake_dirs": len(opt_shake),
        "optimized_aes_dirs": len(opt_aes),
        "reference_shake_dirs": len(ref_shake),
        "reference_aes_dirs": len(ref_aes),
        "generic_dirs": 1,
        "avx2_gfni_dirs": avx_gfni_count,
        "total_c_dirs": len(opt_dirs) + len(ref_dirs) + 1 + avx_gfni_count,
        "pinned_sha256": PINNED_SHA256,
        "verified_xof_call_sites": sorted(f"{r}: {fn}({a})" for r, fn, a in xof_call_sites),
    }


def make_simulated_x8_tree(src_opt: Path, dst: Path) -> None:
    """Create a temp copy enabling keccak_avx512.h's built-in SIMULATE_AVX512 on AVX2 hosts."""
    shutil.copytree(src_opt, dst)
    k512 = dst / "keccak_avx512.h"
    txt = k512.read_text(encoding="utf-8")
    # Place SIMULATE_AVX512 renamed types before `typedef __m512i V512;` so GCC's
    # <immintrin.h> __m512i typedef does not collide when -mno-avx512f is used.
    header_shim = (
        "#define __m512i snova_sim_m512i\n"
        "#define _mm512_and_si512 snova_sim_and\n"
        "#define _mm512_xor_si512 snova_sim_xor\n"
        "#define _mm512_ternarylogic_epi64 snova_sim_tern\n"
        "#define _mm512_rol_epi64 snova_sim_rol\n"
        "#define _mm512_srli_epi64 snova_sim_srli\n"
        "#define _mm512_broadcast_f64x4 snova_sim_bcast\n"
        "#define _mm512_set_epi64 snova_sim_set64\n"
        "#define _mm512_set1_epi64(a) snova_sim_set64((a),(a),(a),(a),(a),(a),(a),(a))\n"
        "#define _mm512_i32gather_epi64 snova_sim_gather\n"
        "#define _mm512_i32scatter_epi64 snova_sim_scatter\n"
        "#define _mm512_permutex2var_epi64 snova_sim_perm2\n"
        "#define _mm512_maskz_loadu_epi64 snova_sim_maskz_loadu\n"
        "#define _mm512_storeu_si512 snova_sim_storeu\n"
        "#define _mm512_loadu_si512 snova_sim_loadu\n"
        "#define _mm512_mask_storeu_epi64 snova_sim_mask_storeu\n"
        "#define _mm512_setzero_si512 snova_sim_setzero\n"
        "#define _mm512_extracti64x4_epi64 snova_sim_extract\n"
        "typedef struct snova_sim_m512i_s { uint64_t x[8]; } snova_sim_m512i;\n"
        "#define SIMULATE_AVX512 1\n"
    )
    anchor = "typedef __m512i V512;"
    sim_typedef = "typedef struct {\n\tuint64_t x[8];\n} __m512i;"
    unused_k12 = "#define LOAD(p) _mm512_loadu_si512(p)"
    require((txt.count(anchor) == 1 and txt.count(sim_typedef) == 1 and txt.count(unused_k12) == 1), 'txt.count(anchor) == 1 and txt.count(sim_typedef) == 1 and txt.count(unused_k12) == 1')
    txt = (
        txt
        .replace(anchor, header_shim + anchor, 1)
        .replace(sim_typedef, "/* typedef hoisted above V512 */", 1)
        .replace(unused_k12, "#if 0 /* unused XKCP K12/Kravatte dead functions */\n" + unused_k12, 1)
        + "\n#endif\n"
    )
    k512.write_text(txt, encoding="utf-8")

    sym = dst / "symmetric.c"
    stxt = sym.read_text(encoding="utf-8")
    stxt = "#include <immintrin.h>\n#define __AVX512F__ 1\n" + stxt
    sym.write_text(stxt, encoding="utf-8")


def patch_repaired_symmetric_c(path: Path) -> None:
    txt = path.read_text(encoding="utf-8")
    old_pad = "\t\tprepared_state8[idx * 8 + (input_bytes + 8) * PARALLELISM] ^= 0x1F;"
    old_rem = "\t\tif (instance->bytes_left > (int64_t)num_bytes) {"
    old_ctr = (
        "#if PARALLELISM == 1\n"
        "\t\t\tuint8_t *states8 = (uint8_t*)buffer;\n"
        "\t\t\tfor (int iend = 0; iend < 8; iend++) {\n"
        "\t\t\t\tuint8_t block_i = (instance->block >> (8 * iend)) & 0xff;\n"
        "\t\t\t\tstates8[instance->input_bytes * PARALLELISM + idx * 8 + iend] ^= block_i;\n"
        "\t\t\t}\n"
        "#else\n"
        "\t\t\tbuffer[instance->input_bytes * PARALLELISM / 8 + idx] ^= instance->block;\n"
        "#endif"
    )
    for needle in (old_pad, old_rem, old_ctr):
        if txt.count(needle) != 1:
            raise RuntimeError(f"missing repair anchor in symmetric.c: {needle!r}")
    new_pad = (
        "\t\tsize_t pad_b = input_bytes + 8;\n"
        "\t\tprepared_state8[((pad_b / 8) * PARALLELISM + (size_t)idx) * 8 + (pad_b % 8)] ^= 0x1F;"
    )
    new_rem = "\t\tif (instance->bytes_left >= (int64_t)num_bytes) {"
    new_ctr = (
        "\t\t\tuint8_t *states8 = (uint8_t*)buffer;\n"
        "\t\t\tfor (size_t iend = 0; iend < 8; iend++) {\n"
        "\t\t\t\tsize_t cb = (size_t)instance->input_bytes + iend;\n"
        "\t\t\t\tuint8_t block_i = (uint8_t)((instance->block >> (8 * iend)) & 0xff);\n"
        "\t\t\t\tstates8[((cb / 8) * PARALLELISM + (size_t)idx) * 8 + (cb % 8)] ^= block_i;\n"
        "\t\t\t}"
    )
    path.write_text(
        txt.replace(old_pad, new_pad, 1).replace(old_rem, new_rem, 1).replace(old_ctr, new_ctr, 1),
        encoding="utf-8",
    )


def patch_repaired_shake_opt_c(path: Path) -> None:
    txt = path.read_text(encoding="utf-8")
    old_pad1 = "        prepared_state[idx * 8 + (sponge->byteIOIndex + 8) * PARALLELISM] ^= keccak_instance->delimitedSuffix;"
    old_pad2 = "        prepared_state[idx * 8 + (sponge->byteIOIndex + 8) * PARALLELISM] ^= keccak_instance.delimitedSuffix;"
    old_ctr1 = "            states64[byteIOIndex * PARALLELISM / 8 + idx] ^= block;"
    old_ctr2 = "        states64[ctx->byteIOIndex * PARALLELISM / 8 + idx] ^= ctx->block;"
    for needle in (old_pad1, old_pad2, old_ctr1, old_ctr2):
        if txt.count(needle) != 1:
            raise RuntimeError(f"missing repair anchor in snova_shake_opt.c: {needle!r}")
    txt = (
        txt
        .replace(
            old_pad1,
            "        size_t pad_b = (size_t)sponge->byteIOIndex + 8u;\n"
            "        prepared_state[((pad_b / 8u) * PARALLELISM + (size_t)idx) * 8u + (pad_b % 8u)] ^= keccak_instance->delimitedSuffix;",
            1,
        )
        .replace(
            old_pad2,
            "        size_t pad_b = (size_t)sponge->byteIOIndex + 8u;\n"
            "        prepared_state[((pad_b / 8u) * PARALLELISM + (size_t)idx) * 8u + (pad_b % 8u)] ^= keccak_instance.delimitedSuffix;",
            1,
        )
        .replace(
            old_ctr1,
            "            for (size_t iend = 0; iend < 8u; iend++) {\n"
            "                size_t cb = (size_t)byteIOIndex + iend;\n"
            "                states[((cb / 8u) * PARALLELISM + (size_t)idx) * 8u + (cb % 8u)] ^= (uint8_t)((block >> (8u * iend)) & 0xffu);\n"
            "            }",
            1,
        )
        .replace(
            old_ctr2,
            "        for (size_t iend = 0; iend < 8u; iend++) {\n"
            "            size_t cb = (size_t)ctx->byteIOIndex + iend;\n"
            "            states[((cb / 8u) * PARALLELISM + (size_t)idx) * 8u + (cb % 8u)] ^= (uint8_t)((ctx->block >> (8u * iend)) & 0xffu);\n"
            "        }",
            1,
        )
    )
    path.write_text(txt, encoding="utf-8")


def eval_sweep_and_16b(
    cmd_prefix: list[str],
    oracle_sweep_hex: list[str],
    oracle_16_4032_hex: str,
    corrupt_first_c_output: bool = False,
) -> dict:
    r_sw = subprocess.run([*cmd_prefix, "sweep"], capture_output=True, text=True, check=True)
    lines = r_sw.stdout.strip().splitlines()
    if len(lines) != 153:
        raise RuntimeError(f"expected 153 sweep lines from {cmd_prefix}, got {len(lines)}")
    if corrupt_first_c_output:
        # Positive control for the actual C-output comparator, not merely the
        # Python oracle: flip one hexadecimal nibble in captured C output.
        lines[0] = ("0" if lines[0][0] != "0" else "1") + lines[0][1:]
    bad_lengths = [il for il in range(153) if lines[il] != oracle_sweep_hex[il]]
    mult8_bad = [il for il in bad_lengths if il % 8 == 0]
    non_mult8_bad = [il for il in bad_lengths if il % 8 != 0]

    r_16 = subprocess.run([*cmd_prefix, "inlen16"], capture_output=True, text=True, check=True)
    bad_prefix_str, full_hex = r_16.stdout.strip().split()
    bad_prefix = int(bad_prefix_str)
    full_4032_ok = full_hex == oracle_16_4032_hex
    return {
        "mismatches_total": len(bad_lengths),
        "mismatches_mult8": len(mult8_bad),
        "mismatches_non_mult8": len(non_mult8_bad),
        "mismatch_residues_mod8": sorted({x % 8 for x in bad_lengths}),
        "inlen16_4032_oracle_match": full_4032_ok,
        "inlen16_prefix_0_to_4032_mismatches": bad_prefix,
        "_raw_lines": lines,
    }


def eval_chunked(exe: Path, p_lanes: int, oracle_16_2688: bytes) -> dict:
    r1 = subprocess.run([str(exe), "chunk1"], capture_output=True, text=True, check=True)
    got1 = bytes.fromhex(r1.stdout.strip())
    ref1 = oracle_16_2688[:CHUNK_1B_LEN]
    first1 = next((i for i in range(CHUNK_1B_LEN) if got1[i] != ref1[i]), None)

    rh = subprocess.run([str(exe), "chunk_exact_half"], capture_output=True, text=True, check=True)
    goth = bytes.fromhex(rh.stdout.strip())
    refh = oracle_16_2688[: 2 * p_lanes * 168]
    firsth = next((i for i in range(len(refh)) if goth[i] != refh[i]), None)

    return {
        "chunk_1byte_first_mismatch": first1,
        "chunk_1byte_tail6_got": got1[-6:].hex(),
        "chunk_1byte_tail6_want": ref1[-6:].hex(),
        "chunk_half_batch_first_mismatch": firsth,
    }


def strip_raw(d: dict) -> dict:
    return {k: v for k, v in d.items() if not k.startswith("_")}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(f"SNOVA-25 gate failed: {message}")


def main() -> int:
    t0 = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    gcc = shutil.which("gcc") or shutil.which("cc")
    flags = host_cpu_flags()
    if gcc is None or "avx2" not in flags:
        print("SKIP SNOVA-25: gcc or x86-64 AVX2 unavailable")
        return 77
    has_avx512 = "avx512f" in flags

    pin_info = pin_and_audit_callers()

    oracle_sweep_hex = [xof_p_oracle(SEED_200[:il], SWEEP_OUTLEN).hex() for il in range(153)]
    oracle_16_4032 = xof_p_oracle(SEED_200[:16], MAX_16B_OUTLEN)
    oracle_16_4032_hex = oracle_16_4032.hex()
    opt_src = OPT_TREE / "SNOVA_I_K"
    ref_src = REF_TREE / "SNOVA_I_K"
    xkcp_src = ADD_IMPL / "AVX2/SNOVA_I_K/src/third_party/shake_xkcp"

    report: dict[str, dict] = {
        "part_A_optimized_and_reference": {},
        "part_B_avx2_gfni_xkcp": {},
        "repaired_controls": {},
    }

    with tempfile.TemporaryDirectory(prefix="snova-25-") as tmp:
        td = Path(tmp)
        opt_drv = td / "opt_driver.c"
        opt_drv.write_text(OPT_DRIVER_C, encoding="utf-8")
        xkcp_drv = td / "xkcp_driver.c"
        xkcp_drv.write_text(XKCP_DRIVER_C, encoding="utf-8")

        # Compile all test executables in parallel (-O2 for fast turnaround).
        rep_opt_dir = td / "rep_opt"
        shutil.copytree(opt_src, rep_opt_dir)
        patch_repaired_symmetric_c(rep_opt_dir / "symmetric.c")

        sim_x8_dir = td / "sim_x8"
        make_simulated_x8_tree(opt_src, sim_x8_dir)

        rep_sim_x8_dir = td / "rep_sim_x8"
        make_simulated_x8_tree(opt_src, rep_sim_x8_dir)
        patch_repaired_symmetric_c(rep_sim_x8_dir / "symmetric.c")

        rep_xkcp_dir = td / "rep_xkcp"
        shutil.copytree(xkcp_src, rep_xkcp_dir)
        patch_repaired_shake_opt_c(rep_xkcp_dir / "snova_shake_opt.c")

        opt_variants: list[tuple[str, Path, list[str], int]] = [
            ("opt_x1", opt_src, ["-mno-avx", "-mno-avx2", "-mno-avx512f"], 1),
            ("opt_x4_avx2", opt_src, ["-mavx2", "-mno-avx512f"], 4),
            ("opt_x8_simulated_avx512", sim_x8_dir, ["-mavx2", "-mno-avx512f", "-Wno-incompatible-pointer-types"], 8),
        ]
        if has_avx512:
            opt_variants.append(("opt_x8_native_avx512", opt_src, ["-mavx512f"], 8))

        rep_opt_variants: list[tuple[str, Path, list[str], int]] = [
            ("repaired_opt_x1", rep_opt_dir, ["-mno-avx", "-mno-avx2", "-mno-avx512f"], 1),
            ("repaired_opt_x4_avx2", rep_opt_dir, ["-mavx2", "-mno-avx512f"], 4),
            ("repaired_opt_x8_simulated_avx512", rep_sim_x8_dir, ["-mavx2", "-mno-avx512f", "-Wno-incompatible-pointer-types"], 8),
        ]

        exe_ref = td / "ref_sym"
        exe_xkcp = td / "xkcp_x4"
        exe_xkcp_p1 = td / "xkcp_forced_p1"
        exe_rep_xkcp = td / "rep_xkcp_x4"

        xkcp_common = [
            str(xkcp_src / "KeccakHash.c"),
            str(xkcp_src / "KeccakSponge.c"),
            str(xkcp_src / "KeccakP-1600-opt64.c"),
            str(xkcp_src / "KeccakP-1600-times4-SIMD256.c"),
        ]

        compile_cmds: list[list[str]] = [
            [
                gcc, "-std=c11", "-O2", "-DIS_REF_BUILD=1",
                f"-I{ref_src}", str(ref_src / "symmetric_ref.c"), str(opt_drv),
                "-o", str(exe_ref),
            ],
            [
                gcc, "-std=c11", "-O2", "-mavx2", "-mno-avx512f", "-DSNOVA_SIGN_STREAM=1",
                f"-I{xkcp_src}", str(xkcp_drv),
                str(xkcp_src / "snova_shake_opt.c"),
                str(xkcp_src / "snova_shake_ref.c"),
                *xkcp_common,
                "-o", str(exe_xkcp),
            ],
            [
                gcc, "-std=c11", "-O2", "-DPARALLELISM=1", "-DSNOVA_SIGN_STREAM=1",
                f"-I{xkcp_src}", str(xkcp_drv),
                str(xkcp_src / "snova_shake_opt.c"),
                str(xkcp_src / "snova_shake_ref.c"),
                str(xkcp_src / "KeccakHash.c"),
                str(xkcp_src / "KeccakSponge.c"),
                str(xkcp_src / "KeccakP-1600-opt64.c"),
                "-o", str(exe_xkcp_p1),
            ],
            [
                gcc, "-std=c11", "-O2", "-mavx2", "-mno-avx512f", "-DSNOVA_SIGN_STREAM=1",
                f"-I{rep_xkcp_dir}", str(xkcp_drv),
                str(rep_xkcp_dir / "snova_shake_opt.c"),
                str(rep_xkcp_dir / "snova_shake_ref.c"),
                *xkcp_common,
                "-o", str(exe_rep_xkcp),
            ],
        ]
        for tag, sdir, cflags, planes in (*opt_variants, *rep_opt_variants):
            compile_cmds.append(
                [
                    gcc, "-std=c11", "-O2", *cflags, f"-DEXPECTED_P={planes}",
                    f"-I{sdir}", str(sdir / "symmetric.c"), str(opt_drv),
                    "-o", str(td / tag),
                ]
            )

        def compile_checked(cmd: list[str]) -> None:
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode:
                raise RuntimeError(f"compile failed: {' '.join(cmd)}\n{result.stderr}")

        with ThreadPoolExecutor(max_workers=min(8, len(compile_cmds))) as pool:
            list(pool.map(compile_checked, compile_cmds))

        # --- Part A: Reference symmetric_ref.c and Optimized symmetric.c ---
        res_ref = eval_sweep_and_16b([str(exe_ref)], oracle_sweep_hex, oracle_16_4032_hex)
        require((res_ref["mismatches_total"] == 0), 'res_ref["mismatches_total"] == 0')
        require((res_ref["inlen16_4032_oracle_match"] and res_ref["inlen16_prefix_0_to_4032_mismatches"] == 0), 'res_ref["inlen16_4032_oracle_match"] and res_ref["inlen16_prefix_0_to_4032_mismatches"] == 0')
        report["part_A_optimized_and_reference"]["reference_symmetric_ref"] = strip_raw(res_ref)

        raw_opt_sweeps: dict[str, list[str]] = {}
        for tag, _sdir, _cflags, planes in opt_variants:
            exe = td / tag
            sw = eval_sweep_and_16b([str(exe)], oracle_sweep_hex, oracle_16_4032_hex)
            ch = eval_chunked(exe, planes, oracle_16_4032[:2688])
            raw_opt_sweeps[tag] = sw["_raw_lines"]

            require((sw["inlen16_4032_oracle_match"] and sw["inlen16_prefix_0_to_4032_mismatches"] == 0), 'sw["inlen16_4032_oracle_match"] and sw["inlen16_prefix_0_to_4032_mismatches"] == 0')
            if planes == 1:
                require((sw["mismatches_total"] == 0), 'sw["mismatches_total"] == 0')
            else:
                require((sw["mismatches_total"] == 133), 'sw["mismatches_total"] == 133')
                require((sw["mismatches_mult8"] == 0 and sw["mismatches_non_mult8"] == 133), 'sw["mismatches_mult8"] == 0 and sw["mismatches_non_mult8"] == 133')
                require((sw["mismatch_residues_mod8"] == [1, 2, 3, 4, 5, 6, 7]), 'sw["mismatch_residues_mod8"] == [1, 2, 3, 4, 5, 6, 7]')

            require((ch["chunk_1byte_first_mismatch"] == planes * 168), 'ch["chunk_1byte_first_mismatch"] == planes * 168')
            require((ch["chunk_half_batch_first_mismatch"] == planes * 168), 'ch["chunk_half_batch_first_mismatch"] == planes * 168')
            report["part_A_optimized_and_reference"][tag] = {**strip_raw(sw), **ch}

        if has_avx512:
            require((raw_opt_sweeps["opt_x8_simulated_avx512"] == raw_opt_sweeps["opt_x8_native_avx512"]), 'raw_opt_sweeps["opt_x8_simulated_avx512"] == raw_opt_sweeps["opt_x8_native_avx512"]')

        # --- Part B: AVX2/GFNI snova_shake_opt.c vs snova_shake_ref.c ---
        res_xref = eval_sweep_and_16b([str(exe_xkcp), "ref"], oracle_sweep_hex, oracle_16_4032_hex)
        comparator_control = eval_sweep_and_16b(
            [str(exe_xkcp), "ref"], oracle_sweep_hex, oracle_16_4032_hex,
            corrupt_first_c_output=True,
        )
        require(comparator_control["mismatches_total"] == 1, "C-output comparator positive control")
        require(comparator_control["mismatch_residues_mod8"] == [0], "C-output corruption location")
        res_xopt = eval_sweep_and_16b([str(exe_xkcp), "opt"], oracle_sweep_hex, oracle_16_4032_hex)
        res_xstr = eval_sweep_and_16b([str(exe_xkcp), "stream"], oracle_sweep_hex, oracle_16_4032_hex)

        require((res_xref["mismatches_total"] == 0), 'res_xref["mismatches_total"] == 0')
        require((res_xref["inlen16_4032_oracle_match"] and res_xref["inlen16_prefix_0_to_4032_mismatches"] == 0), 'res_xref["inlen16_4032_oracle_match"] and res_xref["inlen16_prefix_0_to_4032_mismatches"] == 0')
        for r in (res_xopt, res_xstr):
            require((r["mismatches_total"] == 133), 'r["mismatches_total"] == 133')
            require((r["mismatches_mult8"] == 0 and r["mismatches_non_mult8"] == 133), 'r["mismatches_mult8"] == 0 and r["mismatches_non_mult8"] == 133')
            require((r["mismatch_residues_mod8"] == [1, 2, 3, 4, 5, 6, 7]), 'r["mismatch_residues_mod8"] == [1, 2, 3, 4, 5, 6, 7]')
            require((r["inlen16_4032_oracle_match"] and r["inlen16_prefix_0_to_4032_mismatches"] == 0), 'r["inlen16_4032_oracle_match"] and r["inlen16_prefix_0_to_4032_mismatches"] == 0')
        require((res_xopt["_raw_lines"] == res_xstr["_raw_lines"]), 'res_xopt["_raw_lines"] == res_xstr["_raw_lines"]')

        res_xp1 = eval_sweep_and_16b([str(exe_xkcp_p1), "opt"], oracle_sweep_hex, oracle_16_4032_hex)
        require((res_xp1["mismatches_total"] == 133 and res_xp1["mismatches_mult8"] == 0), 'res_xp1["mismatches_total"] == 133 and res_xp1["mismatches_mult8"] == 0')
        tail_results = {}
        for label, exe in (("x4", exe_xkcp), ("forced_x1", exe_xkcp_p1)):
            tail = subprocess.run(
                [str(exe), "opt", "tail"], capture_output=True, text=True, check=True,
            )
            tail_fields = dict(
                token.split("=", 1) for token in tail.stdout.strip().split()
            )
            tail_result = {key: int(value) for key, value in tail_fields.items()}
            require(tail_result == {
                "tail_untouched": 56,
                "tail_expected": 56,
                "prefix_bad": 0,
                "guard_bad": 0,
            }, f"original {label} output-tail canary witness: {tail_result}")
            tail_results[label] = tail_result

        report["part_B_avx2_gfni_xkcp"] = {
            "snova_shake_ref": strip_raw(res_xref),
            "snova_shake_opt_x4": strip_raw(res_xopt),
            "snova_shake_stream_x4": strip_raw(res_xstr),
            "snova_shake_opt_forced_x1": strip_raw(res_xp1),
            "original_output_tail_canaries_0_to_64": tail_results,
            "c_output_comparator_positive_control": strip_raw(comparator_control),
        }

        # --- Repaired controls ---
        for tag, _sdir, _cflags, planes in rep_opt_variants:
            exe = td / tag
            sw = eval_sweep_and_16b([str(exe)], oracle_sweep_hex, oracle_16_4032_hex)
            ch = eval_chunked(exe, planes, oracle_16_4032[:2688])
            require((sw["mismatches_total"] == 0), 'sw["mismatches_total"] == 0')
            require((sw["inlen16_4032_oracle_match"] and sw["inlen16_prefix_0_to_4032_mismatches"] == 0), 'sw["inlen16_4032_oracle_match"] and sw["inlen16_prefix_0_to_4032_mismatches"] == 0')
            require((ch["chunk_1byte_first_mismatch"] is None), 'ch["chunk_1byte_first_mismatch"] is None')
            require((ch["chunk_half_batch_first_mismatch"] is None), 'ch["chunk_half_batch_first_mismatch"] is None')
            report["repaired_controls"][tag] = {**strip_raw(sw), **ch}

        for sub in ("opt", "stream"):
            sw = eval_sweep_and_16b([str(exe_rep_xkcp), sub], oracle_sweep_hex, oracle_16_4032_hex)
            require((sw["mismatches_total"] == 0), 'sw["mismatches_total"] == 0')
            require((sw["inlen16_4032_oracle_match"] and sw["inlen16_prefix_0_to_4032_mismatches"] == 0), 'sw["inlen16_4032_oracle_match"] and sw["inlen16_prefix_0_to_4032_mismatches"] == 0')
            report["repaired_controls"][f"repaired_snova_shake_{sub}_x4"] = strip_raw(sw)

    elapsed = round(time.monotonic() - t0, 3)
    skips = [] if has_avx512 else ["native AVX-512 x8 unavailable; x8 evidence is simulated only"]
    payload = {
        "format": "SNOVA-25-vectorized-shake-pk-expander-v1",
        "status": "PASS_WITH_SKIP" if skips else "PASS",
        "elapsed_seconds": elapsed,
        "native_avx512_tested": has_avx512,
        "skips": skips,
        "source_and_caller_audit": pin_info,
        "results": report,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    avx512_note = " + native x8" if has_avx512 else " (simulated x8 only; native SKIP)"
    print(
        f"{payload['status']} SNOVA-25: 73 C dirs pinned & parsed callers use 16 B "
        f"(one-shot/full-batch stream); Optimized x4/sim-x8{avx512_note} and AVX2 "
        f"snova_shake_opt/stream (GFNI source-pinned) gave 133/153 non-multiple-of-8 seed-length mismatches "
        f"(padded-output loops, not 4033 exact lengths), chunked bytes_left failed at "
        f"168/672/1344, original x1/x4 left 56/56 unaligned output tails untouched, and "
        f"seed/incremental repaired controls gave 0 mismatches ({elapsed:.2f}s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
