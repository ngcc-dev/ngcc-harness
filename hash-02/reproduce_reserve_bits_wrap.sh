#!/bin/sh
# hash-02-9: AXIS axis_reserve_message_bits() 64-bit integer wraparound
# (for non-byte-aligned lengths in [2^64-7, 2^64-1]) and ILP32 (size_t)
# truncation (at 2^35+1 bits) cause zero-size allocation, immediate heap
# buffer overflow in axis_set_stored_message_bit(), and double-free in
# axis_release_message().
#
# Live ASan checks across all six Reference and Optimized AXIS trees:
#   1. Public CryptHash() at UINT64_MAX and UINT64_MAX-6: malloc(0) + immediate
#      heap-buffer-overflow in axis_set_stored_message_bit().
#   2. Pre-wrap control CryptHash() at UINT64_MAX-8 (non-byte-aligned): clean
#      allocation failure with no memory error.
#   3. Normal non-byte-aligned control (21 bits of "abc"): clean rc=0.
#   4. Streaming axis_core_update_bits(1) + axis_core_update_bits(UINT64_MAX-1)
#      + axis_core_final(): realloc(p, 0) frees without clearing metadata and
#      axis_release_message() triggers double-free.
#   5. Patched Reference AXIS-512 control (overflow + SIZE_MAX guards): all
#      triggers and controls pass cleanly with 0 ASan errors and matching "abc"
#      digest.
#   6. Exact arithmetic check of the ILP32 (size_t) truncation formulas
#      (source/arithmetic verification only; does not execute 32-bit binaries).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "${NGCC_ROOT:-$ROOT}"

ID=hash-02-9
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: C compiler '$CC' not found"; exit 77; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

printf 'int main(void){return 0;}\n' > "$tmp/asan_probe.c"
if ! "$CC" -fsanitize=address -o "$tmp/asan_probe" "$tmp/asan_probe.c" 2>/dev/null || ! "$tmp/asan_probe"; then
    echo "SKIP $ID: AddressSanitizer unavailable for $CC"
    exit 77
fi

export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:abort_on_error=0

cat <<'EOF' > "$tmp/driver.c"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "CryptHash_AlgorithmInstance.h"
#include "axis_core.h"

static void print_hex(const uint8_t *buf, size_t n) {
    size_t i;
    for (i = 0; i < n; ++i) {
        printf("%02x", buf[i]);
    }
}

static int check_ilp32_arithmetic(void) {
    /* Single-shot CryptHash/axis_core_hash_bits at (2^35 + 1) bits */
    uint64_t req1 = (1ULL << 35) + 1ULL;
    uint64_t cap1 = 1024ULL;
    while (cap1 < req1) {
        cap1 *= 2ULL;
    }
    uint64_t bytes1 = (cap1 + 7ULL) >> 3;
    uint32_t ilp32_alloc1 = (uint32_t)bytes1;

    /* Streaming update_bits(8) followed by update_bits(2^35) */
    uint64_t cur2 = 8ULL;
    uint64_t cur_bytes2 = (cur2 + 7ULL) >> 3;
    uint64_t req2 = cur2 + (1ULL << 35);
    uint64_t cap2 = cur2;
    while (cap2 < req2) {
        cap2 *= 2ULL;
    }
    uint64_t bytes2 = (cap2 + 7ULL) >> 3;
    uint32_t ilp32_alloc2 = (uint32_t)bytes2;
    uint32_t ilp32_memset2 = (uint32_t)(bytes2 - cur_bytes2);

    if (cap1 != (1ULL << 36) || bytes1 != (1ULL << 33) || ilp32_alloc1 != 0U) {
        fprintf(stderr, "ILP32 single-shot arithmetic mismatch\n");
        return 1;
    }
    if (cap2 != (1ULL << 36) || bytes2 != (1ULL << 33) ||
        ilp32_alloc2 != 0U || ilp32_memset2 != 0xFFFFFFFFU) {
        fprintf(stderr, "ILP32 streaming arithmetic mismatch\n");
        return 1;
    }
    printf("ilp32_arith=ok single_shot_bytes=0x%llx->0x%x stream_memset=0x%x\n",
           (unsigned long long)bytes1, ilp32_alloc1, ilp32_memset2);
    return 0;
}

int main(int argc, char **argv) {
    unsigned char msg[64];
    unsigned char digest[DIGEST_BIT_LENGTH / 8];
    const char *mode;
    int rc;

    if (argc < 2) {
        return 2;
    }
    mode = argv[1];
    memset(msg, 0, sizeof(msg));
    memcpy(msg, "abc", 3);
    memset(digest, 0xA5, sizeof(digest));

    if (strcmp(mode, "ilp32_arith") == 0) {
        return check_ilp32_arithmetic();
    }
    if (strcmp(mode, "pub_max") == 0) {
        rc = CryptHash(DIGEST_BIT_LENGTH, msg, UINT64_MAX, digest);
        printf("mode=pub_max rc=%d\n", rc);
        return rc != 0;
    }
    if (strcmp(mode, "pub_max6") == 0) {
        rc = CryptHash(DIGEST_BIT_LENGTH, msg, UINT64_MAX - 6ULL, digest);
        printf("mode=pub_max6 rc=%d\n", rc);
        return rc != 0;
    }
    if (strcmp(mode, "pub_ctrl") == 0) {
        size_t i;
        int all_zero = 1;
        rc = CryptHash(DIGEST_BIT_LENGTH, msg, UINT64_MAX - 8ULL, digest);
        for (i = 0; i < sizeof(digest); ++i) {
            if (digest[i] != 0) {
                all_zero = 0;
                break;
            }
        }
        printf("mode=pub_ctrl rc=%d all_zero=%d\n", rc, all_zero);
        return (rc != 0 || !all_zero) ? 1 : 0;
    }
    if (strcmp(mode, "pub_abc") == 0) {
        size_t i;
        int all_zero = 1;
        rc = CryptHash(DIGEST_BIT_LENGTH, msg, 21ULL, digest);
        for (i = 0; i < sizeof(digest); ++i) {
            if (digest[i] != 0) {
                all_zero = 0;
                break;
            }
        }
        printf("mode=pub_abc rc=%d nonzero=%d digest=", rc, !all_zero);
        print_hex(digest, 16);
        printf("\n");
        return (rc != 0 || all_zero) ? 1 : 0;
    }
    if (strcmp(mode, "stream_df") == 0) {
        axis_core_t ctx;
        axis_core_init(&ctx, AXIS_TEST_VARIANT);
        axis_core_update_bits(&ctx, msg, 1ULL);
        axis_core_update_bits(&ctx, msg, UINT64_MAX - 1ULL);
        axis_core_final(&ctx, digest);
        printf("mode=stream_df alloc_failed=%u\n", (unsigned)ctx.allocation_failed);
        return ctx.allocation_failed ? 0 : 1;
    }
    return 2;
}
EOF

fail() {
    echo "FAIL $ID: $1" >&2
    exit 1
}

BASE="hash-02/AXIS/Implementations"
checked=0
ref512_abc=""

for tree in Reference Optimized; do
    for bits in 512 768 1024; do
        dir="$BASE/${tree}_Implementation/AXIS-$bits"
        core="$dir/axis_core.c"
        case "$bits" in
            512) var="AXIS_VARIANT_512" ;;
            768) var="AXIS_VARIANT_768" ;;
            1024) var="AXIS_VARIANT_1024" ;;
        esac

        grep -Fq 'const uint64_t required_bytes = (required_bits + 7ULL) >> 3;' "$core" ||
            fail "$tree AXIS-$bits missing expected axis_reserve_message_bits() formula"
        grep -Fq 'new_message = (uint8_t*)realloc(ctx->message, (size_t)new_bytes);' "$core" ||
            fail "$tree AXIS-$bits missing expected realloc(ctx->message, (size_t)new_bytes)"
        grep -Fq 'new_message = (uint8_t*)malloc((size_t)new_bytes);' "$core" ||
            fail "$tree AXIS-$bits missing expected malloc((size_t)new_bytes)"
        grep -Fq 'const uint64_t end_bit = ctx->total_message_bits + msg_bit_len;' "$core" ||
            fail "$tree AXIS-$bits missing expected unchecked end_bit addition"

        bin="$tmp/${tree}_${bits}"
        "$CC" -std=c99 -O1 -g -w -fsanitize=address -fno-omit-frame-pointer \
            -DAXIS_TEST_VARIANT="$var" -I"$dir" \
            -o "$bin" "$tmp/driver.c" "$dir/CryptHash_AlgorithmInstance.c" "$core"

        # 1. Public CryptHash at UINT64_MAX: ASan heap-buffer-overflow
        rc=0
        "$bin" pub_max >"$tmp/o_max" 2>&1 || rc=$?
        [ "$rc" -ne 0 ] || fail "$tree AXIS-$bits pub_max unexpectedly exited 0"
        grep -q "ERROR: AddressSanitizer: heap-buffer-overflow" "$tmp/o_max" ||
            { cat "$tmp/o_max" >&2; fail "$tree AXIS-$bits pub_max missing ASan heap-buffer-overflow"; }
        grep -q "axis_set_stored_message_bit" "$tmp/o_max" ||
            { cat "$tmp/o_max" >&2; fail "$tree AXIS-$bits pub_max missing axis_set_stored_message_bit frame"; }

        # 2. Public CryptHash at UINT64_MAX - 6 (2^64 - 7): ASan heap-buffer-overflow
        rc=0
        "$bin" pub_max6 >"$tmp/o_max6" 2>&1 || rc=$?
        [ "$rc" -ne 0 ] || fail "$tree AXIS-$bits pub_max6 unexpectedly exited 0"
        grep -q "ERROR: AddressSanitizer: heap-buffer-overflow" "$tmp/o_max6" ||
            { cat "$tmp/o_max6" >&2; fail "$tree AXIS-$bits pub_max6 missing ASan heap-buffer-overflow"; }
        grep -q "axis_set_stored_message_bit" "$tmp/o_max6" ||
            { cat "$tmp/o_max6" >&2; fail "$tree AXIS-$bits pub_max6 missing axis_set_stored_message_bit frame"; }

        # 3. Pre-wrap non-byte-aligned control at UINT64_MAX - 8 (2^64 - 9): clean allocation failure
        "$bin" pub_ctrl >"$tmp/o_ctrl" 2>&1 ||
            { cat "$tmp/o_ctrl" >&2; fail "$tree AXIS-$bits pub_ctrl failed"; }
        grep -q "mode=pub_ctrl rc=0 all_zero=1" "$tmp/o_ctrl" ||
            { cat "$tmp/o_ctrl" >&2; fail "$tree AXIS-$bits pub_ctrl unexpected output"; }
        ! grep -q "ERROR: AddressSanitizer" "$tmp/o_ctrl" ||
            { cat "$tmp/o_ctrl" >&2; fail "$tree AXIS-$bits pub_ctrl reported ASan error"; }

        # 4. Normal 21-bit control: clean nonzero digest
        "$bin" pub_abc >"$tmp/o_abc" 2>&1 ||
            { cat "$tmp/o_abc" >&2; fail "$tree AXIS-$bits pub_abc failed"; }
        grep -q "mode=pub_abc rc=0 nonzero=1" "$tmp/o_abc" ||
            { cat "$tmp/o_abc" >&2; fail "$tree AXIS-$bits pub_abc unexpected output"; }
        ! grep -q "ERROR: AddressSanitizer" "$tmp/o_abc" ||
            { cat "$tmp/o_abc" >&2; fail "$tree AXIS-$bits pub_abc reported ASan error"; }
        if [ "$tree" = "Reference" ] && [ "$bits" = "512" ]; then
            ref512_abc=$(cat "$tmp/o_abc")
        fi

        # 5. Streaming double-free via realloc(p, 0) + axis_release_message()
        rc=0
        "$bin" stream_df >"$tmp/o_df" 2>&1 || rc=$?
        [ "$rc" -ne 0 ] || fail "$tree AXIS-$bits stream_df unexpectedly exited 0"
        grep -q "ERROR: AddressSanitizer: attempting double-free" "$tmp/o_df" ||
            { cat "$tmp/o_df" >&2; fail "$tree AXIS-$bits stream_df missing ASan double-free"; }
        grep -q "axis_release_message" "$tmp/o_df" ||
            { cat "$tmp/o_df" >&2; fail "$tree AXIS-$bits stream_df missing axis_release_message frame"; }

        echo "  $tree AXIS-$bits: pub_max=heap-buffer-overflow pub_max6=heap-buffer-overflow stream_df=double-free pub_ctrl=clean pub_abc=clean"
        checked=$((checked + 1))
    done
done

# 6. Patched control on Reference AXIS-512 (overflow + SIZE_MAX guards)
ref512="$BASE/Reference_Implementation/AXIS-512"
mkdir -p "$tmp/patched"
cp "$ref512"/*.c "$ref512"/*.h "$tmp/patched/"

python3 -B - "$tmp/patched/axis_core.c" <<'PY'
import sys
from pathlib import Path

p = Path(sys.argv[1])
src = p.read_text(encoding="utf-8")

old_reserve = """static int axis_reserve_message_bits(axis_core_t* ctx, uint64_t required_bits) {
    const uint64_t required_bytes = (required_bits + 7ULL) >> 3;"""
new_reserve = """static int axis_reserve_message_bits(axis_core_t* ctx, uint64_t required_bits) {
    if (required_bits > UINT64_MAX - 7ULL) {
        return -1;
    }
    const uint64_t required_bytes = (required_bits + 7ULL) >> 3;"""
assert old_reserve in src, "reserve anchor not found"
src = src.replace(old_reserve, new_reserve, 1)

old_newbytes = """    new_bytes = (new_capacity_bits + 7ULL) >> 3;
    if (new_bytes < required_bytes) {
        return -1;
    }"""
new_newbytes = """    if (new_capacity_bits > UINT64_MAX - 7ULL) {
        return -1;
    }
    new_bytes = (new_capacity_bits + 7ULL) >> 3;
    if (new_bytes < required_bytes || new_bytes == 0ULL || new_bytes > (uint64_t)SIZE_MAX) {
        return -1;
    }"""
assert old_newbytes in src, "new_bytes anchor not found"
src = src.replace(old_newbytes, new_newbytes, 1)

old_endbit = """    const uint64_t start_bit = ctx->total_message_bits;
    const uint64_t end_bit = ctx->total_message_bits + msg_bit_len;"""
new_endbit = """    const uint64_t start_bit = ctx->total_message_bits;
    uint64_t end_bit;
    if (msg_bit_len > UINT64_MAX - start_bit) {
        ctx->allocation_failed = 1U;
        return;
    }
    end_bit = start_bit + msg_bit_len;"""
assert old_endbit in src, "end_bit anchor not found"
src = src.replace(old_endbit, new_endbit, 1)

p.write_text(src, encoding="utf-8")
PY

pbin="$tmp/patched_512"
"$CC" -std=c99 -O1 -g -w -fsanitize=address -fno-omit-frame-pointer \
    -DAXIS_TEST_VARIANT=AXIS_VARIANT_512 -I"$tmp/patched" \
    -o "$pbin" "$tmp/driver.c" "$tmp/patched/CryptHash_AlgorithmInstance.c" "$tmp/patched/axis_core.c"

for mode in pub_max pub_max6 pub_ctrl pub_abc stream_df; do
    "$pbin" "$mode" >"$tmp/p_$mode" 2>&1 ||
        { cat "$tmp/p_$mode" >&2; fail "patched AXIS-512 failed on $mode"; }
    ! grep -q "ERROR: AddressSanitizer" "$tmp/p_$mode" ||
        { cat "$tmp/p_$mode" >&2; fail "patched AXIS-512 reported ASan error on $mode"; }
done
patched_abc=$(cat "$tmp/p_pub_abc")
[ "$patched_abc" = "$ref512_abc" ] ||
    fail "patched AXIS-512 changed 21-bit digest: $patched_abc vs $ref512_abc"
echo "  Patched Reference AXIS-512 control: all 5 modes clean (0 ASan errors), 21-bit digest unchanged"

# 7. ILP32 truncation arithmetic check (source/arithmetic only)
ilp32_out=$("$pbin" ilp32_arith)
echo "  ILP32 source/arithmetic check: $ilp32_out"

echo "PASS $ID: $checked/6 Reference and Optimized AXIS trees trigger ASan heap-buffer-overflow (CryptHash) and double-free (streaming); pre-wrap, normal, and patched controls are clean"
exit 0
