#!/bin/sh
# hash-18-8: MEGASCON specification §5.5 item 2 (p. 12) states the F-SPONGE
# final-block domain separation constant is 1 = 0^(c-1) || 1 (external bit 2047,
# state[255] ^= 0x01, inside LSB_h), contradicting Algorithm 2 line 7 (p. 6,
# external bit r, state[rate] ^= 0x80) and all submitted Reference C, Optimized
# C++, and Additional Verilog implementations.
#
# Checks:
#   1. Static source audit of Reference C, Optimized C++ (scalar/SSE/AVX2/AVX-512),
#      and Additional Verilog RTL (Megascon.v:46) for MEGASCON-768 and -1024.
#   2. Live compiled digests on "abc" (24 bits) and "" (0 bits) comparing
#      unmodified Reference C, unmodified Optimized C++ (control: 0-byte diff),
#      and a single-line §5.5 variant (state[255] ^= 0x01) of Reference C.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "${NGCC_ROOT:-$ROOT}"

ID=hash-18-8
CC=${CC:-gcc}
CXX=${CXX:-g++}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: C compiler '$CC' not found"; exit 77; }
command -v "$CXX" >/dev/null 2>&1 || { echo "SKIP $ID: C++ compiler '$CXX' not found"; exit 77; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

fail() {
    echo "FAIL $ID: $1" >&2
    exit 1
}

BASE="hash-18/Megascon/Implementations"

# 1. Static verification across Reference C, Optimized C++, and Additional Verilog
ref768="$BASE/Reference_Implementation/MEGASCON-768/CryptHash_AlgorithmInstance.c"
ref1024="$BASE/Reference_Implementation/MEGASCON-1024/CryptHash_AlgorithmInstance.c"
opt768="$BASE/Optimized_Implementation/MEGASCON-768/CryptHash_AlgorithmInstance_fast.cpp"
opt1024="$BASE/Optimized_Implementation/MEGASCON-1024/CryptHash_AlgorithmInstance_fast.cpp"
rtl768="$BASE/Additional_Implementation/verilog/MEGASCON768/Megascon.v"
rtl1024="$BASE/Additional_Implementation/verilog/MEGASCON1024/Megascon.v"

grep -Fq 'state[rate] ^= 0x80;' "$ref768" || fail "Ref MEGASCON-768 missing state[rate] ^= 0x80"
grep -Fq 'state[rate] ^= 0x80;' "$ref1024" || fail "Ref MEGASCON-1024 missing state[rate] ^= 0x80"

grep -Fq 'state.w[4][3] ^= 0x80ULL;' "$opt768" || fail "Opt MEGASCON-768 scalar missing 0x80ULL"
grep -Fq '_mm_set_epi64x(0x80LL, 0LL)' "$opt768" || fail "Opt MEGASCON-768 SSE missing 0x80LL"
[ "$(grep -Fc '_mm256_set_epi64x(0x80LL, 0LL, 0LL, 0LL)' "$opt768")" -eq 2 ] ||
    fail "Opt MEGASCON-768 AVX2/AVX-512 missing 0x80LL"

grep -Fq 'state.w[3][3] ^= 0x80ULL;' "$opt1024" || fail "Opt MEGASCON-1024 scalar missing 0x80ULL"
grep -Fq '_mm_set_epi64x(0x80LL, 0LL)' "$opt1024" || fail "Opt MEGASCON-1024 SSE missing 0x80LL"
[ "$(grep -Fc '_mm256_set_epi64x(0x80LL, 0LL, 0LL, 0LL)' "$opt1024")" -eq 2 ] ||
    fail "Opt MEGASCON-1024 AVX2/AVX-512 missing 0x80LL"

grep -Fq "block_last ? {824'd0, 1'b1, 7'd0, block_in}" "$rtl768" ||
    fail "Verilog MEGASCON768 missing Algorithm 2 bit-r placement"
grep -Fq "block_last ? {1080'd0, 1'b1, 7'd0, block_in}" "$rtl1024" ||
    fail "Verilog MEGASCON1024 missing Algorithm 2 bit-r placement"

echo "  Source check: Ref C (2/2), Opt C++ (8/8 paths), Verilog RTL (2/2) all implement Algorithm 2 bit r (0x80 at byte rate)"

# 2. Build driver and compare Ref, Opt, and single-line §5.5 variant
cat <<'EOF' > "$tmp/driver.c"
#include <stdio.h>
#include <string.h>

extern int CryptHash(int digest_len_bits,
                     const unsigned char *msg,
                     unsigned long long msg_len_bits,
                     unsigned char *digest);

static void print_hex(const unsigned char *buf, int n) {
    int i;
    for (i = 0; i < n; ++i) {
        printf("%02x", buf[i]);
    }
}

int main(int argc, char **argv) {
    unsigned char out[128];
    const unsigned char abc[3] = { 'a', 'b', 'c' };
    int bits = DIGEST_BITS;
    int bytes = bits / 8;
    int rc;

    if (argc >= 2 && strcmp(argv[1], "empty") == 0) {
        rc = CryptHash(bits, abc, 0ULL, out);
    } else {
        rc = CryptHash(bits, abc, 24ULL, out);
    }
    if (rc != 0) {
        return 1;
    }
    print_hex(out, bytes);
    putchar('\n');
    return 0;
}
EOF

diff_bytes() {
    python3 -B - "$1" "$2" <<'PY'
import sys
a = bytes.fromhex(sys.argv[1])
b = bytes.fromhex(sys.argv[2])
assert len(a) == len(b)
diff = sum(x != y for x, y in zip(a, b))
print(f"{diff}/{len(a)}")
PY
}

for bits in 768 1024; do
    ref_dir="$BASE/Reference_Implementation/MEGASCON-$bits"
    opt_dir="$BASE/Optimized_Implementation/MEGASCON-$bits"

    # Unmodified Reference C
    "$CC" -O2 -w -DDIGEST_BITS="$bits" -I"$ref_dir" \
        "$tmp/driver.c" "$ref_dir/CryptHash_AlgorithmInstance.c" -o "$tmp/ref_$bits"

    # Unmodified Optimized C++
    "$CC" -O2 -w -DDIGEST_BITS="$bits" -c "$tmp/driver.c" -o "$tmp/drv_$bits.o"
    "$CXX" -O2 -std=c++17 -w -I"$opt_dir" -c "$opt_dir/CryptHash_AlgorithmInstance_fast.cpp" \
        -o "$tmp/opt_$bits.o"
    "$CXX" -O2 "$tmp/drv_$bits.o" "$tmp/opt_$bits.o" -o "$tmp/opt_$bits"

    # Single-line §5.5 variant: state[rate] ^= 0x80 -> state[255] ^= 0x01
    cp "$ref_dir/CryptHash_AlgorithmInstance.c" "$tmp/sec55_$bits.c"
    cp "$ref_dir/CryptHash_AlgorithmInstance.h" "$tmp/CryptHash_AlgorithmInstance.h"
    python3 -B - "$tmp/sec55_$bits.c" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
src = p.read_text(encoding="utf-8")
old = "state[rate] ^= 0x80;"
new = "state[255] ^= 0x01;"
assert src.count(old) == 1
p.write_text(src.replace(old, new, 1), encoding="utf-8")
PY
    "$CC" -O2 -w -DDIGEST_BITS="$bits" -I"$tmp" \
        "$tmp/driver.c" "$tmp/sec55_$bits.c" -o "$tmp/sec55_$bits"

    d_ref=$("$tmp/ref_$bits" abc)
    d_opt=$("$tmp/opt_$bits" abc)
    d_55=$("$tmp/sec55_$bits" abc)

    [ "$d_ref" = "$d_opt" ] || fail "MEGASCON-$bits Ref != Opt on \"abc\""

    e_ref=$("$tmp/ref_$bits" empty)
    e_opt=$("$tmp/opt_$bits" empty)
    e_55=$("$tmp/sec55_$bits" empty)
    [ "$e_ref" = "$e_opt" ] || fail "MEGASCON-$bits Ref != Opt on empty message"
    [ "$e_ref" != "$e_55" ] || fail "MEGASCON-$bits §5.5 did not diverge on empty message"

    div_abc=$(diff_bytes "$d_ref" "$d_55")
    div_empty=$(diff_bytes "$e_ref" "$e_55")

    if [ "$bits" = "768" ]; then
        [ "$div_abc" = "94/96" ] || fail "MEGASCON-768 unexpected divergence $div_abc (expected 94/96)"
        case "$d_ref" in 9228fa42c420b64d*3c) ;; *) fail "MEGASCON-768 unexpected Ref digest $d_ref" ;; esac
        case "$d_55" in 2da27eddcf341038*04) ;; *) fail "MEGASCON-768 unexpected §5.5 digest $d_55" ;; esac
    else
        [ "$div_abc" = "128/128" ] || fail "MEGASCON-1024 unexpected divergence $div_abc (expected 128/128)"
        case "$d_ref" in f8e7bcb94d5a2558*67) ;; *) fail "MEGASCON-1024 unexpected Ref digest $d_ref" ;; esac
        case "$d_55" in 138d0392e44f792b*04) ;; *) fail "MEGASCON-1024 unexpected §5.5 digest $d_55" ;; esac
    fi

    p_ref=$(printf '%s' "$d_ref" | cut -c1-16)
    t_ref=$(printf '%s' "$d_ref" | rev | cut -c1-2 | rev)
    p_55=$(printf '%s' "$d_55" | cut -c1-16)
    t_55=$(printf '%s' "$d_55" | rev | cut -c1-2 | rev)
    echo "  MEGASCON-$bits: Ref==Opt (control ok); §5.5 diverges $div_abc bytes on \"abc\" (${p_ref}...${t_ref} vs ${p_55}...${t_55}) and $div_empty bytes on \"\""
done

echo "PASS $ID: §5.5 0^(c-1)||1 constant diverges from Algorithm 2 and all submitted Ref/Opt/Verilog implementations"
exit 0
