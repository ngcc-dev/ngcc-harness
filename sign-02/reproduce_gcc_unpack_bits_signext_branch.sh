#!/bin/sh
# sign-02-11 (GitHub #621): Under GCC (-O2, -O3, and shipped -O3 -flto),
# unpack_bits (packing.c) compiles `if (sign_extend && (v & (1U << (bits - 1))))`
# into a conditional jump (`test $0x20; je`) on every unpacked secret b0 sign bit
# during sig_sign across 4/6 sign-02 trees (BiT-256 and BiT-512 Reference & AVX2;
# Clang 21.1.8 and BiT-128 are unaffected).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="sign-02-11"

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }
skip() { printf 'SKIP %s: %s\n' "$ID" "$1"; exit 77; }

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || skip "$tool unavailable"
done
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 ||
    skip "valgrind/memcheck.h unavailable"
if [ ! -r /proc/cpuinfo ] || ! grep -qiw avx2 /proc/cpuinfo; then
    skip "CPU lacks AVX2"
fi

CLANG=""
for c in /usr/bin/clang clang; do
    if command -v "$c" >/dev/null 2>&1 && "$c" --version 2>/dev/null | grep -q 'Target: x86_64'; then
        CLANG=$c
        break
    fi
done
[ -n "$CLANG" ] || skip "host x86_64 clang unavailable"

IMPL_REAL="$ROOT/sign-02/Implementations"
[ -d "$IMPL_REAL/Reference_Implementation/BiT-256" ] || skip "sign-02 trees missing"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign02_unpack_bits.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
ln -s "$IMPL_REAL" "$tmp/impl"
IMPL="$tmp/impl"

# 1. Source & scope audit across all 6 sign-02 trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || bad "source audit failed"
import hashlib, pathlib, sys

impl = pathlib.Path(sys.argv[1])
affected = [
    ("Reference_Implementation/BiT-256", "07651d74f4e7d1b9", 51, 73),
    ("Reference_Implementation/BiT-512", "4f91944d9a44ac8c", 63, 85),
    ("Optimized_Implementation/BiT-256-avx2", "fd1af5129e1aba1e", 54, 76),
    ("Optimized_Implementation/BiT-512-avx2", "9a7bb2fe257ed935", 63, 85),
]
for rel, sha_pref, br_line, b0_line in affected:
    p = impl / rel / "packing.c"
    raw = p.read_bytes()
    h = hashlib.sha256(raw).hexdigest()
    assert h.startswith(sha_pref), (rel, h)
    lines = raw.decode("utf-8").splitlines()
    assert "if (sign_extend && (v & (1U << (bits - 1))))" in lines[br_line - 1], (rel, lines[br_line - 1])
    assert "unpack_bits(r->coeffs, a, BIT_N, BIT_POLY_B0_BITS, 1);" in lines[b0_line - 1], (rel, lines[b0_line - 1])
    params = (impl / rel / "params.h").read_text(encoding="utf-8")
    assert "BIT_POLY_B0_BITS" in params, rel

for rel in ("Reference_Implementation/BiT-128", "Optimized_Implementation/BiT-128-avx2"):
    txt = (impl / rel / "packing.c").read_text(encoding="utf-8")
    assert "unpack_bits(" not in txt, rel
    assert "<< 12) >> 12" in txt, rel

print("source: 4/6 sign-02 trees (BiT-256/512 Ref & AVX2) define unpack_bits sign-extension branch; 2/6 BiT-128 trees use branchless shifts")
PY

# 2. Disassembly across GCC (-O2, -O3) vs Clang (-O2, -O3) on all 4 affected trees
for pair in \
    "ref256 Reference_Implementation/BiT-256 -std=c99" \
    "ref512 Reference_Implementation/BiT-512 -std=c99" \
    "opt256 Optimized_Implementation/BiT-256-avx2 -march=x86-64,-mavx2,-std=c99,-DASM_ALIASES" \
    "opt512 Optimized_Implementation/BiT-512-avx2 -march=x86-64,-mavx2,-std=c99,-DASM_ALIASES"
do
    set -- $pair
    tag=$1; d="$IMPL/$2"; extra=$(printf '%s' "$3" | tr ',' ' ')
    for opt in O2 O3; do
        # shellcheck disable=SC2086
        gcc -$opt -g $extra -w -I"$d" -c "$d/packing.c" -o "$tmp/${tag}_gcc_${opt}.o" &
        # shellcheck disable=SC2086
        "$CLANG" -$opt -g $extra -w -I"$d" -c "$d/packing.c" -o "$tmp/${tag}_cl_${opt}.o" &
    done
done
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp" <<'PY' || bad "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
br_lines = {"ref256": 51, "ref512": 63, "opt256": 54, "opt512": 63}
for tag, br_ln in br_lines.items():
    parts = []
    for cc in ("gcc", "cl"):
        for opt in ("O2", "O3"):
            dis = subprocess.check_output(
                ["objdump", "-d", "-l", "--no-show-raw-insn", str(tmp / f"{tag}_{cc}_{opt}.o")],
                text=True,
            )
            cur_ln = None
            hits = 0
            for line in dis.splitlines():
                m = re.search(r"packing\.c:(\d+)", line)
                if m:
                    cur_ln = int(m.group(1))
                    continue
                if cur_ln == br_ln and re.search(r"\s+[0-9a-f]+:\s*j(?:e|ne)\b", line):
                    hits += 1
            if cc == "gcc":
                assert hits >= 1, (tag, cc, opt, hits)
            else:
                assert hits == 0, (tag, cc, opt, hits)
            parts.append(f"{cc}_{opt}={hits}")
    print(f"disasm({tag} packing.c:{br_ln} signext jcc): " + " ".join(parts))
PY

# 3. Dynamic Valgrind Memcheck drivers (isolated unpack_sk + full sig_sign)
cat > "$tmp/drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"
#include "packing.h"
#include "polyvec.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *cmd = argv[1];
    const char *kfile = argv[2];
    unsigned char pk[BIT_PUBLICKEYBYTES], sk[BIT_SECRETKEYBYTES], sig[BIT_SIGNBYTES];
    unsigned long long pklen = sizeof(pk), sklen = sizeof(sk), siglen = sizeof(sig);
    unsigned char msg[24] = "sign-02-11 unpack_bits";

    if (strcmp(cmd, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x21 + i * 3);
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        if (sig_keygen(pk, &pklen, sk, &sklen) != 0) return 3;
        FILE *f = fopen(kfile, "wb");
        if (!f || fwrite(pk, 1, sizeof(pk), f) != sizeof(pk) ||
            fwrite(sk, 1, sizeof(sk), f) != sizeof(sk)) return 4;
        fclose(f);
        return 0;
    }

    FILE *kf = fopen(kfile, "rb");
    if (!kf || fread(pk, 1, sizeof(pk), kf) != sizeof(pk) ||
        fread(sk, 1, sizeof(sk), kf) != sizeof(sk)) return 5;
    fclose(kf);

    const size_t b0_total = (size_t)BIT_K * (size_t)BIT_POLY_B0_BYTES;
    const size_t b0_off = (size_t)BIT_SECRETKEYBYTES - b0_total;
    int do_taint = (strstr(cmd, "taint") != NULL);

    if (strncmp(cmd, "unpack_", 7) == 0) {
        unsigned char seed_A[BIT_SEEDBYTES], secret_seed[BIT_SEEDBYTES], tr[BIT_TRBYTES];
        polyveck b1, e, b0;
        polyvecl s_0;
        if (do_taint) VALGRIND_MAKE_MEM_UNDEFINED(sk + b0_off, b0_total);
        unpack_sk(seed_A, &b1, secret_seed, tr, &s_0, &e, &b0, sk);
        VALGRIND_MAKE_MEM_DEFINED(&b0, sizeof(b0));
        uint32_t acc = 2166136261u;
        for (int i = 0; i < BIT_K; i++)
            for (int j = 0; j < BIT_N; j++)
                acc = (acc ^ (uint32_t)b0.vec[i].coeffs[j]) * 16777619u;
        printf("%s acc=%08x\n", cmd, acc);
        return 0;
    }

    if (strncmp(cmd, "sign_", 5) == 0) {
        unsigned char sseed[48];
        for (int i = 0; i < 48; i++) sseed[i] = (unsigned char)(0x77 + i);
        init_random_number(&drng_algorithm, sseed, sizeof(sseed));
        if (do_taint) VALGRIND_MAKE_MEM_UNDEFINED(sk + b0_off, b0_total);
        int rc = sig_sign(sk, sklen, msg, sizeof(msg), sig, &siglen);
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
        VALGRIND_MAKE_MEM_DEFINED(&siglen, sizeof(siglen));
        VALGRIND_MAKE_MEM_DEFINED(sig, sizeof(sig));
        int vrc = sig_verify(pk, pklen, sig, siglen, msg, sizeof(msg));
        printf("%s rc=%d vrc=%d\n", cmd, rc, vrc);
        return (rc == 0 && vrc == 0) ? 0 : 6;
    }
    return 2;
}
EOF

# Create patched branchless packing.c for BiT-256-avx2
PYTHONDONTWRITEBYTECODE=1 python3 -B - \
    "$IMPL/Optimized_Implementation/BiT-256-avx2/packing.c" "$tmp/packing_opt256_ct.c" <<'PY' || bad "patch failed"
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
old = """        if (sign_extend && (v & (1U << (bits - 1)))) {
            coeffs[i] = (int32_t)(v | ~mask);
        } else {
            coeffs[i] = (int32_t)v;
        }"""
new = """        {
            uint32_t sbit = (v >> (bits - 1)) & (uint32_t)(sign_extend != 0);
            uint32_t smask = 0U - sbit;
            __asm__ volatile("" : "+r"(smask));
            coeffs[i] = (int32_t)(v | (smask & ~mask));
        }"""
assert old in src
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new, 1), encoding="utf-8")
PY

build_ref() {
    cc=$1; opt=$2; lvl=$3; out=$4
    d="$IMPL/Reference_Implementation/BiT-$lvl"
    srcs=""
    for f in "$d"/*.c; do
        case "${f##*/}" in KAT_SIG.c) continue ;; esac
        srcs="$srcs $f"
    done
    # shellcheck disable=SC2086
    "$cc" -$opt -g -std=c99 -w -I"$d" "$tmp/drv.c" $srcs -lm -o "$out"
}

build_avx2() {
    cc=$1; fl=$2; lvl=$3; pack_override=$4; out=$5
    d="$IMPL/Optimized_Implementation/BiT-$lvl-avx2"
    odir="$tmp/obj_${out##*/}"
    mkdir -p "$odir"
    for s in f1600x4.S ntt.S intt.S pointwise.S; do
        "$cc" -O3 -march=x86-64 -mavx2 -DASM_ALIASES -I"$d" -x assembler-with-cpp -c "$d/$s" -o "$odir/${s%.S}.o"
    done
    srcs=""
    for f in "$d"/*.c; do
        case "${f##*/}" in
            KAT_SIG.c) continue ;;
            packing.c)
                if [ -n "$pack_override" ]; then
                    srcs="$srcs $pack_override"
                else
                    srcs="$srcs $f"
                fi
                ;;
            *) srcs="$srcs $f" ;;
        esac
    done
    # shellcheck disable=SC2086
    "$cc" $fl -g -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -DASM_ALIASES -w -I"$d" \
        "$tmp/drv.c" $srcs "$odir"/*.o -lm -o "$out"
}

build_ref gcc O2 128 "$tmp/b128_ref_gcc" &
build_ref gcc O2 256 "$tmp/b256_ref_gcc" &
build_ref "$CLANG" O2 256 "$tmp/b256_ref_cl" &
build_ref gcc O2 512 "$tmp/b512_ref_gcc" &
build_ref "$CLANG" O2 512 "$tmp/b512_ref_cl" &
build_avx2 gcc "-O3 -flto" 256 "" "$tmp/b256_avx_gcc_lto" &
build_avx2 "$CLANG" "-O3" 256 "" "$tmp/b256_avx_cl" &
build_avx2 gcc "-O3" 512 "" "$tmp/b512_avx_gcc" &
build_avx2 "$CLANG" "-O3" 512 "" "$tmp/b512_avx_cl" &
build_avx2 gcc "-O3 -flto" 256 "$tmp/packing_opt256_ct.c" "$tmp/b256_avx_gcc_ct" &
wait

# Verify LTO binary also retains test $0x20 + je in unpack_sk
lto_hits=$(objdump -d --no-show-raw-insn "$tmp/b256_avx_gcc_lto" | awk '/<unpack_sk>:/,/^$/' | grep -Ec 'test[[:space:]]+\$0x20,')
[ "$lto_hits" -ge 1 ] || bad "GCC -O3 -flto BiT-256-avx2 missing test \$0x20 in unpack_sk"
echo "disasm(opt256 gcc -O3 -flto binary unpack_sk test-\$0x20): $lto_hits"

"$tmp/b128_ref_gcc" gen "$tmp/k128.bin"
"$tmp/b256_ref_gcc" gen "$tmp/k256.bin"
"$tmp/b512_ref_gcc" gen "$tmp/k512.bin"
"$tmp/b256_avx_gcc_lto" gen "$tmp/k256_avx.bin"
"$tmp/b512_avx_gcc" gen "$tmp/k512_avx.bin"

run_vg() {
    tag=$1; bin=$2; mode=$3; kf=$4
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$bin" "$mode" "$kf" \
        >"$tmp/out_$tag" 2>"$tmp/vg_$tag"
}

run_vg u128_gcc "$tmp/b128_ref_gcc" unpack_taint "$tmp/k128.bin" &
run_vg u256_ref_clean "$tmp/b256_ref_gcc" unpack_clean "$tmp/k256.bin" &
run_vg u256_ref_gcc "$tmp/b256_ref_gcc" unpack_taint "$tmp/k256.bin" &
run_vg u256_ref_cl "$tmp/b256_ref_cl" unpack_taint "$tmp/k256.bin" &
run_vg u256_avx_gcc "$tmp/b256_avx_gcc_lto" unpack_taint "$tmp/k256_avx.bin" &
run_vg u256_avx_cl "$tmp/b256_avx_cl" unpack_taint "$tmp/k256_avx.bin" &
run_vg u256_avx_ct "$tmp/b256_avx_gcc_ct" unpack_taint "$tmp/k256_avx.bin" &
run_vg u512_ref_gcc "$tmp/b512_ref_gcc" unpack_taint "$tmp/k512.bin" &
run_vg u512_ref_cl "$tmp/b512_ref_cl" unpack_taint "$tmp/k512.bin" &
run_vg u512_avx_gcc "$tmp/b512_avx_gcc" unpack_taint "$tmp/k512_avx.bin" &
run_vg u512_avx_cl "$tmp/b512_avx_cl" unpack_taint "$tmp/k512_avx.bin" &
run_vg s256_ref_clean "$tmp/b256_ref_gcc" sign_clean "$tmp/k256.bin" &
run_vg s256_ref_gcc "$tmp/b256_ref_gcc" sign_taint "$tmp/k256.bin" &
run_vg s256_ref_cl "$tmp/b256_ref_cl" sign_taint "$tmp/k256.bin" &
run_vg s256_avx_gcc "$tmp/b256_avx_gcc_lto" sign_taint "$tmp/k256_avx.bin" &
run_vg s256_avx_cl "$tmp/b256_avx_cl" sign_taint "$tmp/k256_avx.bin" &
run_vg s256_avx_ct "$tmp/b256_avx_gcc_ct" sign_taint "$tmp/k256_avx.bin" &
wait

vg_errs() {
    awk '/ERROR SUMMARY:/ { gsub(/,/, "", $4); print $4; exit }' "$1"
}
vg_pack_hits() {
    grep -c 'packing\.c:' "$1" || true
}

[ "$(vg_errs "$tmp/vg_u128_gcc")" -eq 0 ] || bad "BiT-128 unpack_taint expected 0"
[ "$(vg_errs "$tmp/vg_u256_ref_clean")" -eq 0 ] || bad "BiT-256 unpack_clean expected 0"
[ "$(vg_errs "$tmp/vg_u256_ref_gcc")" -eq 1536 ] || bad "BiT-256 Ref GCC unpack_taint != 1536"
[ "$(vg_errs "$tmp/vg_u256_ref_cl")" -eq 0 ] || bad "BiT-256 Ref Clang unpack_taint != 0"
[ "$(vg_errs "$tmp/vg_u256_avx_gcc")" -eq 1536 ] || bad "BiT-256 AVX2 GCC -flto unpack_taint != 1536"
[ "$(vg_errs "$tmp/vg_u256_avx_cl")" -eq 0 ] || bad "BiT-256 AVX2 Clang unpack_taint != 0"
[ "$(vg_errs "$tmp/vg_u256_avx_ct")" -eq 0 ] || bad "BiT-256 AVX2 patched GCC -flto unpack_taint != 0"
[ "$(vg_errs "$tmp/vg_u512_ref_gcc")" -eq 3072 ] || bad "BiT-512 Ref GCC unpack_taint != 3072"
[ "$(vg_errs "$tmp/vg_u512_ref_cl")" -eq 0 ] || bad "BiT-512 Ref Clang unpack_taint != 0"
[ "$(vg_errs "$tmp/vg_u512_avx_gcc")" -eq 3072 ] || bad "BiT-512 AVX2 GCC unpack_taint != 3072"
[ "$(vg_errs "$tmp/vg_u512_avx_cl")" -eq 0 ] || bad "BiT-512 AVX2 Clang unpack_taint != 0"

acc_orig=$(awk '{print $2}' "$tmp/out_u256_avx_gcc")
acc_ct=$(awk '{print $2}' "$tmp/out_u256_avx_ct")
[ "$acc_orig" = "$acc_ct" ] || bad "patched unpack_bits changed b0 output ($acc_orig vs $acc_ct)"

echo "memcheck unpack_sk (b0-only taint): BiT-128=0 | BiT-256 Ref/AVX2(-flto) gcc=1536/1536 clang=0/0 ct_patch=0 ($acc_ct) | BiT-512 Ref/AVX2 gcc=3072/3072 clang=0/0"

for t in s256_ref_clean s256_ref_gcc s256_ref_cl s256_avx_gcc s256_avx_cl s256_avx_ct; do
    grep -Fq 'rc=0 vrc=0' "$tmp/out_$t" || bad "sig_sign/sig_verify failed on $t"
done
[ "$(vg_errs "$tmp/vg_s256_ref_clean")" -eq 0 ] || bad "s256_ref_clean != 0"
[ "$(vg_pack_hits "$tmp/vg_s256_ref_gcc")" -ge 1 ] || bad "s256_ref_gcc missing packing.c hits"
[ "$(vg_pack_hits "$tmp/vg_s256_ref_cl")" -eq 0 ] || bad "s256_ref_cl unexpected packing.c hits"
[ "$(vg_pack_hits "$tmp/vg_s256_avx_gcc")" -ge 1 ] || bad "s256_avx_gcc missing packing.c hits"
[ "$(vg_pack_hits "$tmp/vg_s256_avx_cl")" -eq 0 ] || bad "s256_avx_cl unexpected packing.c hits"
[ "$(vg_pack_hits "$tmp/vg_s256_avx_ct")" -eq 0 ] || bad "s256_avx_ct unexpected packing.c hits"

echo "memcheck full sig_sign BiT-256 (b0-only taint): clean=0 | Ref gcc_errs=$(vg_errs "$tmp/vg_s256_ref_gcc")(pack_ctx=$(vg_pack_hits "$tmp/vg_s256_ref_gcc")) clang_pack_ctx=0 | AVX2(-flto) gcc_errs=$(vg_errs "$tmp/vg_s256_avx_gcc")(pack_ctx=$(vg_pack_hits "$tmp/vg_s256_avx_gcc")) clang_pack_ctx=0 ct_patch_pack_ctx=0"
echo "CONFIRMED $ID: GCC (-O2, -O3, -O3 -flto) compiles unpack_bits sign extension into 1,536 (BiT-256) and 3,072 (BiT-512) conditional jumps on secret b0 sign bits across 4/6 sign-02 trees (Clang and BiT-128 unaffected)"
exit 0
