#!/bin/sh
# sign-07-15: With Clang -O2/-O3, MultiplyPoly (ntt.c:226-246, byte-identical
# across all 6 Reference/Optimized trees) compiles `t = (-a->coeffs[s]) >> 31;`
# and `(b->coeffs[...] ^ t) - t` into secret-dependent conditional branches
# (test; jg/jle) on BOTH rejected signing attempts in SampleSign (sampling.c:902,921)
# AND every accepted signature's unpublished bimodal chunk signs in ScalarMulVector
# (cs.c:126 -> ntt.c:434/440, after SampleSign mutates c in place at sampling.c:966-969).
# GCC (-O0..-O3,-Os) and Clang (-O0,-O1,-Os) stay branchless. Rewriting the mask
# in unsigned arithmetic alone still branches under Clang -O3 (LLVM LoopUnswitch);
# adding a compiler value barrier eliminates the branch cleanly.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
IMPL="$ROOT/sign-07/Implementations"
ID="sign-07-15"

bad() { printf 'FAIL %s: %s\n' "$ID" "$1" >&2; exit 1; }
skip() { printf 'SKIP %s: %s\n' "$ID" "$1"; exit 77; }

for tool in gcc valgrind objdump sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || skip "$tool unavailable"
done
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 ||
    skip "valgrind/memcheck.h unavailable"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# Locate native x86-64 Clang (skip cross-compilers).
CLANG_BIN=""
printf 'int main(void){return 0;}\n' > "$tmp/probe.c"
for cand in "${CLANG:-}" /usr/bin/clang clang clang-21 clang-20 clang-19 clang-18; do
    [ -n "$cand" ] || continue
    command -v "$cand" >/dev/null 2>&1 || continue
    if "$cand" -O2 -o "$tmp/probe" "$tmp/probe.c" >/dev/null 2>&1 &&
       "$tmp/probe" >/dev/null 2>&1; then
        CLANG_BIN="$cand"
        break
    fi
done
[ -n "$CLANG_BIN" ] || skip "no native Clang found (set CLANG)"
echo "compilers: clang=$("$CLANG_BIN" --version | head -n1); gcc=$(gcc --version | head -n1)"

# 1. Source verification across all 6 Reference and Optimized trees.
ref128="$IMPL/Reference_Implementation/CS-128"
ntt_sha=$(sha256sum "$ref128/ntt.c" | awk '{print $1}')
for t in Reference Optimized; do
    for L in 128 256 512; do
        d="$IMPL/${t}_Implementation/CS-$L"
        for f in ntt.c cs.c sampling.c; do
            [ -f "$d/$f" ] || bad "missing $d/$f"
            cmp -s "$ref128/$f" "$d/$f" || bad "$d/$f differs from Reference CS-128"
        done
    done
done
grep -Fq 't = (-a->coeffs[s]) >> 31;' "$ref128/ntt.c" || bad "MultiplyPoly mask line changed"
grep -Fq 'r->coeffs[j] += (b->coeffs[n - s + j] ^ t) - t;' "$ref128/ntt.c" || bad "MultiplyPoly loop 1 changed"
grep -Fq 'r->coeffs[j] += (b->coeffs[j - s] ^ t) - t;' "$ref128/ntt.c" || bad "MultiplyPoly loop 2 changed"
grep -Fq 'ScalarMulVector(b, c, coordinates, t0);' "$ref128/cs.c" || bad "CS_Sign ScalarMulVector call changed"
grep -Fq 'c->coeffs[coordinates[j + i * taup]] -= (c->coeffs[coordinates[j + i * taup]] << 1);' "$ref128/sampling.c" ||
    bad "SampleSign in-place c mutation changed"
echo "source: 6/6 Reference/Optimized trees have byte-identical ntt.c (sha256=$ntt_sha), cs.c and sampling.c"

mkdir -p "$tmp/inc"
cat <<'EOF' > "$tmp/inc/NTT.h"
#ifndef NGCC_NTT_FORWARD_H
#define NGCC_NTT_FORWARD_H
#define MultiplyNTT MultiplyNTT_unused_decl
#include "ntt.h"
#undef MultiplyNTT
#endif
EOF

# 2. Standalone MultiplyPoly + accepted-signature ScalarMulVector driver.
cat <<'EOF' > "$tmp/drv_mul.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "ntt.h"
#include "sampling.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "mul-taint";
    poly c, b, r, t0[k], out[k];
    int32_t coords[tau];
    int i, j;

    memset(&c, 0, sizeof c);
    memset(&b, 0, sizeof b);
    memset(&r, 0, sizeof r);
    memset(t0, 0, sizeof t0);
    memset(out, 0, sizeof out);

    for (i = 0; i < n; i++)
        b.coeffs[i] = (i % 7) - 3;

    if (strcmp(mode, "mul-clean") == 0 || strcmp(mode, "mul-taint") == 0 || strcmp(mode, "mul-hash") == 0) {
        for (i = 0; i < tau; i++) {
            coords[i] = (i * 11 + 3) % n;
            c.coeffs[coords[i]] = (i & 1) ? -1 : 1;
        }
        if (strcmp(mode, "mul-taint") == 0) {
            for (i = 0; i < tau; i++)
                VALGRIND_MAKE_MEM_UNDEFINED(&c.coeffs[coords[i]], sizeof(int32_t));
        }
        MultiplyPoly(&r, &c, coords, tau, &b);
        VALGRIND_MAKE_MEM_DEFINED(&r, sizeof r);
        uint32_t h = 2166136261u;
        for (i = 0; i < n; i++)
            h = (h ^ (uint32_t)r.coeffs[i]) * 16777619u;
        printf("%s tau=%d hash=%08x\n", mode, tau, h);
        return 0;
    }

    if (strcmp(mode, "smv-clean") == 0 || strcmp(mode, "smv-taint") == 0) {
        uint8_t cwave[POLYC_PACKEDBYTES];
        for (i = 0; i < POLYC_PACKEDBYTES; i++)
            cwave[i] = (uint8_t)(0x31u + i * 5u);
        SampleInBall(&c, coords, cwave);
        for (i = 0; i < k; i++)
            for (j = 0; j < n; j++)
                t0[i].coeffs[j] = ((i * 13 + j) % 17) - 8;

        volatile int32_t secret_bit = 1;
        int32_t bit = secret_bit;
        if (strcmp(mode, "smv-taint") == 0)
            VALGRIND_MAKE_MEM_UNDEFINED(&bit, sizeof bit);
        int32_t flip_mask = -bit;
        for (j = 0; j < taup; j++) {
            int32_t idx = coords[j];
            int32_t v = c.coeffs[idx];
            c.coeffs[idx] = (v ^ flip_mask) - flip_mask;
        }
        ScalarMulVector(out, c, coords, t0);
        VALGRIND_MAKE_MEM_DEFINED(out, sizeof out);
        printf("%s k=%d taup=%d out0=%d\n", mode, k, taup, out[0].coeffs[0]);
        return 0;
    }
    return 2;
}
EOF

# 3. End-to-end CS_Sign driver (CS-128, tainting only K inside sk).
cat <<'EOF' > "$tmp/drv_e2e.c"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "cs.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    int do_taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    uint8_t seed[48];
    uint8_t pk[PUBLICKEYBYTES], sk[SECRETKEYBYTES], sig[SIGNATUREBYTES];
    const uint8_t msg[32] = "sign-07-15 e2e MultiplyPoly msg";

    memset(seed, 0x24, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    CS_KeyGen(pk, sk);

    if (do_taint)
        VALGRIND_MAKE_MEM_UNDEFINED(sk + SEEDBYTES, SEEDBYTES);

    if (CS_Sign(sig, sk, msg, (int)sizeof msg) != 0)
        return 2;

    VALGRIND_MAKE_MEM_DEFINED(sig, sizeof sig);
    bool ok = CS_Verify(pk, msg, (int)sizeof msg, sig);
    printf("e2e mode=%s verify=%d\n", do_taint ? "taint" : "clean", ok ? 1 : 0);
    return ok ? 0 : 3;
}
EOF

# 4. Prepare unsigned-only (no barrier) and unsigned + value-barrier ntt.c variants in $tmp.
python3 -B - "$ref128/ntt.c" "$tmp/ntt_unsigned.c" "$tmp/ntt_barrier.c" <<'PY'
import sys
src = open(sys.argv[1], encoding="utf-8").read()
old = """    for (i = 0; i < num; i++)
    {
        s = coordinates[i];
        t = (-a->coeffs[s]) >> 31;
        for (j = 0; j < s; j++)
        {
            r->coeffs[j] += (b->coeffs[n - s + j] ^ t) - t;
        }
        t = -t - 1;
        for (j = s; j < n; j++)
        {
            r->coeffs[j] += (b->coeffs[j - s] ^ t) - t;
        }
    }"""
assert old in src, "MultiplyPoly body not found"

new_unsigned = """    for (i = 0; i < num; i++)
    {
        s = coordinates[i];
        uint32_t m0 = 0u - ((uint32_t)(-(int32_t)a->coeffs[s]) >> 31);
        for (j = 0; j < s; j++)
        {
            r->coeffs[j] += (int32_t)(((uint32_t)b->coeffs[n - s + j] ^ m0) - m0);
        }
        uint32_t m1 = ~m0;
        for (j = s; j < n; j++)
        {
            r->coeffs[j] += (int32_t)(((uint32_t)b->coeffs[j - s] ^ m1) - m1);
        }
    }"""

new_barrier = """    for (i = 0; i < num; i++)
    {
        s = coordinates[i];
        uint32_t m0 = 0u - ((uint32_t)(-(int32_t)a->coeffs[s]) >> 31);
        __asm__ volatile("" : "+r"(m0));
        for (j = 0; j < s; j++)
        {
            r->coeffs[j] += (int32_t)(((uint32_t)b->coeffs[n - s + j] ^ m0) - m0);
        }
        uint32_t m1 = ~m0;
        __asm__ volatile("" : "+r"(m1));
        for (j = s; j < n; j++)
        {
            r->coeffs[j] += (int32_t)(((uint32_t)b->coeffs[j - s] ^ m1) - m1);
        }
    }"""

open(sys.argv[2], "w", encoding="utf-8").write(src.replace(old, new_unsigned, 1))
open(sys.argv[3], "w", encoding="utf-8").write(src.replace(old, new_barrier, 1))
PY

vg_err_count() {
    awk '/ERROR SUMMARY:/ { gsub(/,/, "", $4); print $4; exit }' "$1"
}

FL="-std=gnu11 -Wno-error=implicit-int -fcommon -g -w -I$tmp/inc"
SRCS_MUL="ntt.c sampling.c bits-hints.c auxfunc.c drng.c"
SRCS_ALL="auxfunc.c bits-hints.c conversion.c cs.c drng.c encodings.c ntt.c sampling.c"

# 5. Parallel builds: disasm objects, standalone CS-128/256/512 binaries, negative controls, E2E, fix controls.
for opt in O2 O3; do
    (cd "$ref128" && "$CLANG_BIN" -$opt $FL -I. -c ntt.c -o "$tmp/ntt_cl_${opt}.o") &
    (cd "$ref128" && gcc -$opt $FL -I. -c ntt.c -o "$tmp/ntt_gc_${opt}.o") &
done
for L in 128 256 512; do
    d="$IMPL/Reference_Implementation/CS-$L"
    (cd "$d" && "$CLANG_BIN" -O2 $FL -I. -o "$tmp/mul_cl_o2_$L" "$tmp/drv_mul.c" $SRCS_MUL -lm) &
    (cd "$d" && "$CLANG_BIN" -O3 $FL -I. -o "$tmp/mul_cl_o3_$L" "$tmp/drv_mul.c" $SRCS_MUL -lm) &
    (cd "$d" && gcc -O2 $FL -I. -o "$tmp/mul_gc_o2_$L" "$tmp/drv_mul.c" $SRCS_MUL -lm) &
    (cd "$d" && gcc -O3 $FL -I. -o "$tmp/mul_gc_o3_$L" "$tmp/drv_mul.c" $SRCS_MUL -lm) &
done
for opt in O0 Os; do
    (cd "$ref128" && "$CLANG_BIN" -$opt $FL -I. -o "$tmp/mul_cl_${opt}_128" "$tmp/drv_mul.c" $SRCS_MUL -lm) &
done
(cd "$ref128" && "$CLANG_BIN" -O3 $FL -I. -o "$tmp/e2e_cl" "$tmp/drv_e2e.c" $SRCS_ALL -lm) &
(cd "$ref128" && gcc -O3 $FL -I. -o "$tmp/e2e_gc" "$tmp/drv_e2e.c" $SRCS_ALL -lm) &
(cd "$ref128" && "$CLANG_BIN" -O3 $FL -I. -o "$tmp/mul_unsigned" "$tmp/drv_mul.c" "$tmp/ntt_unsigned.c" sampling.c bits-hints.c auxfunc.c drng.c -lm) &
(cd "$ref128" && "$CLANG_BIN" -O3 $FL -I. -o "$tmp/mul_barrier" "$tmp/drv_mul.c" "$tmp/ntt_barrier.c" sampling.c bits-hints.c auxfunc.c drng.c -lm) &
wait

for opt in O2 O3; do
    cl_j=$(objdump -d "$tmp/ntt_cl_${opt}.o" | awk '/<MultiplyPoly>:/,/^$/' | grep -Ec '\b(jg|jle|jge|jl)\b')
    gc_setg=$(objdump -d "$tmp/ntt_gc_${opt}.o" | awk '/<MultiplyPoly>:/,/^$/' | grep -Ec '\bsetg\b')
    [ "$cl_j" -ge 1 ] || bad "Clang -$opt MultiplyPoly missing expected signed branch (found $cl_j)"
    [ "$gc_setg" -ge 1 ] || bad "GCC -$opt MultiplyPoly missing expected branchless setg (found $gc_setg)"
    echo "disasm CS-128 -$opt MultiplyPoly: clang_signed_jcc=$cl_j gcc_branchless_setg=$gc_setg"
done

# 6. Parallel Valgrind Memcheck runs.
run_vg() {
    tag="$1"; bin="$2"; arg="$3"
    [ -x "$bin" ] || bad "$tag binary missing"
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no --num-callers=8 "$bin" "$arg" >"$tmp/out_$tag" 2>"$tmp/vg_$tag"
}

for L in 128 256 512; do
    run_vg "m_${L}_clean" "$tmp/mul_cl_o3_$L" mul-clean &
    run_vg "m_${L}_cl_o2" "$tmp/mul_cl_o2_$L" mul-taint &
    run_vg "m_${L}_cl_o3" "$tmp/mul_cl_o3_$L" mul-taint &
    run_vg "m_${L}_gc_o2" "$tmp/mul_gc_o2_$L" mul-taint &
    run_vg "m_${L}_gc_o3" "$tmp/mul_gc_o3_$L" mul-taint &
done
run_vg "m_128_cl_O0" "$tmp/mul_cl_O0_128" mul-taint &
run_vg "m_128_cl_Os" "$tmp/mul_cl_Os_128" mul-taint &
run_vg "smv_clean" "$tmp/mul_cl_o3_128" smv-clean &
run_vg "smv_cl_o2" "$tmp/mul_cl_o2_128" smv-taint &
run_vg "smv_cl_o3" "$tmp/mul_cl_o3_128" smv-taint &
run_vg "smv_gc_o2" "$tmp/mul_gc_o2_128" smv-taint &
run_vg "smv_gc_o3" "$tmp/mul_gc_o3_128" smv-taint &
run_vg "e2e_cl_c" "$tmp/e2e_cl" clean &
run_vg "e2e_cl_t" "$tmp/e2e_cl" taint &
run_vg "e2e_gc_t" "$tmp/e2e_gc" taint &
run_vg "fix_unsigned" "$tmp/mul_unsigned" mul-taint &
run_vg "fix_barrier" "$tmp/mul_barrier" mul-taint &
wait

# 7. Check all Memcheck assertions.
for pair in "128 23" "256 44" "512 118"; do
    set -- $pair
    L=$1; tau_v=$2
    exp_o3=$((2 * tau_v))
    ec=$(vg_err_count "$tmp/vg_m_${L}_clean")
    eo2=$(vg_err_count "$tmp/vg_m_${L}_cl_o2")
    eo3=$(vg_err_count "$tmp/vg_m_${L}_cl_o3")
    eg2=$(vg_err_count "$tmp/vg_m_${L}_gc_o2")
    eg3=$(vg_err_count "$tmp/vg_m_${L}_gc_o3")
    [ "$ec" -eq 0 ] && [ "$eo2" -gt 0 ] && [ "$eo3" -eq "$exp_o3" ] && [ "$eg2" -eq 0 ] && [ "$eg3" -eq 0 ] ||
        bad "CS-$L standalone unexpected counts: clean=$ec cl_O2=$eo2 cl_O3=$eo3(exp $exp_o3) gc_O2=$eg2 gc_O3=$eg3"
    echo "memcheck standalone MultiplyPoly CS-$L: clean=$ec clang_-O2=$eo2 clang_-O3=$eo3(2*tau=$exp_o3) gcc_-O2=$eg2 gcc_-O3=$eg3"
done

e0=$(vg_err_count "$tmp/vg_m_128_cl_O0")
es=$(vg_err_count "$tmp/vg_m_128_cl_Os")
[ "$e0" -eq 0 ] && [ "$es" -eq 0 ] || bad "CS-128 Clang -O0/-Os unexpected errors (O0=$e0 Os=$es)"
echo "memcheck negative controls CS-128: clang_-O0=$e0 clang_-Os=$es"

smv_c=$(vg_err_count "$tmp/vg_smv_clean")
smv_o2=$(vg_err_count "$tmp/vg_smv_cl_o2")
smv_o3=$(vg_err_count "$tmp/vg_smv_cl_o3")
smv_g2=$(vg_err_count "$tmp/vg_smv_gc_o2")
smv_g3=$(vg_err_count "$tmp/vg_smv_gc_o3")
[ "$smv_c" -eq 0 ] && [ "$smv_o2" -gt 0 ] && [ "$smv_o3" -eq 24 ] && [ "$smv_g2" -eq 0 ] && [ "$smv_g3" -eq 0 ] ||
    bad "ScalarMulVector CS-128 unexpected counts: clean=$smv_c cl_O2=$smv_o2 cl_O3=$smv_o3 gc_O2=$smv_g2 gc_O3=$smv_g3"
echo "memcheck accepted-sig ScalarMulVector CS-128: clean=$smv_c clang_-O2=$smv_o2 clang_-O3=$smv_o3(2*k*taup=24) gcc_-O2=$smv_g2 gcc_-O3=$smv_g3"

grep -Fq 'verify=1' "$tmp/out_e2e_cl_c" || bad "E2E Clang clean verify failed"
[ "$(vg_err_count "$tmp/vg_e2e_cl_c")" -eq 0 ] || bad "E2E Clang clean had errors"
grep -Fq 'verify=1' "$tmp/out_e2e_cl_t" || bad "E2E Clang taint verify failed"
grep -Fq 'verify=1' "$tmp/out_e2e_gc_t" || bad "E2E GCC taint verify failed"
cl_mp=$(grep -c 'MultiplyPoly' "$tmp/vg_e2e_cl_t" || true)
cl_ss=$(awk '/MultiplyPoly/{f=1} f && /SampleSign/{c++; f=0} /^$/{f=0} END{print c+0}' "$tmp/vg_e2e_cl_t")
cl_smv=$(awk '/MultiplyPoly/{f=1} f && /ScalarMulVector/{c++; f=0} /^$/{f=0} END{print c+0}' "$tmp/vg_e2e_cl_t")
gc_mp=$(grep -c 'MultiplyPoly' "$tmp/vg_e2e_gc_t" || true)
[ "$cl_mp" -gt 0 ] && [ "$cl_ss" -gt 0 ] && [ "$cl_smv" -gt 0 ] && [ "$gc_mp" -eq 0 ] ||
    bad "E2E CS_Sign mismatch: cl_mp=$cl_mp SampleSign=$cl_ss ScalarMulVector=$cl_smv gc_mp=$gc_mp"
echo "e2e CS_Sign CS-128 (only K tainted): clang_-O3 MultiplyPoly_frames=$cl_mp (SampleSign=$cl_ss, ScalarMulVector=$cl_smv) gcc_-O3 MultiplyPoly_frames=$gc_mp (both verified)"

h_orig=$("$tmp/mul_cl_o3_128" mul-hash | awk '{print $3}')
h_bar=$("$tmp/mul_barrier" mul-hash | awk '{print $3}')
[ "$h_orig" = "$h_bar" ] || bad "value-barrier fix changed MultiplyPoly output ($h_orig vs $h_bar)"
eu=$(vg_err_count "$tmp/vg_fix_unsigned")
eb=$(vg_err_count "$tmp/vg_fix_barrier")
[ "$eu" -gt 0 ] && [ "$eb" -eq 0 ] || bad "fix control unexpected counts: unsigned_no_barrier=$eu barrier=$eb"
echo "fix control CS-128 clang_-O3: unsigned_no_barrier=$eu unsigned_with_barrier=$eb output_$h_bar(match)"

echo "CONFIRMED $ID: byte-identical ntt.c/cs.c/sampling.c verified across 6/6 Reference/Optimized trees; Clang -O2/-O3 compiles MultiplyPoly (ntt.c:226-246) to secret-dependent branches on Reference CS-128/256/512 standalone, CS-128 ScalarMulVector, and CS-128 E2E CS_Sign (SampleSign + ScalarMulVector), while GCC -O2/-O3, CS-128 Clang -O0/-Os, and the CS-128 Clang -O3 value-barrier control stay branchless"
exit 0
