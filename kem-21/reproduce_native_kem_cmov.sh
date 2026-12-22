#!/usr/bin/env sh
# kem-21-7: MAMBA-Viper API_PKC/Native_Implementation selects the FO shared
# secret with `memcpy(kdfin, ok ? kr : z, VIPER_SSBYTES)` at kem.c:61 instead
# of `cmov()`, unlike all 20 Implementations/ and API_PKC/API_PKC/Implementations/
# trees.
#
# Checks:
# 1. Source audit across all 22 kem.c files (2 affected Native trees + 20 clean).
# 2. Disassembly of crypto_kem_dec across GCC -O0 (5 levels) and optimized
#    builds ({Native Ref, Native AVX} x 5 levels x {-O2,-O3} x GCC [+ Clang]),
#    contrasted with Implementations/ cmov() controls.
# 3. Valgrind Memcheck (ctgrind) when valgrind and <valgrind/memcheck.h> are
#    available: end-to-end unmodified crypto_kem_dec (VIPER_LEVEL=384,
#    VIPER_USE_E8_CODEC=0) on Native Ref (-O0, -O2), Native AVX (-O3 -mavx2),
#    and a patched Native Ref control, plus isolated ok-taint controls on
#    Implementations/ Reference (-O2) and Optimized (-O3 -flto).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
K21="$ROOT/kem-21"
NREF="$K21/API_PKC/Native_Implementation/Reference_Implementation_KEM"
NAVX="$K21/API_PKC/Native_Implementation/AVX_Implementation_KEM"

fail() {
    printf 'NOT CONFIRMED kem-21-7: %s\n' "$1" >&2
    exit 1
}

command -v gcc >/dev/null 2>&1 || { echo "SKIP kem-21-7: gcc unavailable"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP kem-21-7: objdump unavailable"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem21_cmov.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- 1. Source audit across all 22 kem.c files ---
cmp -s "$NREF/kem.c" "$NAVX/kem.c" || fail "Native Reference and AVX kem.c differ"
for d in "$NREF" "$NAVX"; do
    grep -Fq '#include "verify.h"' "$d/kem.c" || fail "$d/kem.c missing verify.h include"
    grep -Fq 'void cmov(' "$d/verify.c" || fail "$d/verify.c missing cmov() definition"
    l61=$(sed -n '61p' "$d/kem.c")
    [ "$l61" = "  memcpy(kdfin, ok ? kr : z, VIPER_SSBYTES);" ] || \
        fail "$d/kem.c:61 unexpected: $l61"
done

clean_count=0
for base in "$K21/Implementations" "$K21/API_PKC/API_PKC/Implementations"; do
    for impl in Reference_Implementation Optimized_Implementation; do
        for L in 128 192 256 384 512; do
            f="$base/$impl/MAMBA-Viper-$L/kem.c"
            [ -f "$f" ] || fail "missing $f"
            l61=$(sed -n '61p' "$f")
            l62=$(sed -n '62p' "$f")
            [ "$l61" = "  memcpy(kdfin, z, VIPER_SSBYTES);" ] || \
                fail "$f:61 unexpected: $l61"
            [ "$l62" = "  cmov(kdfin, kr, VIPER_SSBYTES, (unsigned char)(ok != 0));" ] || \
                fail "$f:62 unexpected: $l62"
            if grep -Fq 'ok ? kr : z' "$f"; then
                fail "$f unexpectedly contains ok ? kr : z"
            fi
            clean_count=$((clean_count + 1))
        done
    done
done
[ "$clean_count" -eq 20 ] || fail "expected 20 clean trees, checked $clean_count"
printf 'source: 2/2 Native_Implementation kem.c use `ok ? kr : z` at line 61 (byte-identical, verify.h/verify.c present); %d/20 Implementations/ and API_PKC/API_PKC/Implementations/ trees use cmov() at lines 61-62\n' "$clean_count"

# Detect an x86-64 Clang if available (skip cross-only clang binaries).
CLANG_X86=""
for cand in "${CLANG:-}" clang-21 clang-22 /usr/bin/clang clang clang-20 clang-19 clang-18; do
    [ -n "$cand" ] || continue
    command -v "$cand" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' >"$tmp/clprobe.c"
    if "$cand" -march=x86-64 -mavx2 -o "$tmp/clprobe" "$tmp/clprobe.c" >/dev/null 2>&1 && "$tmp/clprobe" >/dev/null 2>&1; then
        CLANG_X86="$cand"
        break
    fi
done

# --- 2. Disassembly check ---
# Inspect instructions between viper_reencrypt_check call and final shake128/hbytes call.
disasm_window() {
    objdump -dr --disassemble=crypto_kem_dec "$1" | awk '
        /viper_reencrypt_check/ { inside = 1; next }
        inside { print }
        inside && /<hbytes>|shake128/ { seen++ }
        inside && seen >= 2 { exit }
    '
}

o0_je=0
for L in 128 192 256 384 512; do
    obj="$tmp/ref_gcc_O0_$L.o"
    gcc -O0 -std=gnu99 -DVIPER_LEVEL="$L" -DVIPER_USE_E8_CODEC=0 -I"$NREF" -c "$NREF/kem.c" -o "$obj"
    win=$(disasm_window "$obj")
    printf '%s\n' "$win" | grep -Eq '\b(je|jne|jz|jnz)\b' || fail "GCC -O0 L=$L missing conditional branch on ok"
    if printf '%s\n' "$win" | grep -Eq 'call.*<cmov>'; then
        fail "GCC -O0 L=$L unexpectedly called cmov"
    fi
    o0_je=$((o0_je + 1))
done
printf 'disasm GCC -O0 (Native Ref): %d/5 levels emit conditional branch (je) on ok\n' "$o0_je"

opt_total=0
opt_cmov_load=0
compilers="gcc"
if [ -n "$CLANG_X86" ]; then
    compilers="gcc $CLANG_X86"
fi

for cc in $compilers; do
    tag=$(basename "$cc" | tr -c 'a-zA-Z0-9_' '_')
    for variant in ref avx; do
        if [ "$variant" = "ref" ]; then
            dir="$NREF"
            vflags="-std=gnu99 -fomit-frame-pointer"
        else
            dir="$NAVX"
            vflags="-std=gnu99 -fomit-frame-pointer -march=x86-64 -mavx2 -DVIPER_ARITH_AVX"
        fi
        for opt in -O2 -O3; do
            for L in 128 192 256 384 512; do
                obj="$tmp/${tag}_${variant}_${opt#-}_$L.o"
                # shellcheck disable=SC2086
                "$cc" $opt $vflags -w -DVIPER_LEVEL="$L" -DVIPER_USE_E8_CODEC=0 -I"$dir" -c "$dir/kem.c" -o "$obj"
                win=$(disasm_window "$obj")
                opt_total=$((opt_total + 1))
                if printf '%s\n' "$win" | grep -Eq '\bcmov(ne|e)\b' && \
                   printf '%s\n' "$win" | grep -Eq '\b(v?movdqu|v?movups|vmovdqu8)\b' && \
                   ! printf '%s\n' "$win" | grep -Eq 'call.*<cmov>'; then
                    opt_cmov_load=$((opt_cmov_load + 1))
                else
                    fail "optimized $cc $variant $opt L=$L did not match cmov+vector-load pattern"
                fi
            done
        done
    done
done
printf 'disasm optimized Native (Ref+AVX x 5 levels x -O2/-O3 x [%s]): %d/%d emit cmovne/cmove pointer select + vector loads\n' \
    "$compilers" "$opt_cmov_load" "$opt_total"

# Clean Implementations/ control disassembly
CTRL_REF="$K21/Implementations/Reference_Implementation/MAMBA-Viper-128"
CTRL_OPT="$K21/Implementations/Optimized_Implementation/MAMBA-Viper-128"
gcc -O2 -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$CTRL_REF" -c "$CTRL_REF/kem.c" -o "$tmp/ctrl_ref_kem.o"
gcc -O2 -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$CTRL_REF" -c "$CTRL_REF/verify.c" -o "$tmp/ctrl_ref_verify.o"
gcc -O3 -std=c99 -march=x86-64 -mavx2 -DVIPER_ARITH_AVX -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$CTRL_OPT" -c "$CTRL_OPT/kem.c" -o "$tmp/ctrl_opt_kem.o"
objdump -dr --disassemble=crypto_kem_dec "$tmp/ctrl_ref_kem.o" | grep -Eq 'R_X86_64_PLT32[[:space:]]+cmov' || \
    fail "Implementations/ Reference control kem.c did not call cmov"
objdump -dr --disassemble=crypto_kem_dec "$tmp/ctrl_opt_kem.o" | grep -Eq 'R_X86_64_PLT32[[:space:]]+cmov' || \
    fail "Implementations/ Optimized control kem.c did not call cmov"
objdump -d --disassemble=cmov "$tmp/ctrl_ref_verify.o" | grep -Eq '\b(v?pxor|xor)\b' || \
    fail "Implementations/ Reference verify.c cmov missing XOR mask ops"
objdump -d --disassemble=cmov "$tmp/ctrl_ref_verify.o" | grep -Eq '\b(v?pand|and)\b' || \
    fail "Implementations/ Reference verify.c cmov missing AND mask ops"
printf 'disasm control (Implementations/ MAMBA-Viper-128 Ref -O2 & Opt -O3): crypto_kem_dec calls cmov(), verify.c lowers cmov() to branchless XOR/AND masking\n'

# --- 3. Valgrind Memcheck (ctgrind) verification ---
if ! command -v valgrind >/dev/null 2>&1 || \
   ! printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1; then
    printf 'valgrind: unavailable (skipping Memcheck dynamic phase)\n'
    printf 'ATTACK kem-21-7 CONFIRMED (source + disassembly)\n'
    exit 0
fi

# End-to-end driver for Native Reference / Native AVX (VIPER_LEVEL=384, E8=0)
cat <<'EOF' >"$tmp/native_drv.c"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "api.h"

/* Deterministic local PRNG replacing OpenSSL rng.c so the witness has no -lcrypto dependency. */
static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
int randombytes(unsigned char *x, unsigned long long xlen) {
    for (unsigned long long i = 0; i < xlen; i++) {
        uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        x[i] = (unsigned char)((z ^ (z >> 31)) & 0xffu);
    }
    return 0;
}

static void print_hex(const char *lbl, const unsigned char *b, size_t n) {
    printf("%s=", lbl);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    putchar('\n');
}

int main(int argc, char **argv) {
    int taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    unsigned char pk[VIPER_PUBLICKEYBYTES];
    unsigned char sk[VIPER_SECRETKEYBYTES];
    unsigned char ct[VIPER_CIPHERTEXTBYTES];
    unsigned char ct_bad[VIPER_CIPHERTEXTBYTES];
    unsigned char ss_enc[VIPER_SSBYTES];
    unsigned char ss_ok[VIPER_SSBYTES];
    unsigned char ss_bad[VIPER_SSBYTES];

    crypto_kem_keypair(pk, sk);
    crypto_kem_enc(ct, ss_enc, pk);
    memcpy(ct_bad, ct, sizeof ct);
    ct_bad[0] ^= 0x01;

    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk, sizeof sk);
    }
    crypto_kem_dec(ss_ok, ct, sk);
    if (taint) {
        VALGRIND_MAKE_MEM_DEFINED(ss_ok, sizeof ss_ok);
        VALGRIND_MAKE_MEM_DEFINED(sk, sizeof sk);
    }
    crypto_kem_dec(ss_bad, ct_bad, sk);

    int valid_match = (memcmp(ss_ok, ss_enc, sizeof ss_enc) == 0);
    int tampered_match = (memcmp(ss_bad, ss_enc, sizeof ss_enc) == 0);
    printf("valid_match=%d tampered_match=%d\n", valid_match, tampered_match);
    print_hex("ss_ok", ss_ok, sizeof ss_ok);
    print_hex("ss_bad", ss_bad, sizeof ss_bad);
    return (valid_match == 1 && tampered_match == 0) ? 0 : 2;
}
EOF

# Isolated ok-taint driver for Native -O0 (isolates kem.c:61 from -O0 unpack_secret_poly)
# and Implementations/ cmov() controls.
cat <<'EOF' >"$tmp/native_wrap_drv.c"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "api.h"

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
int randombytes(unsigned char *x, unsigned long long xlen) {
    for (unsigned long long i = 0; i < xlen; i++) {
        uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        x[i] = (unsigned char)((z ^ (z >> 31)) & 0xffu);
    }
    return 0;
}

static int g_taint_ok = 0;
int __real_viper_reencrypt_check(const unsigned char *ct, const unsigned char *pk,
                                 const unsigned char *m, const unsigned char *sigma);
int __wrap_viper_reencrypt_check(const unsigned char *ct, const unsigned char *pk,
                                 const unsigned char *m, const unsigned char *sigma) {
    int ok = __real_viper_reencrypt_check(ct, pk, m, sigma);
    if (g_taint_ok) {
        VALGRIND_MAKE_MEM_UNDEFINED(&ok, sizeof ok);
    }
    return ok;
}

int main(int argc, char **argv) {
    g_taint_ok = (argc > 1 && strcmp(argv[1], "taint") == 0);
    unsigned char pk[VIPER_PUBLICKEYBYTES];
    unsigned char sk[VIPER_SECRETKEYBYTES];
    unsigned char ct[VIPER_CIPHERTEXTBYTES];
    unsigned char ct_bad[VIPER_CIPHERTEXTBYTES];
    unsigned char ss_enc[VIPER_SSBYTES];
    unsigned char ss_ok[VIPER_SSBYTES];
    unsigned char ss_bad[VIPER_SSBYTES];

    crypto_kem_keypair(pk, sk);
    crypto_kem_enc(ct, ss_enc, pk);
    memcpy(ct_bad, ct, sizeof ct);
    ct_bad[0] ^= 0x01;

    crypto_kem_dec(ss_ok, ct, sk);
    if (g_taint_ok) {
        VALGRIND_MAKE_MEM_DEFINED(ss_ok, sizeof ss_ok);
    }
    g_taint_ok = 0;
    crypto_kem_dec(ss_bad, ct_bad, sk);

    int valid_match = (memcmp(ss_ok, ss_enc, sizeof ss_enc) == 0);
    int tampered_match = (memcmp(ss_bad, ss_enc, sizeof ss_enc) == 0);
    printf("valid_match=%d tampered_match=%d\n", valid_match, tampered_match);
    return (valid_match == 1 && tampered_match == 0) ? 0 : 2;
}
EOF

# Isolated ok-taint driver for Implementations/ cmov() controls
cat <<'EOF' >"$tmp/ctrl_drv.c"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "api.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int __real_viper_reencrypt_check(const unsigned char *ct, const unsigned char *pk,
                                 const unsigned char *m, const unsigned char *sigma);
int __wrap_viper_reencrypt_check(const unsigned char *ct, const unsigned char *pk,
                                 const unsigned char *m, const unsigned char *sigma) {
    int ok = __real_viper_reencrypt_check(ct, pk, m, sigma);
    VALGRIND_MAKE_MEM_UNDEFINED(&ok, sizeof ok);
    return ok;
}

int main(void) {
    unsigned char seed[64];
    for (size_t i = 0; i < sizeof seed; i++) seed[i] = (unsigned char)(0x33u + i);
    init_random_number(&drng_algorithm, seed, sizeof seed);

    unsigned char pk[VIPER_PUBLICKEYBYTES];
    unsigned char sk[VIPER_SECRETKEYBYTES];
    unsigned char ct[VIPER_CIPHERTEXTBYTES];
    unsigned char ct_bad[VIPER_CIPHERTEXTBYTES];
    unsigned char ss_enc[VIPER_SSBYTES];
    unsigned char ss_ok[VIPER_SSBYTES];
    unsigned char ss_bad[VIPER_SSBYTES];

    crypto_kem_keypair(pk, sk);
    crypto_kem_enc(ct, ss_enc, pk);
    memcpy(ct_bad, ct, sizeof ct);
    ct_bad[0] ^= 0x01;

    crypto_kem_dec(ss_ok, ct, sk);
    crypto_kem_dec(ss_bad, ct_bad, sk);
    VALGRIND_MAKE_MEM_DEFINED(ss_ok, sizeof ss_ok);
    VALGRIND_MAKE_MEM_DEFINED(ss_bad, sizeof ss_bad);

    int valid_match = (memcmp(ss_ok, ss_enc, sizeof ss_enc) == 0);
    int tampered_match = (memcmp(ss_bad, ss_enc, sizeof ss_enc) == 0);
    printf("valid_match=%d tampered_match=%d\n", valid_match, tampered_match);
    return (valid_match == 1 && tampered_match == 0) ? 0 : 2;
}
EOF

start_vg() {
    # $1=bin $2=arg $3=lbl
    valgrind --error-limit=no --num-callers=4 "$1" "$2" >"$tmp/out_${3}.log" 2>"$tmp/vg_${3}.log"
}

check_vg() {
    # $1=label $2=expect_ctx $3=expect_kind_regex (empty if 0)
    lbl="$1"; want_ctx="$2"; want_kind="$3"
    vglog="$tmp/vg_${lbl}.log"
    outlog="$tmp/out_${lbl}.log"
    grep -Fq 'valid_match=1 tampered_match=0' "$outlog" || fail "$lbl round-trip failed"
    summary=$(grep 'ERROR SUMMARY:' "$vglog" | tail -n 1)
    ctx=$(printf '%s\n' "$summary" | sed -n 's/.*from \([0-9][0-9]*\) contexts.*/\1/p')
    errs=$(printf '%s\n' "$summary" | sed -n 's/.*ERROR SUMMARY: \([0-9][0-9]*\) errors.*/\1/p')
    [ -n "$ctx" ] || fail "$lbl missing Valgrind ERROR SUMMARY"
    [ "$ctx" -eq "$want_ctx" ] || { cat "$vglog" >&2; fail "$lbl expected $want_ctx error contexts, got $ctx ($summary)"; }
    if [ "$want_ctx" -gt 0 ]; then
        grep -Eq "$want_kind" "$vglog" || { cat "$vglog" >&2; fail "$lbl missing expected Memcheck message ($want_kind)"; }
        grep -Fq 'crypto_kem_dec (kem.c:61)' "$vglog" || { cat "$vglog" >&2; fail "$lbl error not attributed to crypto_kem_dec (kem.c:61)"; }
        site="crypto_kem_dec (kem.c:61)"
    else
        site="none"
    fi
    printf 'valgrind %-34s: contexts=%s errors=%s site=%s\n' "$lbl" "$ctx" "$errs" "$site"
}

HAS_AVX2=0
if grep -qw avx2 /proc/cpuinfo 2>/dev/null; then
    HAS_AVX2=1
fi

# Build all Valgrind targets in parallel
cp "$NREF/kem.c" "$tmp/kem_patched.c"
sed -i '61s|memcpy(kdfin, ok ? kr : z, VIPER_SSBYTES);|memcpy(kdfin, z, VIPER_SSBYTES); cmov(kdfin, kr, VIPER_SSBYTES, (unsigned char)(ok != 0));|' "$tmp/kem_patched.c"

NREF_SRCS="$NREF/viper.c $NREF/viper_arith.c $NREF/viper_message_codec.c $NREF/viper_e8.c $NREF/fips202.c $NREF/verify.c $NREF/kem.c"
NREF_PATCH_SRCS="$NREF/viper.c $NREF/viper_arith.c $NREF/viper_message_codec.c $NREF/viper_e8.c $NREF/fips202.c $NREF/verify.c $tmp/kem_patched.c"
CREF_SRCS="$CTRL_REF/kem.c $CTRL_REF/viper.c $CTRL_REF/viper_arith.c $CTRL_REF/viper_e8.c $CTRL_REF/viper_message_codec.c $CTRL_REF/verify.c $CTRL_REF/drng.c $CTRL_REF/auxfunc.c $CTRL_REF/viper_api_rng.c $CTRL_REF/viper_api_hash.c"

# shellcheck disable=SC2086
gcc -O0 -g -std=gnu99 -w -DVIPER_LEVEL=384 -DVIPER_USE_E8_CODEC=0 -I"$NREF" -Wl,--wrap=viper_reencrypt_check "$tmp/native_wrap_drv.c" $NREF_SRCS -o "$tmp/nref_O0" &
p_b1=$!
# shellcheck disable=SC2086
gcc -O2 -g -std=gnu99 -w -DVIPER_LEVEL=384 -DVIPER_USE_E8_CODEC=0 -I"$NREF" "$tmp/native_drv.c" $NREF_SRCS -o "$tmp/nref_O2" &
p_b2=$!
# shellcheck disable=SC2086
gcc -O2 -g -std=gnu99 -w -DVIPER_LEVEL=384 -DVIPER_USE_E8_CODEC=0 -I"$NREF" "$tmp/native_drv.c" $NREF_PATCH_SRCS -o "$tmp/nref_patched_O2" &
p_b3=$!
# shellcheck disable=SC2086
gcc -O2 -g -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$CTRL_REF" -Wl,--wrap=viper_reencrypt_check "$tmp/ctrl_drv.c" $CREF_SRCS -o "$tmp/ctrl_ref" &
p_b4=$!

if [ "$HAS_AVX2" -eq 1 ]; then
    NAVX_SRCS="$NAVX/viper.c $NAVX/viper_arith.c $NAVX/viper_message_codec.c $NAVX/viper_e8.c $NAVX/polymul/toom-cook_4way.c $NAVX/fips202x4.c $NAVX/keccak4x/KeccakP-1600-times4-SIMD256.c $NAVX/fips202.c $NAVX/verify.c $NAVX/kem.c"
    COPT_SRCS="$CTRL_OPT/kem.c $CTRL_OPT/viper.c $CTRL_OPT/viper_arith.c $CTRL_OPT/viper_e8.c $CTRL_OPT/viper_message_codec.c $CTRL_OPT/verify.c $CTRL_OPT/drng.c $CTRL_OPT/auxfunc.c $CTRL_OPT/viper_api_rng.c $CTRL_OPT/viper_api_hash.c $CTRL_OPT/polymul/toom-cook_4way.c"
    # shellcheck disable=SC2086
    gcc -O3 -g -std=gnu99 -march=x86-64 -mavx2 -DVIPER_ARITH_AVX -w -DVIPER_LEVEL=384 -DVIPER_USE_E8_CODEC=0 -I"$NAVX" "$tmp/native_drv.c" $NAVX_SRCS -o "$tmp/navx_O3" &
    p_b5=$!
    (
        gcc -O2 -g -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$CTRL_OPT" -c "$tmp/ctrl_drv.c" -o "$tmp/ctrl_drv.o" &&
        # shellcheck disable=SC2086
        gcc -O3 -g -march=x86-64 -mavx2 -flto -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -DVIPER_ARITH_AVX -I"$CTRL_OPT" -Wl,--wrap=viper_reencrypt_check "$tmp/ctrl_drv.o" $COPT_SRCS -o "$tmp/ctrl_opt"
    ) &
    p_b6=$!
fi

wait "$p_b1" || fail "build nref_O0 failed"
wait "$p_b2" || fail "build nref_O2 failed"
wait "$p_b3" || fail "build nref_patched_O2 failed"
wait "$p_b4" || fail "build ctrl_ref failed"
if [ "$HAS_AVX2" -eq 1 ]; then
    wait "$p_b5" || fail "build navx_O3 failed"
    wait "$p_b6" || fail "build ctrl_opt failed"
fi

# Run all Valgrind Memcheck jobs in parallel, then verify in deterministic order
start_vg "$tmp/nref_O0"         clean "native_ref_384_O0_ok_clean"     & p_v1=$!
start_vg "$tmp/nref_O0"         taint "native_ref_384_O0_ok_taint"     & p_v2=$!
start_vg "$tmp/nref_O2"         clean "native_ref_384_O2_e2e_clean"    & p_v3=$!
start_vg "$tmp/nref_O2"         taint "native_ref_384_O2_e2e_taint"    & p_v4=$!
start_vg "$tmp/nref_patched_O2" taint "native_ref_384_O2_patched_taint" & p_v5=$!
start_vg "$tmp/ctrl_ref"        clean "impl_ref_128_O2_ok_taint"       & p_v6=$!
if [ "$HAS_AVX2" -eq 1 ]; then
    start_vg "$tmp/navx_O3"     clean "native_avx_384_O3_e2e_clean"    & p_v7=$!
    start_vg "$tmp/navx_O3"     taint "native_avx_384_O3_e2e_taint"    & p_v8=$!
    start_vg "$tmp/ctrl_opt"    clean "impl_opt_128_O3_flto_ok_taint"  & p_v9=$!
fi

wait "$p_v1" || fail "valgrind native_ref_384_O0_ok_clean failed"
wait "$p_v2" || fail "valgrind native_ref_384_O0_ok_taint failed"
wait "$p_v3" || fail "valgrind native_ref_384_O2_e2e_clean failed"
wait "$p_v4" || fail "valgrind native_ref_384_O2_e2e_taint failed"
wait "$p_v5" || fail "valgrind native_ref_384_O2_patched_taint failed"
wait "$p_v6" || fail "valgrind impl_ref_128_O2_ok_taint failed"
if [ "$HAS_AVX2" -eq 1 ]; then
    wait "$p_v7" || fail "valgrind native_avx_384_O3_e2e_clean failed"
    wait "$p_v8" || fail "valgrind native_avx_384_O3_e2e_taint failed"
    wait "$p_v9" || fail "valgrind impl_opt_128_O3_flto_ok_taint failed"
fi

check_vg "native_ref_384_O0_ok_clean"      0 ""
check_vg "native_ref_384_O0_ok_taint"      1 "Conditional jump or move depends on uninitialised"
check_vg "native_ref_384_O2_e2e_clean"     0 ""
check_vg "native_ref_384_O2_e2e_taint"     1 "Use of uninitialised value of size 8"
check_vg "native_ref_384_O2_patched_taint" 0 ""
cmp -s "$tmp/out_native_ref_384_O2_e2e_taint.log" "$tmp/out_native_ref_384_O2_patched_taint.log" || \
    fail "patched Native Ref shared secrets differ from unmodified Native Ref"
printf 'control  native_ref_384_O2_patched        : 0 errors, byte-identical ss_ok and ss_bad\n'
if [ "$HAS_AVX2" -eq 1 ]; then
    check_vg "native_avx_384_O3_e2e_clean" 0 ""
    check_vg "native_avx_384_O3_e2e_taint" 1 "Use of uninitialised value of size 8"
fi
check_vg "impl_ref_128_O2_ok_taint"        0 ""
if [ "$HAS_AVX2" -eq 1 ]; then
    check_vg "impl_opt_128_O3_flto_ok_taint" 0 ""
fi

printf 'ATTACK kem-21-7 CONFIRMED: API_PKC/Native_Implementation kem.c:61 selects via `ok ? kr : z` (branch at -O0, pointer cmov + vector loads at -O2/-O3, Valgrind leak at kem.c:61); Implementations/ cmov() and patched Native controls are clean\n'
