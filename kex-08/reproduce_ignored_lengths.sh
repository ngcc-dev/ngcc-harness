#!/bin/sh
# kex-08-11: NIIKE's KEX API ignores declared input lengths in kex_derive_ss_{a,b}
# (reading fixed PUBLICKEY_BYTES and SECRETKEY_BYTES across all 7 submitted
# configurations) and never writes any of the 8 [out] length pointers in
# kex_init_{a,b} or kex_derive_ss_{a,b}.
#   1. Source audit across Ref, Opt (byte-identical), and Add KEX_AlgorithmInstance.c.
#   2. Live GCC ASan tests: short pkb (1 B on Ref lv128, PUBLICKEY_BYTES-1 on
#      Ref lv256/512, Opt lv512, Add lv128; plus 4159 B pka on Ref lv128) and
#      short ska (SECRETKEY_BYTES-1) across all 7 configs (plus skb on Ref lv128),
#      and a clean full-length NIIKE-lv128 ASan control.
#   3. Live non-ASan PROT_NONE trailing guard-page tests: PUBLICKEY_BYTES-1
#      triggers deterministic SIGSEGV (exit 139) across all 7 configs (pkb on
#      all 7, pka on Ref/Opt lv128; including Opt lv128/256 fp255.S/fp511.S
#      assembly and Ref lv128 at shipped CMake GCC flags -std=gnu99 -DRADIX_64),
#      plus SECRETKEY_BYTES-1 (ska=195) on that CMake Ref lv128 build.
#   4. Live full-length guard-page honest controls + 8 [out] length sentinel
#      checks (0xDEADBEEF12345678 preserved) on Ref, Opt, and Add NIIKE-lv128.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kex-08-11
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

HAS_BMI2_ADX=0
if grep -qw bmi2 /proc/cpuinfo 2>/dev/null && grep -qw adx /proc/cpuinfo 2>/dev/null; then
    HAS_BMI2_ADX=1
fi
HAS_AVX512IFMA=0
if grep -qw avx512ifma /proc/cpuinfo 2>/dev/null; then
    HAS_AVX512IFMA=1
fi

IMPL="$ROOT/kex-08/Implementations and Test_Vectors/Implementations"
REF="$IMPL/Reference_Implementation"
OPT="$IMPL/Optimized_Implementation"
ADD="$IMPL/Additional_Implementation"

# 1. Source verification across Ref, Opt, and Add
[ -f "$REF/ngccapi/KEX_AlgorithmInstance.c" ] || bad "Ref KEX_AlgorithmInstance.c missing"
[ -f "$OPT/ngccapi/KEX_AlgorithmInstance.c" ] || bad "Opt KEX_AlgorithmInstance.c missing"
[ -f "$ADD/ngccapi/KEX_AlgorithmInstance.c" ] || bad "Add KEX_AlgorithmInstance.c missing"
cmp -s "$REF/ngccapi/KEX_AlgorithmInstance.c" "$OPT/ngccapi/KEX_AlgorithmInstance.c" \
    || bad "Ref and Opt KEX_AlgorithmInstance.c differ"

check_kex_wrapper() {
    f=$1 dec=$2
    tr -d '\r' <"$f" | awk -v dec="$dec" '
        NR >= 59 && NR <= 81 && /\*(pka|ska|sta|pkb|skb|stb)_len_bytes[[:space:]]*=/ { bad_out = 1 }
        NR >= 133 && NR <= 161 && /\*(ssa|ssb)_len_bytes[[:space:]]*=/ { bad_out = 1 }
        NR >= 133 && NR <= 161 && /(pkb|pka|ska|skb)_len_bytes/ && !/unsigned long long/ { bad_in = 1 }
        NR == 142 && index($0, dec "(&pubkey, pkb);") { ok_da = 1 }
        NR == 143 && /niike_SecretAgreement\(&sharedkey, &pubkey, \(void\*\)ska\);/ { ok_sa = 1 }
        NR == 157 && index($0, dec "(&pubkey, pka);") { ok_db = 1 }
        NR == 158 && /niike_SecretAgreement\(&sharedkey, &pubkey, \(void\*\)skb\);/ { ok_sb = 1 }
        END { exit (!bad_out && !bad_in && ok_da && ok_sa && ok_db && ok_sb) ? 0 : 1 }
    ' || bad "$f wrapper source audit failed"
}

check_kex_wrapper "$REF/ngccapi/KEX_AlgorithmInstance.c" "decode_bundlevertex"
check_kex_wrapper "$ADD/ngccapi/KEX_AlgorithmInstance.c" "decode_orient_cycle"
grep -Fq 'memcpy(copysk, s, sizeof(secretkey_t));' "$REF/protocols/bundleprotocols.c" \
    || bad "Ref bundleprotocols.c missing secretkey memcpy"
grep -Fq 'memcpy(action[0], s, sizeof(secretkey_t));' "$ADD/NIIKE-lv128/protocols/v8protocols.c" \
    || bad "Add v8protocols.c missing secretkey memcpy"
echo "source: Ref/Opt (byte-identical) and Add KEX_AlgorithmInstance.c ignore pkb/pka/ska/skb_len_bytes in kex_derive_ss_{a,b} (:133-161) and never assign any of the 8 [out] length pointers (:59-81, :133-161)"

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT INT TERM
ln -s "$REF" "$tmp/ref"
ln -s "$OPT" "$tmp/opt"
ln -s "$ADD" "$tmp/add"
R="$tmp/ref"
O="$tmp/opt"
A="$tmp/add"

# 2. Standalone C witness driver
cat <<'EOF' >"$tmp/drv.c"
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static unsigned char *alloc_guarded(size_t len, unsigned char fill, void **base_out, size_t *map_out)
{
    long pg_l = sysconf(_SC_PAGESIZE);
    size_t pg = (pg_l > 0) ? (size_t)pg_l : 4096U;
    size_t data_bytes = ((len + pg - 1U) / pg) * pg;
    if (data_bytes == 0) data_bytes = pg;
    size_t total = data_bytes + pg;
    void *base = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) {
        perror("mmap");
        exit(2);
    }
    if (mprotect((unsigned char *)base + data_bytes, pg, PROT_NONE) != 0) {
        perror("mprotect");
        exit(2);
    }
    unsigned char *ptr = (unsigned char *)base + data_bytes - len;
    if (len > 0) {
        memset(ptr, fill, len);
    }
    *base_out = base;
    *map_out = total;
    return ptr;
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    const char *mode = argv[1];
    unsigned long long pkl = kex_get_pk_len_bytes();
    unsigned long long skl = kex_get_sk_len_bytes();
    unsigned long long ssl = kex_get_ss_len_bytes();

    if (strcmp(mode, "asan_short_pk_a_1") == 0 || strcmp(mode, "asan_short_pk_a_m1") == 0) {
        unsigned long long slen = (strcmp(mode, "asan_short_pk_a_1") == 0) ? 1ULL : (pkl - 1ULL);
        unsigned char *pk = malloc((size_t)slen);
        unsigned char *sk = calloc(1, (size_t)skl);
        unsigned char *ss = calloc(1, (size_t)ssl);
        if (!pk || !sk || !ss) return 2;
        memset(pk, 0x01, (size_t)slen);
        unsigned long long ssal = ssl;
        int rc = kex_derive_ss_a(sk, skl, pk, slen, NULL, 0, NULL, 0, ss, &ssal);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        free(pk); free(sk); free(ss);
        return 10;
    }

    if (strcmp(mode, "asan_short_pk_b_m1") == 0) {
        unsigned long long slen = pkl - 1ULL;
        unsigned char *pk = malloc((size_t)slen);
        unsigned char *sk = calloc(1, (size_t)skl);
        unsigned char *ss = calloc(1, (size_t)ssl);
        if (!pk || !sk || !ss) return 2;
        memset(pk, 0x01, (size_t)slen);
        unsigned long long ssbl = ssl;
        int rc = kex_derive_ss_b(sk, skl, pk, slen, NULL, 0, NULL, 0, ss, &ssbl);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        free(pk); free(sk); free(ss);
        return 10;
    }

    if (strcmp(mode, "asan_short_sk_a") == 0 || strcmp(mode, "asan_short_sk_b") == 0) {
        unsigned long long slen = skl - 1ULL;
        unsigned char *pk = calloc(1, (size_t)pkl);
        unsigned char *sk = malloc((size_t)slen);
        unsigned char *ss = calloc(1, (size_t)ssl);
        if (!pk || !sk || !ss) return 2;
        memset(sk, 0x01, (size_t)slen);
        unsigned long long outl = ssl;
        int rc = (strcmp(mode, "asan_short_sk_a") == 0)
            ? kex_derive_ss_a(sk, slen, pk, pkl, NULL, 0, NULL, 0, ss, &outl)
            : kex_derive_ss_b(sk, slen, pk, pkl, NULL, 0, NULL, 0, ss, &outl);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        free(pk); free(sk); free(ss);
        return 10;
    }

    if (strcmp(mode, "guard_short_pk_a") == 0 || strcmp(mode, "guard_short_pk_b") == 0) {
        void *pk_base = NULL;
        size_t pk_map = 0;
        unsigned long long slen = pkl - 1ULL;
        unsigned char *pk = alloc_guarded((size_t)slen, 0x01, &pk_base, &pk_map);
        unsigned char *sk = calloc(1, (size_t)skl);
        unsigned char *ss = calloc(1, (size_t)ssl);
        if (!sk || !ss) return 2;
        unsigned long long outl = ssl;
        int rc = (strcmp(mode, "guard_short_pk_a") == 0)
            ? kex_derive_ss_a(sk, skl, pk, slen, NULL, 0, NULL, 0, ss, &outl)
            : kex_derive_ss_b(sk, skl, pk, slen, NULL, 0, NULL, 0, ss, &outl);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        munmap(pk_base, pk_map);
        free(sk); free(ss);
        return 10;
    }

    if (strcmp(mode, "guard_short_sk_a") == 0) {
        void *sk_base = NULL;
        size_t sk_map = 0;
        unsigned long long slen = skl - 1ULL;
        unsigned char *pk = calloc(1, (size_t)pkl);
        unsigned char *sk = alloc_guarded((size_t)slen, 0x01, &sk_base, &sk_map);
        unsigned char *ss = calloc(1, (size_t)ssl);
        if (!pk || !ss) return 2;
        unsigned long long outl = ssl;
        int rc = kex_derive_ss_a(sk, slen, pk, pkl, NULL, 0, NULL, 0, ss, &outl);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        munmap(sk_base, sk_map);
        free(pk); free(ss);
        return 10;
    }

    if (strcmp(mode, "control_sentinel") == 0 || strcmp(mode, "control_init_a") == 0 ||
        strcmp(mode, "control_init_b") == 0 || strcmp(mode, "control_derive_a") == 0 ||
        strcmp(mode, "control_derive_b") == 0) {
        const unsigned long long SENTINEL = 0xDEADBEEF12345678ULL;
        const char *dir = (argc >= 3) ? argv[2] : NULL;
        char path[512];
        unsigned char seed[48];

        if (strcmp(mode, "control_init_a") == 0 && dir) {
            const char *tag = (argc >= 4) ? argv[3] : "";
            for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x31 + i);
            init_random_number(&drng_algorithm, seed, sizeof(seed));
            void *b1, *b2; size_t m1, m2;
            unsigned char *pka = alloc_guarded((size_t)pkl, 0x00, &b1, &m1);
            unsigned char *ska = alloc_guarded((size_t)skl, 0x00, &b2, &m2);
            unsigned char sta[16];
            unsigned long long pkal = SENTINEL, skal = SENTINEL, stal = SENTINEL;
            if (kex_init_a(pka, &pkal, ska, &skal, sta, &stal) != 0) return 3;
            int u = (pkal == SENTINEL) + (skal == SENTINEL) + (stal == SENTINEL);
            if (strcmp(tag, "nosave") != 0) {
                snprintf(path, sizeof(path), "%s/pka.bin", dir);
                FILE *f = fopen(path, "wb"); if (!f || fwrite(pka, 1, (size_t)pkl, f) != (size_t)pkl) return 2; fclose(f);
                snprintf(path, sizeof(path), "%s/ska.bin", dir);
                f = fopen(path, "wb"); if (!f || fwrite(ska, 1, (size_t)skl, f) != (size_t)skl) return 2; fclose(f);
            }
            printf("init_a_ok untouched=%d/3\n", u);
            munmap(b1, m1); munmap(b2, m2);
            return (u == 3) ? 0 : 7;
        }

        if (strcmp(mode, "control_init_b") == 0 && dir) {
            const char *tag = (argc >= 4) ? argv[3] : "";
            for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x71 + i);
            init_random_number(&drng_algorithm, seed, sizeof(seed));
            void *b1, *b2; size_t m1, m2;
            unsigned char *pkb = alloc_guarded((size_t)pkl, 0x00, &b1, &m1);
            unsigned char *skb = alloc_guarded((size_t)skl, 0x00, &b2, &m2);
            unsigned char stb[16];
            unsigned long long pkbl = SENTINEL, skbl = SENTINEL, stbl = SENTINEL;
            if (kex_init_b(pkb, &pkbl, skb, &skbl, stb, &stbl) != 0) return 4;
            int u = (pkbl == SENTINEL) + (skbl == SENTINEL) + (stbl == SENTINEL);
            if (strcmp(tag, "nosave") != 0) {
                snprintf(path, sizeof(path), "%s/pkb.bin", dir);
                FILE *f = fopen(path, "wb"); if (!f || fwrite(pkb, 1, (size_t)pkl, f) != (size_t)pkl) return 2; fclose(f);
                snprintf(path, sizeof(path), "%s/skb.bin", dir);
                f = fopen(path, "wb"); if (!f || fwrite(skb, 1, (size_t)skl, f) != (size_t)skl) return 2; fclose(f);
            }
            printf("init_b_ok untouched=%d/3\n", u);
            munmap(b1, m1); munmap(b2, m2);
            return (u == 3) ? 0 : 7;
        }

        if ((strcmp(mode, "control_derive_a") == 0 || strcmp(mode, "control_derive_b") == 0) && dir) {
            int is_a = (strcmp(mode, "control_derive_a") == 0);
            void *b1 = NULL, *b2 = NULL; size_t m1 = 0, m2 = 0;
            unsigned char *pk = alloc_guarded((size_t)pkl, 0x00, &b1, &m1);
            unsigned char *sk = alloc_guarded((size_t)skl, 0x00, &b2, &m2);
            unsigned char *ss = calloc(1, (size_t)ssl);
            if (!ss) return 2;
            snprintf(path, sizeof(path), "%s/%s.bin", dir, is_a ? "pkb" : "pka");
            FILE *f = fopen(path, "rb"); if (!f || fread(pk, 1, (size_t)pkl, f) != (size_t)pkl) return 2; fclose(f);
            snprintf(path, sizeof(path), "%s/%s.bin", dir, is_a ? "ska" : "skb");
            f = fopen(path, "rb"); if (!f || fread(sk, 1, (size_t)skl, f) != (size_t)skl) return 2; fclose(f);
            unsigned long long outl = SENTINEL;
            int rc = is_a
                ? kex_derive_ss_a(sk, skl, pk, pkl, NULL, 0, NULL, 0, ss, &outl)
                : kex_derive_ss_b(sk, skl, pk, pkl, NULL, 0, NULL, 0, ss, &outl);
            if (rc != 0) return 5;
            int nonzero = 0;
            for (unsigned long long i = 0; i < ssl; i++) {
                if (ss[i] != 0) { nonzero = 1; break; }
            }
            int u = (outl == SENTINEL);
            snprintf(path, sizeof(path), "%s/%s_%s.bin", dir, is_a ? "ssa" : "ssb", (argc >= 4) ? argv[3] : "out");
            f = fopen(path, "wb"); if (!f || fwrite(ss, 1, (size_t)ssl, f) != (size_t)ssl) return 2; fclose(f);
            printf("%s_ok pkl=%llu skl=%llu ssl=%llu nonzero=%d untouched=%d/1\n",
                   is_a ? "derive_a" : "derive_b", pkl, skl, ssl, nonzero, u);
            munmap(b1, m1); munmap(b2, m2); free(ss);
            return (nonzero && u == 1) ? 0 : 7;
        }

        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x31 + i);
        init_random_number(&drng_algorithm, seed, sizeof(seed));

        void *b1, *b2, *b3, *b4;
        size_t m1, m2, m3, m4;
        unsigned char *pka = alloc_guarded((size_t)pkl, 0x00, &b1, &m1);
        unsigned char *ska = alloc_guarded((size_t)skl, 0x00, &b2, &m2);
        unsigned char *pkb = alloc_guarded((size_t)pkl, 0x00, &b3, &m3);
        unsigned char *skb = alloc_guarded((size_t)skl, 0x00, &b4, &m4);
        unsigned char sta[16], stb[16];
        unsigned char *ssa = calloc(1, (size_t)ssl);
        unsigned char *ssb = calloc(1, (size_t)ssl);
        if (!ssa || !ssb) return 2;

        unsigned long long pkal = SENTINEL, skal = SENTINEL, stal = SENTINEL;
        unsigned long long pkbl = SENTINEL, skbl = SENTINEL, stbl = SENTINEL;
        unsigned long long ssal = SENTINEL, ssbl = SENTINEL;

        if (kex_init_a(pka, &pkal, ska, &skal, sta, &stal) != 0) return 3;
        if (kex_init_b(pkb, &pkbl, skb, &skbl, stb, &stbl) != 0) return 4;
        if (kex_derive_ss_a(ska, skl, pkb, pkl, NULL, 0, NULL, 0, ssa, &ssal) != 0) return 5;
        if (kex_derive_ss_b(skb, skl, pka, pkl, NULL, 0, NULL, 0, ssb, &ssbl) != 0) return 6;

        int eq = (memcmp(ssa, ssb, (size_t)ssl) == 0);
        int nonzero = 0;
        for (unsigned long long i = 0; i < ssl; i++) {
            if (ssa[i] != 0) { nonzero = 1; break; }
        }
        int untouched = (pkal == SENTINEL) + (skal == SENTINEL) + (stal == SENTINEL) +
                        (pkbl == SENTINEL) + (skbl == SENTINEL) + (stbl == SENTINEL) +
                        (ssal == SENTINEL) + (ssbl == SENTINEL);

        printf("control_ok pkl=%llu skl=%llu ssl=%llu eq=%d nonzero=%d untouched_out_lens=%d/8\n",
               pkl, skl, ssl, eq, nonzero, untouched);
        munmap(b1, m1); munmap(b2, m2); munmap(b3, m3); munmap(b4, m4);
        free(ssa); free(ssb);
        return (eq && nonzero && untouched == 8) ? 0 : 7;
    }

    return 2;
}
EOF

# 3. Build helpers for all 7 configurations
COMMON_FLAGS="-std=gnu99 -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -DRADIX_64"

build_ref() {
    lvl=$1 out=$2 cflags=$3
    s=""
    for f in common/drng.c gf/bundle_fp2.c ec/bundle_ec.c ec/bundle_kps.c ec/bundle_xisog.c ec/bundle_xeval.c \
        ec/bundle_poly-mul.c ec/bundle_poly-redc.c ec/ec.c protocols/bundleprotocols.c ngccapi/KEX_AlgorithmInstance.c \
        "NIIKE-$lvl/precomp/torsion_constants.c" "NIIKE-$lvl/precomp/protocol_constants.c" \
        "NIIKE-$lvl/precomp/bundleprotocol_constants.c" "NIIKE-$lvl/gf/fp.c" "NIIKE-$lvl/gf/fp2.c" \
        "NIIKE-$lvl/ec/bundle_dac.c" "NIIKE-$lvl/protocols/bundleprotocols_internal.c"; do
        s="$s $R/$f"
    done
    # shellcheck disable=SC2086
    gcc $cflags $COMMON_FLAGS \
        -I"$R/NIIKE-$lvl/ngccapi/include" -I"$R/common/include" -I"$R/gf/include" -I"$R/NIIKE-$lvl/precomp/include" \
        -I"$R/NIIKE-$lvl/ec/include" -I"$R/ec/include" -I"$R/NIIKE-$lvl/protocols/include" -I"$R/protocols/include" \
        -o "$tmp/$out" "$tmp/drv.c" $s >"$tmp/cc_$out.log" 2>&1
}

build_opt() {
    lvl=$1 out=$2 cflags=$3
    gf_extra=""
    case "$lvl" in
        lv128) gf_extra="$O/NIIKE-lv128/gf/fp255.c $O/NIIKE-lv128/gf/fp255.S" ;;
        lv256) gf_extra="$O/NIIKE-lv256/gf/fp511.c $O/NIIKE-lv256/gf/fp511.S" ;;
        lv512) gf_extra="" ;;
    esac
    s=""
    for f in common/drng.c ec/bundle_ec.c ec/bundle_kps.c ec/bundle_xisog.c ec/bundle_xeval.c \
        ec/bundle_poly-mul.c ec/bundle_poly-redc.c ec/ec.c protocols/bundleprotocols.c ngccapi/KEX_AlgorithmInstance.c \
        "NIIKE-$lvl/precomp/torsion_constants.c" "NIIKE-$lvl/precomp/protocol_constants.c" \
        "NIIKE-$lvl/precomp/bundleprotocol_constants.c" "NIIKE-$lvl/gf/fp.c" "NIIKE-$lvl/gf/fp2.c" \
        "NIIKE-$lvl/gf/bundle_fp2.c" "NIIKE-$lvl/ec/bundle_dac.c" "NIIKE-$lvl/protocols/bundleprotocols_internal.c"; do
        s="$s $O/$f"
    done
    # shellcheck disable=SC2086
    gcc $cflags $COMMON_FLAGS \
        -I"$O/NIIKE-$lvl/ngccapi/include" -I"$O/common/include" -I"$O/NIIKE-$lvl/gf/include" -I"$O/NIIKE-$lvl/precomp/include" \
        -I"$O/NIIKE-$lvl/ec/include" -I"$O/ec/include" -I"$O/NIIKE-$lvl/protocols/include" -I"$O/protocols/include" \
        -o "$tmp/$out" "$tmp/drv.c" $s $gf_extra >"$tmp/cc_$out.log" 2>&1
}

build_add128() {
    out=$1 cflags=$2
    s=""
    for f in common/drng.c ec/v8ec.c ec/v8kps.c ec/v8xisog.c ec/v8xeval.c ec/v8poly-mul.c ec/v8poly-redc.c \
        ec/ec.c ec/kps.c ec/xisog.c ec/xeval.c ec/poly-mul.c ec/poly-redc.c ngccapi/KEX_AlgorithmInstance.c \
        NIIKE-lv128/precomp/torsion_constants.c NIIKE-lv128/precomp/protocol_constants.c \
        NIIKE-lv128/gf/fp.c NIIKE-lv128/gf/fp2.c NIIKE-lv128/gf/v8fp.c NIIKE-lv128/gf/v8fp2.c \
        NIIKE-lv128/ec/v8dac.c NIIKE-lv128/ec/dac.c NIIKE-lv128/protocols/v8protocols.c; do
        s="$s $A/$f"
    done
    # shellcheck disable=SC2086
    gcc $cflags -march=native $COMMON_FLAGS \
        -I"$A/NIIKE-lv128/ngccapi/include" -I"$A/common/include" -I"$A/NIIKE-lv128/gf/include" \
        -I"$A/NIIKE-lv128/precomp/include" -I"$A/NIIKE-lv128/ec/include" -I"$A/ec/include" \
        -I"$A/protocols/include" \
        -o "$tmp/$out" "$tmp/drv.c" $s >"$tmp/cc_$out.log" 2>&1
}

ASAN_LV128="-O2 -g -fsanitize=address -fno-omit-frame-pointer"
ASAN_FAST="-O0 -g -fsanitize=address -fno-omit-frame-pointer"
ASAN_BIG="-O0 -g -DNDEBUG -fsanitize=address -fno-omit-frame-pointer"
GUARD_BIG="-O0 -DNDEBUG"

# Compile in parallel (including shipped CMake GCC -std=gnu99 -DRADIX_64 build of Ref lv128)
if [ "$HAS_BMI2_ADX" -eq 1 ]; then
    build_ref lv128 ref128_asan "$ASAN_FAST" &
else
    build_ref lv128 ref128_asan "$ASAN_LV128" &
fi
build_ref lv256 ref256_asan "$ASAN_BIG" &
build_ref lv512 ref512_asan "$ASAN_BIG" &
build_opt lv512 opt512_asan "$ASAN_BIG" &
build_ref lv128 ref128_cmake "" &
build_ref lv128 ref128_guard "-O3" &
build_ref lv256 ref256_guard "$GUARD_BIG" &
build_ref lv512 ref512_guard "$GUARD_BIG" &
build_opt lv512 opt512_guard "$GUARD_BIG" &
if [ "$HAS_BMI2_ADX" -eq 1 ]; then
    build_opt lv128 opt128_asan "$ASAN_LV128" &
    build_opt lv256 opt256_asan "$ASAN_BIG" &
    build_opt lv128 opt128_guard "-O2" &
    build_opt lv256 opt256_guard "$GUARD_BIG" &
fi
if [ "$HAS_AVX512IFMA" -eq 1 ]; then
    build_add128 add128_asan "$ASAN_FAST" &
    build_add128 add128_guard "-O2" &
fi
wait

check_bin() {
    [ -x "$tmp/$1" ] || { cat "$tmp/cc_$1.log" >&2; bad "build failed: $1"; }
}
for b in ref128_asan ref256_asan ref512_asan opt512_asan ref128_cmake ref128_guard ref256_guard ref512_guard opt512_guard; do
    check_bin "$b"
done
if [ "$HAS_BMI2_ADX" -eq 1 ]; then
    for b in opt128_asan opt256_asan opt128_guard opt256_guard; do check_bin "$b"; done
fi
if [ "$HAS_AVX512IFMA" -eq 1 ]; then
    for b in add128_asan add128_guard; do check_bin "$b"; done
fi

ulimit -s 16384 2>/dev/null || true
ulimit -c 0 2>/dev/null || true

expect_asan() {
    bin=$1 mode=$2 pat1=$3 pat2=$4 label=$5
    set +e
    out=$(ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=0 "$tmp/$bin" "$mode" 2>&1)
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || bad "asan $label returned 0"
    printf '%s\n' "$out" | grep -q 'AddressSanitizer: heap-buffer-overflow' || {
        printf '%s\n' "$out" >&2
        bad "asan $label missing heap-buffer-overflow"
    }
    printf '%s\n' "$out" | grep -qE "$pat1" || {
        printf '%s\n' "$out" >&2
        bad "asan $label missing '$pat1'"
    }
    printf '%s\n' "$out" | grep -qE "$pat2" || {
        printf '%s\n' "$out" >&2
        bad "asan $label missing '$pat2'"
    }
    rline=$(printf '%s\n' "$out" | grep -m1 'READ of size')
    echo "asan $label: $rline"
}

expect_sigsegv() {
    bin=$1 mode=$2 label=$3
    set +e
    sh -c 'ulimit -c 0 2>/dev/null || true; "$1" "$2" >/dev/null 2>&1' _ "$tmp/$bin" "$mode" 2>/dev/null
    rc=$?
    set -e
    [ "$rc" -eq 139 ] || bad "guard $label expected SIGSEGV (exit 139), got exit $rc"
    echo "guard $label: SIGSEGV (exit 139)"
}

# 4. ASan checks (short pk on C-decoded builds; short sk across all configs)
expect_asan ref128_asan asan_short_pk_a_1 "READ of size 1 " "fp\.c:876" "ref128/pkb=1"
expect_asan ref128_asan asan_short_pk_b_m1 "READ of size 1 " "fp\.c:876" "ref128/pka=4159"
expect_asan ref128_asan asan_short_sk_a "READ of size 196 " "bundleprotocols\.c:259" "ref128/ska=195"
expect_asan ref128_asan asan_short_sk_b "READ of size 196 " "bundleprotocols\.c:259" "ref128/skb=195"

expect_asan ref256_asan asan_short_pk_a_m1 "READ of size 1 " "fp\.c:1279" "ref256/pkb=8959"
expect_asan ref256_asan asan_short_sk_a "READ of size 336 " "bundleprotocols\.c:259" "ref256/ska=335"

expect_asan ref512_asan asan_short_pk_a_m1 "READ of size 1 " "fp\.c:9096" "ref512/pkb=40999"
expect_asan ref512_asan asan_short_sk_a "READ of size 3036 " "bundleprotocols\.c:259" "ref512/ska=3035"

expect_asan opt512_asan asan_short_pk_a_m1 "READ of size 1 " "fp\.c:9096" "opt512/pkb=40999"
expect_asan opt512_asan asan_short_sk_a "READ of size 3036 " "bundleprotocols\.c:259" "opt512/ska=3035"

if [ "$HAS_BMI2_ADX" -eq 1 ]; then
    expect_asan opt128_asan asan_short_sk_a "READ of size 196 " "bundleprotocols\.c:259" "opt128/ska=195"
    expect_asan opt256_asan asan_short_sk_a "READ of size 336 " "bundleprotocols\.c:259" "opt256/ska=335"
fi
if [ "$HAS_AVX512IFMA" -eq 1 ]; then
    expect_asan add128_asan asan_short_pk_a_m1 "READ of size 1 " "fp\.c:876" "add128/pkb=4159"
    expect_asan add128_asan asan_short_sk_a "READ of size 196 " "v8protocols\.c:1081" "add128/ska=195"
fi

# 5. Non-ASan PROT_NONE guard-page checks (catches assembly fp255.S/fp511.S too)
expect_sigsegv ref128_cmake guard_short_pk_a "ref128(CMake)/pkb=4159"
expect_sigsegv ref128_cmake guard_short_sk_a "ref128(CMake)/ska=195"
expect_sigsegv ref128_guard guard_short_pk_b "ref128(-O3)/pka=4159"
expect_sigsegv ref256_guard guard_short_pk_a "ref256/pkb=8959"
expect_sigsegv ref512_guard guard_short_pk_a "ref512/pkb=40999"
expect_sigsegv opt512_guard guard_short_pk_a "opt512/pkb=40999"

if [ "$HAS_BMI2_ADX" -eq 1 ]; then
    expect_sigsegv opt128_guard guard_short_pk_a "opt128(fp255.S)/pkb=4159"
    expect_sigsegv opt128_guard guard_short_pk_b "opt128(fp255.S)/pka=4159"
    expect_sigsegv opt256_guard guard_short_pk_a "opt256(fp511.S)/pkb=8959"
fi
if [ "$HAS_AVX512IFMA" -eq 1 ]; then
    expect_sigsegv add128_guard guard_short_pk_a "add128(AVX512-IFMA)/pkb=4159"
fi

# 6. Full-length guard-page honest controls + 8 [out] length sentinel checks + ASan clean control
if [ "$HAS_BMI2_ADX" -eq 1 ]; then
    # Generate honest lv128 keypairs quickly via opt128_guard so all 4 ref128_guard checks run in 1 wave
    "$tmp/opt128_guard" control_init_a "$tmp" >"$tmp/ctrl_opt_ia" &
    "$tmp/opt128_guard" control_init_b "$tmp" >"$tmp/ctrl_opt_ib" &
    wait
    grep -q '^init_a_ok untouched=3/3$' "$tmp/ctrl_opt_ia" || bad "opt128 control_init_a failed"
    grep -q '^init_b_ok untouched=3/3$' "$tmp/ctrl_opt_ib" || bad "opt128 control_init_b failed"

    "$tmp/ref128_guard" control_init_a "$tmp" nosave >"$tmp/ctrl_ref128_ia" &
    "$tmp/ref128_guard" control_init_b "$tmp" nosave >"$tmp/ctrl_ref128_ib" &
    "$tmp/ref128_guard" control_derive_a "$tmp" ref >"$tmp/ctrl_ref128_da" &
    "$tmp/ref128_guard" control_derive_b "$tmp" ref >"$tmp/ctrl_ref128_db" &
    "$tmp/opt128_guard" control_derive_a "$tmp" opt >"$tmp/ctrl_opt_da" &
    "$tmp/opt128_guard" control_derive_b "$tmp" opt >"$tmp/ctrl_opt_db" &
    ASAN_CTRL_TAG=opt128_asan
    ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=0 \
        "$tmp/opt128_asan" control_derive_a "$tmp" asan >"$tmp/ctrl_asan" &
    if [ "$HAS_AVX512IFMA" -eq 1 ]; then
        "$tmp/add128_guard" control_sentinel >"$tmp/ctrl_add128" &
    fi
    wait
    grep -q '^derive_a_ok pkl=4160 skl=196 ssl=64 nonzero=1 untouched=1/1$' "$tmp/ctrl_opt_da" \
        || bad "opt128 control_derive_a failed"
    grep -q '^derive_b_ok pkl=4160 skl=196 ssl=64 nonzero=1 untouched=1/1$' "$tmp/ctrl_opt_db" \
        || bad "opt128 control_derive_b failed"
    cmp -s "$tmp/ssa_opt.bin" "$tmp/ssb_opt.bin" || bad "opt128 honest ssa != ssb"
    echo "control opt128_guard: control_ok pkl=4160 skl=196 ssl=64 eq=1 nonzero=1 untouched_out_lens=8/8"
else
    "$tmp/ref128_guard" control_init_a "$tmp" >"$tmp/ctrl_ref128_ia" &
    "$tmp/ref128_guard" control_init_b "$tmp" >"$tmp/ctrl_ref128_ib" &
    wait
    "$tmp/ref128_guard" control_derive_a "$tmp" ref >"$tmp/ctrl_ref128_da" &
    "$tmp/ref128_guard" control_derive_b "$tmp" ref >"$tmp/ctrl_ref128_db" &
    ASAN_CTRL_TAG=ref128_asan
    ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=0 \
        "$tmp/ref128_asan" control_derive_a "$tmp" asan >"$tmp/ctrl_asan" &
    if [ "$HAS_AVX512IFMA" -eq 1 ]; then
        "$tmp/add128_guard" control_sentinel >"$tmp/ctrl_add128" &
    fi
    wait
fi

grep -q '^init_a_ok untouched=3/3$' "$tmp/ctrl_ref128_ia" || bad "ref128 control_init_a failed"
grep -q '^init_b_ok untouched=3/3$' "$tmp/ctrl_ref128_ib" || bad "ref128 control_init_b failed"
grep -q '^derive_a_ok pkl=4160 skl=196 ssl=64 nonzero=1 untouched=1/1$' "$tmp/ctrl_ref128_da" \
    || bad "ref128 control_derive_a failed"
grep -q '^derive_b_ok pkl=4160 skl=196 ssl=64 nonzero=1 untouched=1/1$' "$tmp/ctrl_ref128_db" \
    || bad "ref128 control_derive_b failed"
grep -q '^derive_a_ok pkl=4160 skl=196 ssl=64 nonzero=1 untouched=1/1$' "$tmp/ctrl_asan" \
    || bad "$ASAN_CTRL_TAG control_derive_a failed"
cmp -s "$tmp/ssa_ref.bin" "$tmp/ssb_ref.bin" || bad "ref128 honest ssa != ssb"
cmp -s "$tmp/ssa_ref.bin" "$tmp/ssa_asan.bin" || bad "$ASAN_CTRL_TAG ssa != ref128 ssa"
echo "control ref128_guard: control_ok pkl=4160 skl=196 ssl=64 eq=1 nonzero=1 untouched_out_lens=8/8"
echo "control $ASAN_CTRL_TAG: $(cat "$tmp/ctrl_asan") eq_ref=1"

if [ "$HAS_AVX512IFMA" -eq 1 ]; then
    line=$(cat "$tmp/ctrl_add128")
    echo "control add128_guard: $line"
    printf '%s\n' "$line" | grep -q 'control_ok pkl=4160 skl=196 ssl=64 eq=1 nonzero=1 untouched_out_lens=8/8$' \
        || bad "control add128_guard failed: $line"
fi

configs_tested=4
[ "$HAS_BMI2_ADX" -eq 1 ] && configs_tested=$((configs_tested + 2))
[ "$HAS_AVX512IFMA" -eq 1 ] && configs_tested=$((configs_tested + 1))

echo "CONFIRMED $ID: tested $configs_tested/7 NIIKE configurations; kex_derive_ss_{a,b} ignore declared key lengths (ASan heap-buffer-overflow READ on truncated pk for C-decoded configs and sk across all $configs_tested tested configs, plus PROT_NONE guard-page SIGSEGV on PUBLICKEY_BYTES-1 across all $configs_tested tested configs including Opt assembly fp255.S/fp511.S and on ska=195 in CMake Ref lv128), while NIIKE-lv128 full-length guard-page and ASan controls succeed with all 8 [out] length pointers untouched"
exit 0
