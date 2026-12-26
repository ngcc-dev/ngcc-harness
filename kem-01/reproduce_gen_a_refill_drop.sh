#!/bin/sh
# kem-01-9: Across all 12 submitted Aigis-Enc+ trees (gen_a.c in Reference and
# AArch64; genmatrix.c in AVX2 and NEON), poly_uniform_seed() computes
# `off = len & 0x3` (always 0 since KDF128RATE = 32) instead of `len % 3` in
# both USE_NICCS_API and USE_SM3, silently dropping 2 unconsumed bytes on every
# Loop-2 refill after pass 1 and diverging from Algorithm 11 (spec PDF pp. 18, 21).
# The loop body also indexes buf[len - off + 1] (unreachable dead code for
# KDF128RATE = 32).
#
# Verifies:
#   1. Source presence of both defective USE_NICCS_API and USE_SM3 blocks in
#      all 12 submitted trees.
#   2. USE_NICCS_API 1,000-seed sweep (4,000 quarters/level) + official 10 KAT
#      keypairs (KAT_KEM.c "seed" DRNG) across Reference (and AVX2 when host CPU
#      supports avx2/bmi2/popcnt/aes):
#      - Control: 0 mismatches whenever loop2 <= 1; 100% mismatch when loop2 >= 2.
#      - Official KATs (KAT_KEM.c 64-byte "seed" DRNG): 9/10 diverge at
#        Aigis-Enc+-I, 0/10 at II, 1/10 at III.
#      - Ref == AVX2 byte-for-byte on all KAT and sweep seeds.
#   3. Unmodified Reference gen_a.c compiled with -DUSE_SM3 (linked to a minimal
#      SM3-256 counter-mode backend using shipped auxfunc.c sm3hash) exhibits
#      the exact same Loop-2 divergence.
#   4. Full KEM cross-interoperability (200 sessions/level) between shipped
#      Reference and an Algorithm-11-fixed peer: self controls 200/200, while
#      cross-interop fails at all 3 levels (~65-69% at I, ~1% at II, ~4-6% at III).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}" || exit 2

ID=kem-01-9
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc_kem01_9.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

IMPL="kem-01/Implementations"

# 1. Source verification across all 12 trees (both USE_NICCS_API and USE_SM3 blocks)
for n in I II III; do
    for pair in \
        "Reference_Implementation:gen_a.c" \
        "Additional_Implementation/aarch64:gen_a.c" \
        "Optimized_Implementation/avx2:genmatrix.c" \
        "Additional_Implementation/neon:genmatrix.c"; do
        arch="${pair%%:*}"
        fname="${pair#*:}"
        f="$IMPL/$arch/Aigis-Enc+-$n/$fname"
        c1="$(grep -Fc 'off = len & 0x3;' "$f")"
        c2="$(grep -Fc 'buf[i] = buf[len - off + 1];' "$f")"
        [ "$c1" -eq 2 ] && [ "$c2" -eq 2 ] ||
            { echo "NOT CONFIRMED $ID: $f expected 2 defective blocks, got ($c1, $c2)"; exit 1; }
    done
done
echo "source: all 12 Aigis-Enc+ trees contain off = len & 0x3 and buf[len - off + 1] in both USE_NICCS_API and USE_SM3"

# Driver for USE_NICCS_API (1,000-seed sweep + official 10 KAT keypairs)
cat <<'EOF' > "$WORK/drv_niccs.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "hashkdf.h"
#include "drng.h"
#include "api.h"

DRNG_ctx drng_algorithm;

#ifdef AVX2_BUILD
#include "genmatrix.h"
#else
#include "gen_a.h"
#endif

static int alg11_quarter(uint16_t *r, int n, const uint8_t *seed, int seedbytes, int *loop2_iters) {
    /* Algorithm-11 carry-fixed rejection sampler on the identical kdf_squeezeblocks
     * schedule (Loop 1: 3-block = 96B calls, 96 % 3 == 0; Loop 2: 1-block = 32B calls
     * preserving the len % 3 leftover bytes across refills), while independently
     * counting how many Loop-2 passes the shipped implementation takes. */
    kdfstate ctx;
    kdf_init(&ctx, seed, seedbytes);
    uint8_t buf[3 * KDF128RATE + 4];
    int len = 3 * KDF128RATE;
    int cur = 0;

    while (cur + 21 < n) {
        kdf_squeezeblocks(buf, 3, &ctx);
        for (int pos = 0; pos + 3 <= len && cur < n; pos += 3) {
            uint16_t v0 = (uint16_t)((buf[pos] | ((uint16_t)buf[pos + 1] << 8)) & 0xfffu);
            uint16_t v1 = (uint16_t)((buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4));
            if (v0 < PARAM_Q && cur < n) r[cur++] = v0;
            if (v1 < PARAM_Q && cur < n) r[cur++] = v1;
        }
    }
    while (cur < n) {
        int off = len % 3;
        for (int i = 0; i < off; i++) buf[i] = buf[len - off + i];
        kdf_squeezeblocks(&buf[off], 1, &ctx);
        len = off + KDF128RATE;
        for (int pos = 0; pos + 3 <= len && cur < n; pos += 3) {
            uint16_t v0 = (uint16_t)((buf[pos] | ((uint16_t)buf[pos + 1] << 8)) & 0xfffu);
            uint16_t v1 = (uint16_t)((buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4));
            if (v0 < PARAM_Q && cur < n) r[cur++] = v0;
            if (v1 < PARAM_Q && cur < n) r[cur++] = v1;
        }
    }

    /* Count Loop-2 iterations of the shipped 96-byte + 32-byte schedule on the same stream */
    kdf_init(&ctx, seed, seedbytes);
    int sc = 0, l2 = 0;
    while (sc + 21 < n) {
        kdf_squeezeblocks(buf, 3, &ctx);
        for (int pos = 0; pos + 3 <= 3 * KDF128RATE && sc < n; pos += 3) {
            uint16_t v0 = (uint16_t)((buf[pos] | ((uint16_t)buf[pos + 1] << 8)) & 0xfffu);
            uint16_t v1 = (uint16_t)((buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4));
            if (v0 < PARAM_Q && sc < n) sc++;
            if (v1 < PARAM_Q && sc < n) sc++;
        }
    }
    while (sc < n) {
        l2++;
        kdf_squeezeblocks(buf, 1, &ctx);
        for (int pos = 0; pos + 3 <= KDF128RATE && sc < n; pos += 3) {
            uint16_t v0 = (uint16_t)((buf[pos] | ((uint16_t)buf[pos + 1] << 8)) & 0xfffu);
            uint16_t v1 = (uint16_t)((buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4));
            if (v0 < PARAM_Q && sc < n) sc++;
            if (v1 < PARAM_Q && sc < n) sc++;
        }
    }
    *loop2_iters = l2;
    return 0;
}

static void alg11_gen_a(poly *a, const uint8_t *seed, int l2_out[4]) {
    int qn = PARAM_N / 4;
    uint8_t buf[SEED_BYTES + 1];
    memcpy(buf, seed, SEED_BYTES);
    for (int i = 0; i < 4; i++) {
        buf[SEED_BYTES] = (uint8_t)i;
        alg11_quarter((uint16_t *)(a->coeffs + i * qn), qn, buf, SEED_BYTES + 1, &l2_out[i]);
    }
}

int main(int argc, char **argv) {
    const char *dump_path = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : NULL;
    FILE *df = dump_path ? fopen(dump_path, "wb") : NULL;

    /* 1. 1,000-seed sweep */
    int ctrl_cnt = 0, ctrl_mm = 0, trig_cnt = 0, trig_mm = 0, polys_div = 0;
    uint8_t seed[SEED_BYTES];
    poly a_sub, a_ref;
    int l2[4];
    int qn = PARAM_N / 4;

    for (int s = 0; s < 1000; s++) {
        memset(seed, 0, sizeof(seed));
        seed[0] = (uint8_t)(s & 0xff);
        seed[1] = (uint8_t)((s >> 8) & 0xff);
        seed[2] = (uint8_t)(0xA0 + PARAMS);
        gen_a(&a_sub, seed);
        alg11_gen_a(&a_ref, seed, l2);
        if (df) fwrite(a_sub.coeffs, sizeof(int16_t), PARAM_N, df);
        int poly_diff = 0;
        for (int q = 0; q < 4; q++) {
            int diff = memcmp(a_sub.coeffs + q * qn, a_ref.coeffs + q * qn, (size_t)qn * sizeof(int16_t)) != 0;
            if (diff) poly_diff = 1;
            if (l2[q] <= 1) {
                ctrl_cnt++;
                if (diff) ctrl_mm++;
            } else {
                trig_cnt++;
                if (diff) trig_mm++;
            }
        }
        if (poly_diff) polys_div++;
    }

    /* 2. Official 10 KAT keypairs (exact KAT_KEM.c "seed" DRNG sequence) */
    DRNG_ctx drng_seed;
    unsigned char nonce[64], kat_seed[64], buf[2 * SEED_BYTES];
    for (int i = 0; i < 16; i++) memcpy(nonce + 4 * i, "seed", 4);
    init_random_number(&drng_seed, nonce, 64);

    int kat_div = 0;
    for (int i = 0; i < 10; i++) {
        get_random_number(&drng_seed, kat_seed, 64 * 8);
        init_random_number(&drng_algorithm, kat_seed, 64);
        /* owcpa_keypair calls randombytes(buf, SEED_BYTES) -> get_random_number(&drng_algorithm, ...)
         * then Hash2(buf, buf, SEED_BYTES); publicseed = buf + SEED_BYTES */
        get_random_number(&drng_algorithm, buf, SEED_BYTES * 8);
        Hash2(buf, buf, SEED_BYTES);
        gen_a(&a_sub, buf + SEED_BYTES);
        alg11_gen_a(&a_ref, buf + SEED_BYTES, l2);
        if (df) fwrite(a_sub.coeffs, sizeof(int16_t), PARAM_N, df);
        if (memcmp(a_sub.coeffs, a_ref.coeffs, sizeof(a_sub.coeffs)) != 0) kat_div++;
    }
    if (df) fclose(df);

    printf("ctrl(l2<=1)=%d(mm=%d) trig(l2>=2)=%d(mm=%d) polys_div=%d/1000 kat_div=%d/10\n",
           ctrl_cnt, ctrl_mm, trig_cnt, trig_mm, polys_div, kat_div);
    return 0;
}
EOF

# Driver for unmodified Reference gen_a.c compiled with -DUSE_SM3
cat <<'EOF' > "$WORK/drv_sm3.c"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "gen_a.h"
#include "sm3kdf.h"
#include "auxfunc.h"

void kdf128_absorb(sm3kdf_ctx *state, const uint8_t *input, int inputByteLen) {
    memset(state, 0, sizeof(*state));
    if (inputByteLen > 500) inputByteLen = 500;
    memcpy(state->buf, input, (size_t)inputByteLen);
    state->pos = (unsigned int)inputByteLen;
    state->cnt = 1;
}

void kdf128_squeezeblocks(uint8_t *output, int nblocks, sm3kdf_ctx *state) {
    for (int b = 0; b < nblocks; b++) {
        uint8_t msg[512];
        memcpy(msg, state->buf, state->pos);
        msg[state->pos + 0] = (uint8_t)((state->cnt >> 24) & 0xffu);
        msg[state->pos + 1] = (uint8_t)((state->cnt >> 16) & 0xffu);
        msg[state->pos + 2] = (uint8_t)((state->cnt >> 8) & 0xffu);
        msg[state->pos + 3] = (uint8_t)(state->cnt & 0xffu);
        state->cnt++;
        sm3hash(256, msg, (unsigned long long)(state->pos + 4) * 8ULL, output + b * 32);
    }
}

static void alg11_sm3_quarter(uint16_t *r, int n, const uint8_t *seed, int seedbytes, int *loop2_iters) {
    sm3kdf_ctx ctx;
    kdf128_absorb(&ctx, seed, seedbytes);
    uint8_t stream[4096];
    int s_len = 0, s_pos = 0, cur = 0;
    while (cur < n) {
        while (s_len - s_pos < 3) {
            int rem = s_len - s_pos;
            if (rem > 0) memmove(stream, stream + s_pos, (size_t)rem);
            s_len = rem;
            s_pos = 0;
            kdf128_squeezeblocks(stream + s_len, 1, &ctx);
            s_len += 32;
        }
        uint16_t v0 = (uint16_t)((stream[s_pos] | ((uint16_t)stream[s_pos + 1] << 8)) & 0xfffu);
        uint16_t v1 = (uint16_t)((stream[s_pos + 1] >> 4) | ((uint16_t)stream[s_pos + 2] << 4));
        s_pos += 3;
        if (v0 < PARAM_Q && cur < n) r[cur++] = v0;
        if (v1 < PARAM_Q && cur < n) r[cur++] = v1;
    }

    kdf128_absorb(&ctx, seed, seedbytes);
    uint8_t buf[96];
    int sc = 0, l2 = 0;
    while (sc + 21 < n) {
        kdf128_squeezeblocks(buf, 3, &ctx);
        for (int pos = 0; pos + 3 <= 96 && sc < n; pos += 3) {
            uint16_t v0 = (uint16_t)((buf[pos] | ((uint16_t)buf[pos + 1] << 8)) & 0xfffu);
            uint16_t v1 = (uint16_t)((buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4));
            if (v0 < PARAM_Q && sc < n) sc++;
            if (v1 < PARAM_Q && sc < n) sc++;
        }
    }
    while (sc < n) {
        l2++;
        kdf128_squeezeblocks(buf, 1, &ctx);
        for (int pos = 0; pos + 3 <= 32 && sc < n; pos += 3) {
            uint16_t v0 = (uint16_t)((buf[pos] | ((uint16_t)buf[pos + 1] << 8)) & 0xfffu);
            uint16_t v1 = (uint16_t)((buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4));
            if (v0 < PARAM_Q && sc < n) sc++;
            if (v1 < PARAM_Q && sc < n) sc++;
        }
    }
    *loop2_iters = l2;
}

int main(void) {
    int ctrl_cnt = 0, ctrl_mm = 0, trig_cnt = 0, trig_mm = 0, polys_div = 0;
    uint8_t seed[SEED_BYTES], qseed[SEED_BYTES + 1];
    poly a_sub, a_ref;
    int qn = PARAM_N / 4;

    for (int s = 0; s < 1000; s++) {
        memset(seed, 0, sizeof(seed));
        seed[0] = (uint8_t)(s & 0xff);
        seed[1] = (uint8_t)((s >> 8) & 0xff);
        seed[2] = (uint8_t)(0x50 + PARAMS);
        gen_a(&a_sub, seed);
        memcpy(qseed, seed, SEED_BYTES);
        int poly_diff = 0;
        for (int q = 0; q < 4; q++) {
            int l2 = 0;
            qseed[SEED_BYTES] = (uint8_t)q;
            alg11_sm3_quarter((uint16_t *)(a_ref.coeffs + q * qn), qn, qseed, SEED_BYTES + 1, &l2);
            int diff = memcmp(a_sub.coeffs + q * qn, a_ref.coeffs + q * qn, (size_t)qn * sizeof(int16_t)) != 0;
            if (diff) poly_diff = 1;
            if (l2 <= 1) {
                ctrl_cnt++;
                if (diff) ctrl_mm++;
            } else {
                trig_cnt++;
                if (diff) trig_mm++;
            }
        }
        if (poly_diff) polys_div++;
    }
    printf("ctrl(l2<=1)=%d(mm=%d) trig(l2>=2)=%d(mm=%d) polys_div=%d/1000\n",
           ctrl_cnt, ctrl_mm, trig_cnt, trig_mm, polys_div);
    return 0;
}
EOF

# Driver for full KEM cross-interop (submitted vs Algorithm-11-fixed gen_a.c)
cat <<'EOF' > "$WORK/drv_interop.c"
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long long (*len_fn)(void);
typedef int (*kg_fn)(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
typedef int (*enc_fn)(const unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
typedef int (*dec_fn)(const unsigned char *, unsigned long long, const unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
typedef void (*seed_fn)(const unsigned char *, unsigned long long);

typedef struct {
    void *h;
    len_fn pk_len, sk_len, ct_len, ss_len;
    kg_fn keygen;
    enc_fn enc;
    dec_fn dec;
    seed_fn reseed;
} kem_api;

static void load_kem(kem_api *api, const char *path) {
    api->h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!api->h) { fprintf(stderr, "dlopen(%s): %s\n", path, dlerror()); exit(2); }
    api->pk_len = (len_fn)dlsym(api->h, "kem_get_pk_len_bytes");
    api->sk_len = (len_fn)dlsym(api->h, "kem_get_sk_len_bytes");
    api->ct_len = (len_fn)dlsym(api->h, "kem_get_ct_len_bytes");
    api->ss_len = (len_fn)dlsym(api->h, "kem_get_ss_len_bytes");
    api->keygen = (kg_fn)dlsym(api->h, "kem_keygen");
    api->enc    = (enc_fn)dlsym(api->h, "kem_enc");
    api->dec    = (dec_fn)dlsym(api->h, "kem_dec");
    api->reseed = (seed_fn)dlsym(api->h, "witness_reseed");
    if (!api->pk_len || !api->keygen || !api->enc || !api->dec || !api->reseed) {
        fprintf(stderr, "dlsym failed on %s\n", path);
        exit(2);
    }
}

static int run_pair(kem_api *kg_peer, kem_api *enc_peer, int sessions, int tag) {
    unsigned long long pk_l = kg_peer->pk_len(), sk_l = kg_peer->sk_len();
    unsigned long long ct_l = kg_peer->ct_len(), ss_l = kg_peer->ss_len();
    /* Pad sk by 64 bytes before base to prevent unrelated kem-01-2 pre-key read on rejection */
    unsigned char *pk = (unsigned char *)calloc(pk_l + 64, 1);
    unsigned char *sk_raw = (unsigned char *)calloc(sk_l + 128, 1);
    unsigned char *sk = sk_raw + 64;
    unsigned char *ct = (unsigned char *)calloc(ct_l + 64, 1);
    unsigned char *ss1 = (unsigned char *)calloc(ss_l + 64, 1);
    unsigned char *ss2 = (unsigned char *)calloc(ss_l + 64, 1);
    int ok = 0;

    for (int i = 0; i < sessions; i++) {
        unsigned char s1[64], s2[64];
        memset(s1, 0, sizeof(s1));
        memset(s2, 0, sizeof(s2));
        s1[0] = (uint8_t)(i & 0xff); s1[1] = (uint8_t)(i >> 8); s1[2] = (uint8_t)tag;
        s2[0] = (uint8_t)(i & 0xff); s2[1] = (uint8_t)(i >> 8); s2[2] = (uint8_t)(tag + 0x55);
        kg_peer->reseed(s1, 64);
        unsigned long long pkl = pk_l, skl = sk_l, ctl = ct_l, ssl1 = ss_l, ssl2 = ss_l;
        if (kg_peer->keygen(pk, &pkl, sk, &skl) != 0) exit(2);
        enc_peer->reseed(s2, 64);
        if (enc_peer->enc(pk, pkl, ss1, &ssl1, ct, &ctl) != 0) exit(2);
        if (kg_peer->dec(sk, skl, ct, ctl, ss2, &ssl2) != 0) exit(2);
        if (memcmp(ss1, ss2, (size_t)ss_l) == 0) ok++;
    }
    free(pk); free(sk_raw); free(ct); free(ss1); free(ss2);
    return ok;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    kem_api sub, fix;
    load_kem(&sub, argv[1]);
    load_kem(&fix, argv[2]);
    const int N = 200;
    int sub_self = run_pair(&sub, &sub, N, 1);
    int fix_self = run_pair(&fix, &fix, N, 2);
    int sub_fix  = run_pair(&sub, &fix, N, 3);
    int fix_sub  = run_pair(&fix, &sub, N, 4);
    printf("sub_self=%d/%d fix_self=%d/%d subKG+fixENC=%d/%d fixKG+subENC=%d/%d\n",
           sub_self, N, fix_self, N, sub_fix, N, fix_sub, N);
    dlclose(sub.h);
    dlclose(fix.h);
    return (sub_self == N && fix_self == N && sub_fix < N && fix_sub < N) ? 0 : 1;
}
EOF

cat <<'EOF' > "$WORK/kem_shim.c"
#include "drng.h"
DRNG_ctx drng_algorithm;
void witness_reseed(const unsigned char *seed, unsigned long long len) {
    init_random_number(&drng_algorithm, seed, len);
}
EOF

patch_gen_a() {
    src="$1"
    dst="$2"
    python3 -B - "$src" "$dst" <<'PY'
import sys
s = open(sys.argv[1], "r", encoding="utf-8").read()
assert s.count("off = len & 0x3;") == 2
assert s.count("buf[i] = buf[len - off + 1];") == 2
s = s.replace("off = len & 0x3;", "off = len % 3;")
s = s.replace("buf[i] = buf[len - off + 1];", "buf[i] = buf[len - off + i];")
open(sys.argv[2], "w", encoding="utf-8").write(s)
PY
}

"$CC" -O2 -w -o "$WORK/drv_interop" "$WORK/drv_interop.c" -ldl

avx2_ok=1
for f in avx2 bmi2 popcnt aes; do
    grep -qw "$f" /proc/cpuinfo 2>/dev/null || avx2_ok=0
done

check_sweep_line() {
    label="$1"
    line="$2"
    expect_kat="$3"
    echo "$label: $line"
    echo "$line" | grep -Fq '(mm=0) ' ||
        { echo "NOT CONFIRMED $ID: $label non-zero control mismatch"; exit 1; }
    trig="$(printf '%s\n' "$line" | sed -n 's/.*trig(l2>=2)=\([0-9]*\)(mm=\([0-9]*\)).*/\1:\2/p')"
    tc="${trig%%:*}"
    tm="${trig#*:}"
    [ -n "$tc" ] && [ "$tc" -gt 0 ] && [ "$tc" = "$tm" ] ||
        { echo "NOT CONFIRMED $ID: $label trigger mismatch ($trig)"; exit 1; }
    if [ "$expect_kat" != "none" ]; then
        echo "$line" | grep -Fq "kat_div=$expect_kat/10" ||
            { echo "NOT CONFIRMED $ID: $label expected kat_div=$expect_kat/10"; exit 1; }
    fi
}

for p in 1 2 3; do
    n="$(echo I II III | cut -d' ' -f"$p")"
    d="$IMPL/Reference_Implementation/Aigis-Enc+-$n"
    case "$p" in
        1) ekat=9 ;;
        2) ekat=0 ;;
        3) ekat=1 ;;
    esac

    # Reference USE_NICCS_API sweep + official 10 KAT keypairs
    "$CC" -O2 -w -I"$d" -I"$d/kat_test" -DPARAMS="$p" -DUSE_NICCS_API \
        -o "$WORK/ref_niccs_$p" "$WORK/drv_niccs.c" \
        "$d/gen_a.c" "$d/hashkdf.c" "$d/fips202.c" "$d/kat_test/auxfunc.c" \
        "$d/kat_test/drng.c" "$d/kat_test/rng.c"
    line="$("$WORK/ref_niccs_$p" "$WORK/ref_a_$p.bin")"
    check_sweep_line "Ref USE_NICCS_API Aigis-Enc+-$n" "$line" "$ekat"

    # Reference USE_SM3 sweep on unmodified gen_a.c
    "$CC" -O2 -w -I"$d" -I"$d/kat_test" -DPARAMS="$p" -DUSE_SM3 \
        -o "$WORK/ref_sm3_$p" "$WORK/drv_sm3.c" "$d/gen_a.c" "$d/kat_test/auxfunc.c"
    line="$("$WORK/ref_sm3_$p")"
    check_sweep_line "Ref USE_SM3 Aigis-Enc+-$n" "$line" "none"

    # Full KEM cross-interop (submitted vs Algorithm-11-fixed gen_a.c; compile shared objects once)
    patch_gen_a "$d/gen_a.c" "$WORK/gen_a_fix_$p.c"
    od="$WORK/kem_o_$p"
    mkdir -p "$od"
    KFLAGS="-O2 -fPIC -w -I$d -I$d/kat_test -DPARAMS=$p -DUSE_NICCS_API"
    objs=""
    for src in "$WORK/kem_shim.c" "$d/cbd.c" "$d/fips202.c" "$d/poly.c" "$d/reduce.c" \
               "$d/precomp.c" "$d/ntt.c" "$d/polyvec.c" "$d/owcpa.c" "$d/kem.c" \
               "$d/verify.c" "$d/hashkdf.c" "$d/pack.c" "$d/kat_test/auxfunc.c" \
               "$d/kat_test/KEM_AlgorithmInstance.c" "$d/kat_test/drng.c" "$d/kat_test/rng.c"; do
        obj="$od/$(basename "$src" .c).o"
        "$CC" $KFLAGS -c "$src" -o "$obj"
        objs="$objs $obj"
    done
    "$CC" $KFLAGS -shared -Wl,-Bsymbolic -o "$WORK/sub_$p.so" $objs "$d/gen_a.c"
    "$CC" $KFLAGS -shared -Wl,-Bsymbolic -o "$WORK/fix_$p.so" $objs "$WORK/gen_a_fix_$p.c"
    iline="$("$WORK/drv_interop" "$WORK/sub_$p.so" "$WORK/fix_$p.so")" ||
        { echo "NOT CONFIRMED $ID: KEM cross-interop check failed at Aigis-Enc+-$n"; exit 1; }
    echo "Ref KEM interop Aigis-Enc+-$n: $iline"

    # AVX2 USE_NICCS_API sweep + byte-for-byte identity with Reference
    if [ "$avx2_ok" = 1 ]; then
        da="$IMPL/Optimized_Implementation/avx2/Aigis-Enc+-$n"
        "$CC" -O2 -mavx2 -mbmi2 -mpopcnt -maes -Wno-incompatible-pointer-types -w \
            -I"$da" -DPARAMS="$p" -DUSE_NICCS_API -DAVX2_BUILD \
            -o "$WORK/avx_niccs_$p" "$WORK/drv_niccs.c" \
            "$da/genmatrix.c" "$da/hashkdf.c" "$da/fips202.c" "$da/auxfunc.c" \
            "$da/drng.c" "$da/rng.c"
        aline="$("$WORK/avx_niccs_$p" "$WORK/avx_a_$p.bin")"
        check_sweep_line "AVX2 USE_NICCS_API Aigis-Enc+-$n" "$aline" "$ekat"
        cmp -s "$WORK/ref_a_$p.bin" "$WORK/avx_a_$p.bin" ||
            { echo "NOT CONFIRMED $ID: Ref vs AVX2 gen_a mismatch at Aigis-Enc+-$n"; exit 1; }
    fi
done

if [ "$avx2_ok" = 1 ]; then
    echo "Ref_vs_AVX2_gen_a: byte-identical across all 1,000 sweep seeds and 10 KAT seeds at all 3 levels"
else
    echo "note: AVX2/BMI2/POPCNT/AES unavailable on this CPU; Reference USE_NICCS_API, USE_SM3, KEM interop, and 12-tree source check stand"
fi

echo "ATTACK $ID CONFIRMED: poly_uniform_seed() drops 2 leftover bytes per Loop-2 refill across all 12 trees (USE_NICCS_API and USE_SM3), diverging from Algorithm 11 on 9/10 official level-I and 1/10 level-III KATs and breaking KEM interop against Algorithm-11-fixed peers at all 3 levels"
exit 0
