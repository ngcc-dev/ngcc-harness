#!/usr/bin/env sh
# sign-32-8: UVW's uvw_hash_read (uvw.c:58-80) returns void and discards the
# status of contest helper auxfunc.c:pseudoXOF (:482-530), while sizing
# ctx->xof_len and both pseudoXOF allocations by max(msg_len, 65536).
#
# Checks:
#   1. Source audit across all six submitted UVW trees
#      ({Reference,Optimized}_Implementation/UVW-{128,256,512}): byte-identical
#      uvw.c:44-120, auxfunc.c:482-530, and SIG_AlgorithmInstance.c callers.
#   2. Unmodified vs patched Optimized_Implementation/UVW-128 builds
#      (-DUSE_API_PKC -O3 -march=native -mtune=native):
#      a) Unfaulted controls (unmodified and patched): sig_sign(m1) rc=0,
#         uvw_verify(m1)=1, uvw_verify(m2)=0.
#      b) Short-message --wrap=malloc failing pseudoXOF's 65567 B K allocation
#         (unmodified glibc heap, no poisoning): unmodified sig_sign returns
#         rc=0 with a signature rejected (0) by unfaulted uvw_verify, and
#         one-sided faulted uvw_verify rejects (0) an honest signature; patched
#         sig_sign and sig_verify return -1 (uvw_verify=0).
#      c) Natural two-sided RLIMIT_AS trigger (ZERO malloc wrapper) on 80 MiB
#         messages M1 (0x41...) != M2 (0x42...): unmodified signer (340 MiB)
#         fails pseudoXOF's 80 MiB+20 allocation, leaves OS-zeroed mmap memory
#         in xof_buf (s=0), and emits bit-identical signatures (rc=0) for M1
#         and M2; unfaulted uvw_verify rejects M1's signature on a short
#         message and a 310 MiB verifier rejects an honest signature on M2,
#         yet the 310 MiB verifier ACCEPTS (uvw_verify=1) M1's signature for
#         M2 != M1; patched signer (340 MiB) and verifier (310 MiB) return -1.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-32-8
CC=${CC:-gcc}

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
command -v python3 >/dev/null 2>&1 || { printf 'SKIP %s: python3 unavailable\n' "$ID" "python3"; exit 77; }

IMPL="$ROOT/sign-32/Implementations"
[ -d "$IMPL/Reference_Implementation/UVW-128" ] && [ -d "$IMPL/Optimized_Implementation/UVW-128" ] ||
    bad "UVW implementation trees not found under $ROOT/sign-32"

# 1. Source audit across all six submitted trees
python3 -B - "$IMPL" <<'PY' || bad "source audit failed"
import hashlib, pathlib, sys

impl = pathlib.Path(sys.argv[1])
uvw_hashes = set()
aux_hashes = set()
count = 0

expected_hash_init = {
    ("Reference_Implementation", "128"): [575, 617],
    ("Reference_Implementation", "256"): [554, 575],
    ("Reference_Implementation", "512"): [531, 552],
    ("Optimized_Implementation", "128"): [531, 552],
    ("Optimized_Implementation", "256"): [531, 552],
    ("Optimized_Implementation", "512"): [531, 552],
}

for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for lvl in ("128", "256", "512"):
        d = impl / fam / f"UVW-{lvl}"
        u_lines = (d / "uvw.c").read_text(encoding="utf-8", errors="replace").splitlines()
        a_text = (d / "auxfunc.c").read_text(encoding="utf-8", errors="replace")
        s_lines = (d / "SIG_AlgorithmInstance.c").read_text(encoding="utf-8", errors="replace").splitlines()

        chunk = "\n".join(u_lines[43:120])
        uvw_hashes.add(hashlib.sha256(chunk.encode()).hexdigest())
        aux_hashes.add(hashlib.sha256(a_text.encode()).hexdigest())

        assert "void uvw_hash_read(shake256_ctx *ctx, unsigned char *out, unsigned long long len)" in u_lines[57], f"{d}: uvw.c:58"
        assert "if (ctx->xof_len < 65536) ctx->xof_len = 65536;" in u_lines[61], f"{d}: uvw.c:62"
        assert "pseudoXOF(ctx->xof_len * 8, ctx->msg, xof_bits, ctx->xof_buf);" in u_lines[63], f"{d}: uvw.c:64"
        assert "pseudoXOF(new_len * 8, ctx->msg, xof_bits, ctx->xof_buf);" in u_lines[74], f"{d}: uvw.c:75"
        assert "cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);" in a_text, f"{d}: auxfunc.c:486"
        assert "K = (unsigned char *)malloc((output_len_bits + 255) / 8);" in a_text, f"{d}: auxfunc.c:493"
        assert "return MEMORY_ALLOCATION_FAILED;" in a_text, f"{d}: auxfunc.c OOM"

        hi = [i + 1 for i, l in enumerate(s_lines) if "uvw_hash_init(&ctx);" in l]
        assert hi == expected_hash_init[(fam, lvl)], f"{d}: hash_init lines {hi}"
        count += 1

assert count == 6 and len(uvw_hashes) == 1 and len(aux_hashes) == 1, "tree mismatch"
print("source: all 6 UVW trees ({Reference,Optimized}_Implementation/UVW-{128,256,512}) share byte-identical uvw.c:44-120 and auxfunc.c:482-530, discarding pseudoXOF status at uvw.c:64,75")
PY

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign32-hash-oom.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

SRC="$IMPL/Optimized_Implementation/UVW-128"
PAT="$tmp/patched_uvw"
cp -R "$SRC" "$PAT"

# Patch copy in $tmp to track ctx->error and propagate failures out of sig_sign/sig_verify
python3 -B - "$PAT" <<'PY' || bad "failed to patch UVW copy"
import pathlib, sys

d = pathlib.Path(sys.argv[1])

uh = (d / "uvw.h").read_text(encoding="utf-8")
old_struct = """    typedef struct {
        unsigned char *msg;
        unsigned long long msg_len;
        unsigned char *xof_buf;
        unsigned long long xof_len;
        unsigned long long xof_pos;
    } uvw_hash_ctx;"""
new_struct = """    typedef struct {
        unsigned char *msg;
        unsigned long long msg_len;
        unsigned char *xof_buf;
        unsigned long long xof_len;
        unsigned long long xof_pos;
        int error;
    } uvw_hash_ctx;"""
assert old_struct in uh, "uvw.h struct mismatch"
(d / "uvw.h").write_text(uh.replace(old_struct, new_struct, 1), encoding="utf-8")

uc = (d / "uvw.c").read_text(encoding="utf-8")
old_hash = """    void uvw_hash_init(shake256_ctx *ctx) {
        ctx->msg = NULL;
        ctx->msg_len = 0;
        ctx->xof_buf = NULL;
        ctx->xof_len = 0;
        ctx->xof_pos = 0;
    }

    void uvw_hash_update(shake256_ctx *ctx, const unsigned char *data, unsigned long long len) {
        ctx->msg = realloc(ctx->msg, ctx->msg_len + len);
        memcpy(ctx->msg + ctx->msg_len, data, len);
        ctx->msg_len += len;
    }

    void uvw_hash_read(shake256_ctx *ctx, unsigned char *out, unsigned long long len) {
        if (!ctx->xof_buf) {
            unsigned long long xof_bits = (unsigned long long)(ctx->msg_len) * 8;
            ctx->xof_len = (xof_bits + 7) / 8;
            if (ctx->xof_len < 65536) ctx->xof_len = 65536;
            ctx->xof_buf = malloc(ctx->xof_len);
            pseudoXOF(ctx->xof_len * 8, ctx->msg, xof_bits, ctx->xof_buf);
            ctx->xof_pos = 0;
        }
        if (ctx->xof_pos + len <= ctx->xof_len) {
            memcpy(out, ctx->xof_buf + ctx->xof_pos, len);
            ctx->xof_pos += len;
        } else {
            unsigned long long new_len = ctx->xof_len * 2;
            while (new_len < ctx->xof_pos + len) new_len *= 2;
            ctx->xof_buf = realloc(ctx->xof_buf, new_len);
            unsigned long long xof_bits = (unsigned long long)(ctx->msg_len) * 8;
            pseudoXOF(new_len * 8, ctx->msg, xof_bits, ctx->xof_buf);
            memcpy(out, ctx->xof_buf + ctx->xof_pos, len);
            ctx->xof_pos += len;
            ctx->xof_len = new_len;
        }
    }"""
new_hash = """    void uvw_hash_init(shake256_ctx *ctx) {
        ctx->msg = NULL;
        ctx->msg_len = 0;
        ctx->xof_buf = NULL;
        ctx->xof_len = 0;
        ctx->xof_pos = 0;
        ctx->error = 0;
    }

    void uvw_hash_update(shake256_ctx *ctx, const unsigned char *data, unsigned long long len) {
        if (ctx->error) return;
        unsigned char *nb = realloc(ctx->msg, ctx->msg_len + len);
        if (!nb) { ctx->error = 1; return; }
        ctx->msg = nb;
        memcpy(ctx->msg + ctx->msg_len, data, len);
        ctx->msg_len += len;
    }

    void uvw_hash_read(shake256_ctx *ctx, unsigned char *out, unsigned long long len) {
        if (ctx->error) { memset(out, 0, len); return; }
        if (!ctx->xof_buf) {
            unsigned long long xof_bits = (unsigned long long)(ctx->msg_len) * 8;
            ctx->xof_len = (xof_bits + 7) / 8;
            if (ctx->xof_len < 65536) ctx->xof_len = 65536;
            ctx->xof_buf = malloc(ctx->xof_len);
            if (!ctx->xof_buf ||
                pseudoXOF(ctx->xof_len * 8, ctx->msg, xof_bits, ctx->xof_buf) != 0) {
                ctx->error = 1;
                memset(out, 0, len);
                return;
            }
            ctx->xof_pos = 0;
        }
        if (ctx->xof_pos + len <= ctx->xof_len) {
            memcpy(out, ctx->xof_buf + ctx->xof_pos, len);
            ctx->xof_pos += len;
        } else {
            unsigned long long new_len = ctx->xof_len * 2;
            while (new_len < ctx->xof_pos + len) new_len *= 2;
            unsigned char *nb = realloc(ctx->xof_buf, new_len);
            if (!nb) { ctx->error = 1; memset(out, 0, len); return; }
            ctx->xof_buf = nb;
            unsigned long long xof_bits = (unsigned long long)(ctx->msg_len) * 8;
            if (pseudoXOF(new_len * 8, ctx->msg, xof_bits, ctx->xof_buf) != 0) {
                ctx->error = 1;
                memset(out, 0, len);
                return;
            }
            memcpy(out, ctx->xof_buf + ctx->xof_pos, len);
            ctx->xof_pos += len;
            ctx->xof_len = new_len;
        }
    }"""
assert old_hash in uc, "uvw.c hash block mismatch"
uc = uc.replace(old_hash, new_hash, 1)

old_loop = """    while (written < len) {
        shake256_read(ctx, &val, 1);"""
new_loop = """    while (written < len) {
        shake256_read(ctx, &val, 1);
        if (ctx->error) break;"""
assert old_loop in uc, "uvw.c hash_to_vf3 mismatch"
uc = uc.replace(old_loop, new_loop, 1)

old_vfy = """    vf3_e *s; hash_to_vf3(ctx, &s, param.n - param.k);

    mf3_e *rt = mf3_alloc(param.k, param.n - param.k);"""
new_vfy = """    vf3_e *s; hash_to_vf3(ctx, &s, param.n - param.k);
    if (ctx->error) { vf3_free(s); return false; }

    mf3_e *rt = mf3_alloc(param.k, param.n - param.k);"""
assert old_vfy in uc, "uvw.c uvw_verify mismatch"
uc = uc.replace(old_vfy, new_vfy, 1)
(d / "uvw.c").write_text(uc, encoding="utf-8")

sc = (d / "SIG_AlgorithmInstance.c").read_text(encoding="utf-8")
old_sign = """    uvw_signature sign = uvw_sign(sk_obj, &ctx);
    serialize_sn(sn, &sign);
    *sn_len_bytes = sn_serialized_size(&sign.param);
    uvw_hash_free(&ctx);
    uvw_free_signature(sign);
    uvw_free_secret_key(sk_obj);
    return 0;"""
new_sign = """    uvw_signature sign = uvw_sign(sk_obj, &ctx);
    int failed = ctx.error;
    if (!failed) {
        serialize_sn(sn, &sign);
        *sn_len_bytes = sn_serialized_size(&sign.param);
    } else {
        *sn_len_bytes = 0;
    }
    uvw_hash_free(&ctx);
    uvw_free_signature(sign);
    uvw_free_secret_key(sk_obj);
    return failed ? -1 : 0;"""
old_svfy = """    int result = uvw_verify(pk_obj, &ctx, sn_obj) ? 0 : -1;
    uvw_hash_free(&ctx);
    uvw_free_public_key(pk_obj);
    uvw_free_signature(sn_obj);
    return 0;"""
new_svfy = """    int result = uvw_verify(pk_obj, &ctx, sn_obj) ? 0 : -1;
    int failed = ctx.error;
    uvw_hash_free(&ctx);
    uvw_free_public_key(pk_obj);
    uvw_free_signature(sn_obj);
    return (failed || result != 0) ? -1 : 0;"""
assert old_sign in sc and old_svfy in sc, "SIG_AlgorithmInstance.c mismatch"
sc = sc.replace(old_sign, new_sign, 1).replace(old_svfy, new_svfy, 1)
(d / "SIG_AlgorithmInstance.c").write_text(sc, encoding="utf-8")
PY

# Write C test driver (compiled once with -DWRAP_MALLOC and once without)
cat <<'EOF' >"$tmp/drv.c"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include "SIG_AlgorithmInstance.h"
#include "uvw.h"

DRNG_ctx drng_algorithm;

#ifdef WRAP_MALLOC
static size_t g_fail_size = 0;
static int g_fail_active = 0;
static int g_fail_count = 0;

void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n)
{
    if (g_fail_active && n == g_fail_size) {
        g_fail_count++;
        return NULL;
    }
    return __real_malloc(n);
}
#endif

static int g_last_verify = -1;
bool __real_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign);
bool __wrap_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign)
{
    bool ok = __real_uvw_verify(pk, ctx, sign);
    g_last_verify = ok ? 1 : 0;
    return ok;
}

static void write_bin(const char *path, const unsigned char *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(buf, 1, len, f) != len) {
        fprintf(stderr, "write failed: %s\n", path);
        exit(2);
    }
    fclose(f);
}

static void read_bin(const char *path, unsigned char *buf, size_t len)
{
    FILE *f = fopen(path, "rb");
    if (!f || fread(buf, 1, len, f) != len) {
        fprintf(stderr, "read failed: %s\n", path);
        exit(2);
    }
    fclose(f);
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *dir = argv[2];
    char path[512];

    unsigned long long pkl = sig_get_pk_len_bytes();
    unsigned long long skl = sig_get_sk_len_bytes();
    unsigned long long snl = sig_get_sn_len_bytes();

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48] = {0};
        seed[0] = 6;
        init_random_number(&drng_algorithm, seed, sizeof seed);
        unsigned char *pk = malloc((size_t)pkl);
        unsigned char *sk = malloc((size_t)skl);
        if (!pk || !sk) return 2;
        unsigned long long pl = pkl, sl = skl;
        if (sig_keygen(pk, &pl, sk, &sl) != 0) return 2;
        snprintf(path, sizeof path, "%s/pk.bin", dir); write_bin(path, pk, (size_t)pkl);
        snprintf(path, sizeof path, "%s/sk.bin", dir); write_bin(path, sk, (size_t)skl);
        printf("GEN pkl=%llu skl=%llu snl=%llu\n", pl, sl, snl);
        return 0;
    }

    unsigned char *pk = malloc((size_t)pkl);
    unsigned char *sk = malloc((size_t)skl);
    unsigned char *sn = malloc((size_t)snl);
    if (!pk || !sk || !sn) return 2;
    snprintf(path, sizeof path, "%s/pk.bin", dir); read_bin(path, pk, (size_t)pkl);
    snprintf(path, sizeof path, "%s/sk.bin", dir); read_bin(path, sk, (size_t)skl);

    unsigned char m1[] = "uvw_short_message_one";
    unsigned char m2[] = "uvw_short_message_two";

#ifdef WRAP_MALLOC
    if (strcmp(mode, "short_ctl") == 0 && argc == 4) {
        unsigned char seed[48];
        memset(seed, 0x22, sizeof seed);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        unsigned long long sl = snl;
        int rc = sig_sign(sk, skl, m1, sizeof(m1) - 1, sn, &sl);
        write_bin(argv[3], sn, (size_t)snl);
        g_last_verify = -1;
        int vr1 = sig_verify(pk, pkl, sn, sl, m1, sizeof(m1) - 1);
        int v1 = g_last_verify;
        g_last_verify = -1;
        int vr2 = sig_verify(pk, pkl, sn, sl, m2, sizeof(m2) - 1);
        int v2 = g_last_verify;
        printf("SHORT_CTL rc_sign=%d vr1=%d v1=%d vr2=%d v2=%d\n", rc, vr1, v1, vr2, v2);
        return 0;
    }

    if (strcmp(mode, "short_sign_oom") == 0) {
        unsigned char seed[48];
        memset(seed, 0x25, sizeof seed);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        unsigned long long sl = snl;
        g_fail_size = 65567;
        g_fail_active = 1;
        g_fail_count = 0;
        int rc = sig_sign(sk, skl, m1, sizeof(m1) - 1, sn, &sl);
        g_fail_active = 0;
        int faults = g_fail_count;
        int v1 = -1, v2 = -1;
        if (rc == 0) {
            g_last_verify = -1;
            sig_verify(pk, pkl, sn, sl, m1, sizeof(m1) - 1);
            v1 = g_last_verify;
            g_last_verify = -1;
            sig_verify(pk, pkl, sn, sl, m2, sizeof(m2) - 1);
            v2 = g_last_verify;
        }
        printf("SHORT_SIGN_OOM rc_sign=%d faults=%d unfaulted_v1=%d unfaulted_v2=%d\n",
               rc, faults, v1, v2);
        return 0;
    }

    if (strcmp(mode, "short_vfy_oom") == 0 && argc == 4) {
        read_bin(argv[3], sn, (size_t)snl);
        g_fail_size = 65567;
        g_fail_active = 1;
        g_fail_count = 0;
        g_last_verify = -1;
        int rc = sig_verify(pk, pkl, sn, snl, m1, sizeof(m1) - 1);
        g_fail_active = 0;
        printf("SHORT_VFY_OOM rc_vfy=%d faults=%d uvw_verify=%d\n",
               rc, g_fail_count, g_last_verify);
        return 0;
    }
#else
    if (strcmp(mode, "rlim_sign") == 0 && argc == 6) {
        int fill = atoi(argv[3]);
        unsigned long long lim_mib = strtoull(argv[4], NULL, 10);
        const char *out_path = argv[5];
        size_t mlen = 80ULL * 1024 * 1024;
        unsigned char *bigm = malloc(mlen);
        if (!bigm) return 2;
        memset(bigm, fill, mlen);

        unsigned char seed[48];
        memset(seed, 0x33, sizeof seed);
        init_random_number(&drng_algorithm, seed, sizeof seed);

        struct rlimit rl = { lim_mib * 1024ULL * 1024ULL, lim_mib * 1024ULL * 1024ULL };
        if (setrlimit(RLIMIT_AS, &rl) != 0) { perror("setrlimit"); return 3; }

        unsigned long long sl = snl;
        int rc = sig_sign(sk, skl, bigm, mlen, sn, &sl);
        if (rc == 0) write_bin(out_path, sn, (size_t)snl);
        printf("RLIM_SIGN fill=0x%02X lim=%lluMiB rc_sign=%d snl=%llu\n", fill, lim_mib, rc, sl);
        return 0;
    }

    if (strcmp(mode, "rlim_vfy") == 0 && argc == 6) {
        int fill = atoi(argv[3]);
        unsigned long long lim_mib = strtoull(argv[4], NULL, 10);
        const char *in_path = argv[5];
        read_bin(in_path, sn, (size_t)snl);

        size_t mlen = 80ULL * 1024 * 1024;
        unsigned char *bigm = malloc(mlen);
        if (!bigm) return 2;
        memset(bigm, fill, mlen);

        struct rlimit rl = { lim_mib * 1024ULL * 1024ULL, lim_mib * 1024ULL * 1024ULL };
        if (setrlimit(RLIMIT_AS, &rl) != 0) { perror("setrlimit"); return 3; }

        g_last_verify = -1;
        int rc = sig_verify(pk, pkl, sn, snl, bigm, mlen);
        printf("RLIM_VFY fill=0x%02X lim=%lluMiB rc_vfy=%d uvw_verify=%d\n",
               fill, lim_mib, rc, g_last_verify);
        return 0;
    }

    if (strcmp(mode, "short_vfy") == 0 && argc == 4) {
        read_bin(argv[3], sn, (size_t)snl);
        g_last_verify = -1;
        int rc = sig_verify(pk, pkl, sn, snl, m1, sizeof(m1) - 1);
        printf("SHORT_VFY rc_vfy=%d uvw_verify=%d\n", rc, g_last_verify);
        return 0;
    }
#endif

    return 2;
}
EOF

build_uvw() {
    dir=$1; out=$2; mode_flag=$3; wrap_flag=$4
    # shellcheck disable=SC2086
    "$CC" -DUSE_API_PKC -O3 -march=native -mtune=native -w -std=gnu11 $mode_flag \
        -I"$dir" -I"$dir/fq_arithmetic" \
        "$wrap_flag" \
        "$tmp/drv.c" \
        "$dir/SIG_AlgorithmInstance.c" "$dir/uvw.c" "$dir/gauss.c" \
        "$dir/auxfunc.c" "$dir/drng.c" \
        "$dir/fq_arithmetic/vf3.c" "$dir/fq_arithmetic/mf3.c" "$dir/fq_arithmetic/dp.c" \
        -lm -o "$tmp/$out" >"$tmp/cc_$out.log" 2>&1
}

build_uvw "$SRC" unmod_wrap "-DWRAP_MALLOC" "-Wl,--wrap=malloc,--wrap=uvw_verify" & p1=$!
build_uvw "$PAT" pat_wrap   "-DWRAP_MALLOC" "-Wl,--wrap=malloc,--wrap=uvw_verify" & p2=$!
build_uvw "$SRC" unmod_rlim ""              "-Wl,--wrap=uvw_verify"               & p3=$!
build_uvw "$PAT" pat_rlim   ""              "-Wl,--wrap=uvw_verify"               & p4=$!
rc1=0; wait "$p1" || rc1=$?
rc2=0; wait "$p2" || rc2=$?
rc3=0; wait "$p3" || rc3=$?
rc4=0; wait "$p4" || rc4=$?
[ "$rc1" = 0 ] && [ "$rc2" = 0 ] && [ "$rc3" = 0 ] && [ "$rc4" = 0 ] || {
    cat "$tmp"/cc_*.log 2>/dev/null || true
    bad "UVW-128 build failed (rc=$rc1/$rc2/$rc3/$rc4)"
}

# Generate one deterministic UVW-128 key pair
"$tmp/unmod_rlim" gen "$tmp" >"$tmp/gen.out" 2>/dev/null || bad "UVW-128 keygen failed"
cat "$tmp/gen.out"

# Phase A: run independent signing and control checks in parallel
"$tmp/unmod_wrap" short_ctl      "$tmp" "$tmp/sn_honest.bin" >"$tmp/a_ctl_u.out" 2>/dev/null & a1=$!
"$tmp/pat_wrap"   short_ctl      "$tmp" "$tmp/sn_patctl.bin" >"$tmp/a_ctl_p.out" 2>/dev/null & a2=$!
"$tmp/unmod_wrap" short_sign_oom "$tmp"                      >"$tmp/a_soom_u.out" 2>"$tmp/a_soom_u.err" & a3=$!
"$tmp/pat_wrap"   short_sign_oom "$tmp"                      >"$tmp/a_soom_p.out" 2>"$tmp/a_soom_p.err" & a4=$!
"$tmp/unmod_rlim" rlim_sign      "$tmp" 65 340 "$tmp/sn_m1.bin"  >"$tmp/a_rs1.out" 2>"$tmp/a_rs1.err" & a5=$!
"$tmp/unmod_rlim" rlim_sign      "$tmp" 66 340 "$tmp/sn_m2.bin"  >"$tmp/a_rs2.out" 2>"$tmp/a_rs2.err" & a6=$!
"$tmp/pat_rlim"   rlim_sign      "$tmp" 65 340 "$tmp/sn_rpat.bin" >"$tmp/a_rsp.out" 2>"$tmp/a_rsp.err" & a7=$!
for pid in "$a1" "$a2" "$a3" "$a4" "$a5" "$a6" "$a7"; do
    wait "$pid" || bad "phase A worker failed"
done

# Phase B: run verification checks in parallel
"$tmp/unmod_wrap" short_vfy_oom "$tmp" "$tmp/sn_honest.bin" >"$tmp/b_voom_u.out" 2>"$tmp/b_voom_u.err" & b1=$!
"$tmp/pat_wrap"   short_vfy_oom "$tmp" "$tmp/sn_honest.bin" >"$tmp/b_voom_p.out" 2>"$tmp/b_voom_p.err" & b2=$!
"$tmp/unmod_rlim" rlim_vfy      "$tmp" 66 310 "$tmp/sn_m1.bin"     >"$tmp/b_rv_cross.out" 2>"$tmp/b_rv_cross.err" & b3=$!
"$tmp/unmod_rlim" rlim_vfy      "$tmp" 66 310 "$tmp/sn_honest.bin" >"$tmp/b_rv_one.out"   2>"$tmp/b_rv_one.err"   & b4=$!
"$tmp/unmod_rlim" short_vfy     "$tmp" "$tmp/sn_m1.bin"            >"$tmp/b_sv_unf.out"   2>/dev/null             & b5=$!
"$tmp/pat_rlim"   rlim_vfy      "$tmp" 66 310 "$tmp/sn_m1.bin"     >"$tmp/b_rv_pat.out"   2>"$tmp/b_rv_pat.err"   & b6=$!
for pid in "$b1" "$b2" "$b3" "$b4" "$b5" "$b6"; do
    wait "$pid" || bad "phase B worker failed"
done

# Validate unfaulted controls
ctl_u=$(cat "$tmp/a_ctl_u.out")
ctl_p=$(cat "$tmp/a_ctl_p.out")
printf 'control (unmodified): %s\n' "$ctl_u"
printf 'control (patched):    %s\n' "$ctl_p"
printf '%s\n' "$ctl_u" | grep -Fq 'rc_sign=0 vr1=0 v1=1 vr2=0 v2=0' || bad "unmodified control failed: $ctl_u"
printf '%s\n' "$ctl_p" | grep -Fq 'rc_sign=0 vr1=0 v1=1 vr2=-1 v2=0' || bad "patched control failed: $ctl_p"

# Validate short-message 65567 B K OOM (--wrap=malloc)
soom_u=$(cat "$tmp/a_soom_u.out")
soom_p=$(cat "$tmp/a_soom_p.out")
voom_u=$(cat "$tmp/b_voom_u.out")
voom_p=$(cat "$tmp/b_voom_p.out")
printf 'short OOM 65567 B (unmod sign): %s\n' "$soom_u"
printf 'short OOM 65567 B (unmod vfy):  %s\n' "$voom_u"
printf 'short OOM 65567 B (patch sign): %s\n' "$soom_p"
printf 'short OOM 65567 B (patch vfy):  %s\n' "$voom_p"
printf '%s\n' "$soom_u" | grep -Fq 'rc_sign=0 faults=1 unfaulted_v1=0 unfaulted_v2=0' || bad "unmod short sign OOM unexpected: $soom_u"
printf '%s\n' "$voom_u" | grep -Fq 'rc_vfy=0 faults=1 uvw_verify=0' || bad "unmod short vfy OOM unexpected: $voom_u"
printf '%s\n' "$soom_p" | grep -Fq 'rc_sign=-1 faults=1 unfaulted_v1=-1 unfaulted_v2=-1' || bad "patched short sign OOM unexpected: $soom_p"
printf '%s\n' "$voom_p" | grep -Fq 'rc_vfy=-1 faults=1 uvw_verify=0' || bad "patched short vfy OOM unexpected: $voom_p"

# Validate natural two-sided RLIMIT_AS trigger (ZERO malloc wrapper) on 80 MiB M1 != M2
rs1=$(cat "$tmp/a_rs1.out")
rs2=$(cat "$tmp/a_rs2.out")
rsp=$(cat "$tmp/a_rsp.out")
rv_cross=$(cat "$tmp/b_rv_cross.out")
rv_one=$(cat "$tmp/b_rv_one.out")
sv_unf=$(cat "$tmp/b_sv_unf.out")
rv_pat=$(cat "$tmp/b_rv_pat.out")

cmp -s "$tmp/sn_m1.bin" "$tmp/sn_m2.bin" && sig_eq=1 || sig_eq=0
grep -Fq 'Memory allocation failed' "$tmp/a_rs1.err" || bad "RLIMIT_AS signer M1 did not fail inside auxfunc.c:pseudoXOF"
grep -Fq 'Memory allocation failed' "$tmp/a_rs2.err" || bad "RLIMIT_AS signer M2 did not fail inside auxfunc.c:pseudoXOF"
grep -Fq 'Memory allocation failed' "$tmp/b_rv_cross.err" || bad "RLIMIT_AS verifier did not fail inside auxfunc.c:pseudoXOF"

printf 'RLIMIT_AS 80 MiB (unmod sign M1): %s\n' "$rs1"
printf 'RLIMIT_AS 80 MiB (unmod sign M2): %s (sig_M1_eq_sig_M2=%d)\n' "$rs2" "$sig_eq"
printf 'RLIMIT_AS 80 MiB (unmod vfy sig_M1 on M2):     %s\n' "$rv_cross"
printf 'RLIMIT_AS 80 MiB (unmod vfy honest on M2):     %s\n' "$rv_one"
printf 'RLIMIT_AS 80 MiB (unfaulted vfy sig_M1 short): %s\n' "$sv_unf"
printf 'RLIMIT_AS 80 MiB (patch sign M1):              %s\n' "$rsp"
printf 'RLIMIT_AS 80 MiB (patch vfy sig_M1 on M2):     %s\n' "$rv_pat"

printf '%s\n' "$rs1"      | grep -Fq 'rc_sign=0 ' || bad "RLIMIT_AS unmod sign M1 failed: $rs1"
printf '%s\n' "$rs2"      | grep -Fq 'rc_sign=0 ' || bad "RLIMIT_AS unmod sign M2 failed: $rs2"
[ "$sig_eq" = 1 ] || bad "RLIMIT_AS signatures for 80 MiB M1 != M2 were not bit-identical"
printf '%s\n' "$rv_cross" | grep -Fq 'rc_vfy=0 uvw_verify=1' || bad "two-sided RLIMIT_AS cross-message accept failed: $rv_cross"
printf '%s\n' "$rv_one"   | grep -Fq 'uvw_verify=0' || bad "one-sided RLIMIT_AS verifier unexpectedly accepted honest sig: $rv_one"
printf '%s\n' "$sv_unf"   | grep -Fq 'uvw_verify=0' || bad "unfaulted verifier unexpectedly accepted s=0 sig: $sv_unf"
printf '%s\n' "$rsp"      | grep -Fq 'rc_sign=-1 ' || bad "patched RLIMIT_AS signer did not return -1: $rsp"
printf '%s\n' "$rv_pat"   | grep -Fq 'rc_vfy=-1 uvw_verify=0' || bad "patched RLIMIT_AS verifier did not return -1: $rv_pat"

printf 'ATTACK %s UVW-128 CONFIRMED: uvw_hash_read discards pseudoXOF OOM (65567 B --wrap=malloc gives rc=0 rejected by unfaulted uvw_verify); under two-sided RLIMIT_AS (340/310 MiB, zero malloc wrapper) on 80 MiB M1 != M2, sig_sign emits bit-identical s=0 signatures (rc=0) accepted (uvw_verify=1) on M2 != M1, while unfaulted, one-sided, and patched controls reject/return -1\n' "$ID"
exit 0
