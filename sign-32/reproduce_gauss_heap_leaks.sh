#!/bin/sh
# sign-32-9 (GitHub #476): UVW leaks megabytes of unzeroed secret matrix
# buffers per keygen and signature in gauss.c, dec_z (5/6 trees), and uvw_sign.
#
# Checks:
#   1. Source audit across all 6 submitted UVW trees
#      ({Reference,Optimized}_Implementation/UVW-{128,256,512}):
#      - byte-identical gauss.c (LF SHA-256 0300330f...): free() instead of
#        vf3_free() at :63-64, unfreed extend at :89-111;
#      - dec_z singular retry leaks ai/x/p/pt in 5/6 trees (Ref 128/256/512
#        and Opt 256/512, uvw.c SHA-256 a0dcfde5...; Opt UVW-128 frees them);
#      - uvw_sign unconditionally leaks s1, s2, s1e2hyt (9 allocs: 1,712 /
#        3,312 / 6,608 B) across all 6/6 trees;
#      - vf3_free/mf3_free never zeroize memory;
#      - exact closed-form minimum leak calculation for UVW-128/256/512.
#   2. Live allocation-tracking runs (Opt UVW-128, -O3 -march=native -mtune=native
#      -DUSE_API_PKC, malloc/calloc/realloc/free/uvw_verify wrapped):
#      - Unit tests inv_sing_64 (258 allocs / 6,168 B) and gj_tr_64 (256 /
#        2,048 B) vs 0/0 when gauss.c is patched;
#      - Public API sig_keygen: 25,800 allocs / 15,686,400 B (non-zero bytes
#        retained on heap) vs 0/0 when gauss.c is patched;
#      - Public API sig_sign (uvw_verify=1): >= 13,323,248 B leaked with
#        non-zero secret bytes retained vs exact 9 allocs / 1,712 B when only
#        gauss.c is patched (and 0/0 when uvw_sign s1/s2/s1e2hyt are also freed);
#      - dec_z 16x32 forced-retry unit test (gauss.c patched): Ref UVW-128 leaks
#        47 allocs / 1,480 B vs 0/0 on Opt UVW-128.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-32-9
CC=${CC:-gcc}

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

for t in "$CC" python3; do
    command -v "$t" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$t"; exit 77; }
done

IMPL="$ROOT/sign-32/Implementations"
[ -d "$IMPL/Optimized_Implementation/UVW-128" ] && [ -d "$IMPL/Reference_Implementation/UVW-128" ] ||
    bad "UVW implementation trees not found"

# 1. Source audit and exact closed-form leak calculation across all 6 trees
python3 -B - "$IMPL" <<'PY' || bad "source audit failed"
import hashlib, pathlib, sys

impl = pathlib.Path(sys.argv[1])
gauss_hashes = set()
uvw_5_hashes = set()

for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for lvl in ("128", "256", "512"):
        d = impl / fam / f"UVW-{lvl}"
        g_raw = (d / "gauss.c").read_bytes()
        gauss_hashes.add(hashlib.sha256(g_raw).hexdigest())
        g_lines = g_raw.decode("utf-8").splitlines()
        assert "vf3_e *transform_row = transform ? vf3_alloc(mat->n_row) : NULL;" in g_lines[51]
        assert "vf3_e *result_row = vf3_alloc(mat->n_col);" in g_lines[52]
        assert "free(result_row);" in g_lines[63]
        assert "if (transform) free(transform_row);" in g_lines[64]
        assert "mf3_e *extend = mf3_alloc(mat->n_row, mat->n_col * 2);" in g_lines[88]
        assert "mf3_free(extend)" not in "\n".join(g_lines[88:])

        u_raw = (d / "uvw.c").read_bytes()
        u_txt = u_raw.decode("utf-8")
        # s1, s2, s1e2hyt allocated in uvw_sign and never freed in all 6 trees
        assert "vf3_e *s1 = vf3_alloc(" in u_txt
        assert "vf3_e *s2 = vf3_alloc(" in u_txt
        assert "vf3_e *s1e2hyt = vf3_alloc(" in u_txt
        assert "vf3_free(s1)" not in u_txt
        assert "vf3_free(s2)" not in u_txt
        assert "vf3_free(s1e2hyt)" not in u_txt

        if fam == "Optimized_Implementation" and lvl == "128":
            assert "mf3_free(b);\n            mf3_free(ai);\n            vf3_free(x);\n            dp_free(p);\n            dp_free(pt);" in u_txt
        else:
            uvw_5_hashes.add(hashlib.sha256(u_raw).hexdigest())
            assert "if (!ai_result) {\n            mf3_free(b);\n            continue;" in u_txt

        vf3_txt = (d / "fq_arithmetic" / "vf3.c").read_text(encoding="utf-8")
        mf3_txt = (d / "fq_arithmetic" / "mf3.c").read_text(encoding="utf-8")
        assert "void vf3_free(vf3_e *e) {\n  free(e->r0);\n  free(e->r1);\n  free(e);\n}" in vf3_txt
        assert "void mf3_free(mf3_e *m) {\n  vf3_array_free(m->rows, m->n_row);\n  free(m);\n}" in mf3_txt

assert len(gauss_hashes) == 1
g_sha = next(iter(gauss_hashes))
assert g_sha == "0300330fb16efddaf3b4e3324408e7413ce432a4fa233faf094eddcc9a90a0c3", g_sha
assert len(uvw_5_hashes) == 1
u5_sha = next(iter(uvw_5_hashes))
assert u5_sha.startswith("a0dcfde5"), u5_sha

# Verify exact minimum byte leak formulas (64-bit platform: sizeof(vf3_e)=32, sizeof(mf3_e)=24, sizeof(dp_e)=16)
def vf3_planes(L):
    alloc = 1 + (L - 1) // 64
    return 2 * alloc * 8

def vf3_total(L):
    return 32 + vf3_planes(L)

def mf3_total(r, c):
    return 24 + r * (32 + vf3_planes(c))

def dp_total(L):
    return 16 + vf3_total(L) + L * 8

def gj_leak(r, c, has_tr=False):
    # r full-rank pivots, each leaks result_row planes (+ transform_row planes if has_tr)
    return r * (vf3_planes(c) + (vf3_planes(r) if has_tr else 0))

def inv_leak(d):
    return mf3_total(d, 2 * d) + gj_leak(d, 2 * d, False)

# Parameters (n, k, k1, k2)
params = {
    "UVW-128": (9700, 4850, 3250, 1600),
    "UVW-256": (19200, 9600, 6433, 3167),
    "UVW-512": (39000, 19500, 13066, 6434),
}
expected_kg = {"UVW-128": 15686400, "UVW-256": 61281600, "UVW-512": 253115840}
expected_sn = {"UVW-128": 13323248, "UVW-256": 51923216, "UVW-512": 213221232}
expected_rt = {"UVW-128": 2837400,  "UVW-256": 10762536, "UVW-512": 43601384}
expected_s1 = {"UVW-128": 1712,     "UVW-256": 3312,     "UVW-512": 6608}

for name, (n, k, k1, k2) in params.items():
    r1 = n // 2 - k1
    r2 = n // 2 - k2
    # Keygen calls mf3_is_row_full_rank twice each on h_x (r1 x n/2), h_y (r1 x n/2), h_z (r2 x n/2)
    kg = 2 * gj_leak(r1, n // 2) + 2 * gj_leak(r1, n // 2) + 2 * gj_leak(r2, n // 2)
    # Sign (0 retries): gauss.c leaks inverse_matrix(r2) in dec_z + inverse_matrix(r1) in dec_xy;
    # uvw_sign unconditionally leaks s1, s2, s1e2hyt on top of that
    s1_leak = vf3_total(r1) + vf3_total(r2) + vf3_total(r1)
    sn_gauss = inv_leak(r2) + inv_leak(r1)
    # Extra dec_z singular retry leak of ai/x/p/pt in 5/6 trees (on top of gauss.c inverse_matrix(r2))
    rt = mf3_total(r2, r2) + vf3_total(n // 2) + 2 * dp_total(n // 2)
    assert kg == expected_kg[name], f"{name} kg={kg}"
    assert sn_gauss == expected_sn[name], f"{name} sn_gauss={sn_gauss}"
    assert rt == expected_rt[name], f"{name} rt={rt}"
    assert s1_leak == expected_s1[name], f"{name} s1={s1_leak}"

print(
    f"source: 6/6 gauss.c identical ({g_sha[:8]}), 5/6 uvw.c dec_z retry leak ({u5_sha[:8]}; Opt UVW-128 frees), "
    "6/6 uvw_sign leaks s1/s2/s1e2hyt (1,712/3,312/6,608 B); min leaks match 14.96-241.39 MiB/kg, 12.71-203.34 MiB/sig"
)
PY

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign32-gauss-leaks.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

# Create patched copies in $tmp
OPT128="$IMPL/Optimized_Implementation/UVW-128"
REF128="$IMPL/Reference_Implementation/UVW-128"
PAT_G="$tmp/opt128_pat_gauss"
PAT_ALL="$tmp/opt128_pat_all"
REF_PAT_G="$tmp/ref128_pat_gauss"
cp -R "$OPT128" "$PAT_G"
cp -R "$OPT128" "$PAT_ALL"
cp -R "$REF128" "$REF_PAT_G"

python3 -B - "$PAT_G" "$PAT_ALL" "$REF_PAT_G" <<'PY' || bad "patching temp copies failed"
import pathlib, sys

def patch_gauss(d):
    p = pathlib.Path(d) / "gauss.c"
    txt = p.read_text(encoding="utf-8")
    txt2 = txt.replace(
        "        free(result_row);\n        if (transform) free(transform_row);",
        "        vf3_free(result_row);\n        if (transform) vf3_free(transform_row);",
        1,
    )
    txt2 = txt2.replace(
        "        vf3_free(dummy);\n        mf3_free(result);\n        // TIMING_END();\n        return true;\n    } else {\n        mf3_free(result);",
        "        vf3_free(dummy);\n        mf3_free(result);\n        mf3_free(extend);\n        // TIMING_END();\n        return true;\n    } else {\n        mf3_free(result);\n        mf3_free(extend);",
        1,
    )
    assert txt2 != txt and txt2.count("mf3_free(extend);") == 2 and "vf3_free(result_row);" in txt2
    p.write_text(txt2, encoding="utf-8")

for d in sys.argv[1:]:
    patch_gauss(d)

# Also free s1, s2, s1e2hyt in PAT_ALL
up = pathlib.Path(sys.argv[2]) / "uvw.c"
ut = up.read_text(encoding="utf-8")
ut2 = ut.replace(
    "    vf3_free(fe);\n    vf3_free(f);\n\n    return sign;",
    "    vf3_free(fe);\n    vf3_free(f);\n    vf3_free(s1);\n    vf3_free(s2);\n    vf3_free(s1e2hyt);\n\n    return sign;",
    1,
)
assert ut2 != ut
up.write_text(ut2, encoding="utf-8")
PY

# Shared allocation tracker + unit & API driver
cat > "$tmp/leak_drv.c" <<'EOF'
#include "SIG_AlgorithmInstance.h"
#include "uvw.h"
#include "gauss.h"
#include "drng.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

DRNG_ctx drng_algorithm;

void *__real_malloc(size_t sz);
void *__real_calloc(size_t nm, size_t sz);
void *__real_realloc(void *ptr, size_t sz);
void __real_free(void *ptr);
bool __real_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign);

static int g_verify_last = -1;
bool __wrap_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign) {
    bool r = __real_uvw_verify(pk, ctx, sign);
    g_verify_last = r ? 1 : 0;
    return r;
}

typedef struct {
    void *ptr;
    size_t sz;
    unsigned char state; /* 0=empty, 1=occupied, 2=tombstone */
} slot_t;

#define HT_BITS 18
#define HT_CAP  (1u << HT_BITS)
#define HT_MASK (HT_CAP - 1u)
static slot_t g_ht[HT_CAP];
static size_t g_live = 0;
static int g_track = 0;
static int g_overflow = 0;

static inline size_t ptr_hash(void *p) {
    uintptr_t x = (uintptr_t)p;
    x ^= x >> 17;
    x *= (uintptr_t)0xed5ad4bbULL;
    x ^= x >> 11;
    return (size_t)(x & HT_MASK);
}

static void rec_add(void *p, size_t sz) {
    if (!p) return;
    size_t h = ptr_hash(p);
    size_t first_tomb = HT_CAP;
    for (size_t step = 0; step < HT_CAP; step++) {
        size_t idx = (h + step) & HT_MASK;
        if (g_ht[idx].state == 0) {
            size_t dst = (first_tomb != HT_CAP) ? first_tomb : idx;
            g_ht[dst].ptr = p;
            g_ht[dst].sz = sz;
            g_ht[dst].state = 1;
            g_live++;
            return;
        }
        if (g_ht[idx].state == 2 && first_tomb == HT_CAP) {
            first_tomb = idx;
        } else if (g_ht[idx].state == 1 && g_ht[idx].ptr == p) {
            g_ht[idx].sz = sz;
            return;
        }
    }
    g_overflow = 1;
}

static void rec_del(void *p) {
    if (!p) return;
    size_t h = ptr_hash(p);
    for (size_t step = 0; step < HT_CAP; step++) {
        size_t idx = (h + step) & HT_MASK;
        if (g_ht[idx].state == 0) return;
        if (g_ht[idx].state == 1 && g_ht[idx].ptr == p) {
            g_ht[idx].state = 2;
            g_ht[idx].ptr = NULL;
            g_ht[idx].sz = 0;
            g_live--;
            return;
        }
    }
}

void *__wrap_malloc(size_t sz) {
    void *p = __real_malloc(sz);
    if (g_track) rec_add(p, sz);
    return p;
}

void *__wrap_calloc(size_t nm, size_t sz) {
    void *p = __real_calloc(nm, sz);
    if (g_track) rec_add(p, nm * sz);
    return p;
}

void *__wrap_realloc(void *ptr, size_t sz) {
    if (g_track && ptr) rec_del(ptr);
    void *p = __real_realloc(ptr, sz);
    if (g_track) rec_add(p, sz);
    return p;
}

void __wrap_free(void *ptr) {
    if (g_track && ptr) rec_del(ptr);
    __real_free(ptr);
}

static void track_start(void) {
    memset(g_ht, 0, sizeof(g_ht));
    g_live = 0;
    g_overflow = 0;
    g_track = 1;
}

static void track_finish(const char *tag, size_t *out_cnt, size_t *out_bytes, size_t *out_nz) {
    g_track = 0;
    size_t cnt = 0, bytes = 0, nz = 0;
    for (size_t i = 0; i < HT_CAP; i++) {
        if (g_ht[i].state != 1) continue;
        cnt++;
        bytes += g_ht[i].sz;
        const unsigned char *b = (const unsigned char *)g_ht[i].ptr;
        for (size_t j = 0; j < g_ht[i].sz; j++) {
            if (b[j] != 0) nz++;
        }
        __real_free(g_ht[i].ptr);
        g_ht[i].state = 0;
        g_ht[i].ptr = NULL;
        g_ht[i].sz = 0;
    }
    g_live = 0;
    if (out_cnt) *out_cnt = cnt;
    if (out_bytes) *out_bytes = bytes;
    if (out_nz) *out_nz = nz;
    printf("%s allocs=%zu bytes=%zu nonzero=%zu overflow=%d\n", tag, cnt, bytes, nz, g_overflow);
}

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x10 + i);
    init_random_number(&drng_algorithm, seed, 48 * 8);

    /* Unit test 1: inv_sing_64 (singular 64x64 matrix -> inverse_matrix returns false) */
    mf3_e *m64 = mf3_alloc(64, 64);
    mf3_e *inv64 = mf3_alloc(64, 64);
    mf3_set_to_identity(m64);
    vf3_set_coeff(63, &m64->rows[63], 0); /* make last row zero -> rank 63 */
    track_start();
    bool ok_sing = inverse_matrix(inv64, m64);
    track_finish("UNIT_INV_SING_64", NULL, NULL, NULL);
    if (ok_sing) return 2;

    /* Unit test 2: gj_tr_64 (gauss_jordan_elimination with transform on full-rank 64x64) */
    vf3_set_coeff(63, &m64->rows[63], 1);
    mf3_e *res64 = NULL, *tr64 = NULL;
    track_start();
    size_t rk = gauss_jordan_elimination(m64, &res64, &tr64, NULL);
    mf3_free(res64);
    mf3_free(tr64);
    track_finish("UNIT_GJ_TR_64", NULL, NULL, NULL);
    if (rk != 64) return 2;
    mf3_free(m64);
    mf3_free(inv64);

    /* Public API: sig_keygen + sig_sign + uvw_verify */
    unsigned long long pk_cap = sig_get_pk_len_bytes();
    unsigned long long sk_cap = sig_get_sk_len_bytes();
    unsigned long long sn_cap = sig_get_sn_len_bytes();
    unsigned char *pk = (unsigned char *)__real_malloc(pk_cap);
    unsigned char *sk = (unsigned char *)__real_malloc(sk_cap);
    unsigned char *sn = (unsigned char *)__real_malloc(sn_cap);
    unsigned long long pkl = pk_cap, skl = sk_cap, snl = sn_cap;
    unsigned char msg[] = "sign-32-9 heap leak witness";

    track_start();
    int r_kg = sig_keygen(pk, &pkl, sk, &skl);
    track_finish("API_KEYGEN", NULL, NULL, NULL);
    if (r_kg != 0) return 3;

    track_start();
    int r_sn = sig_sign(sk, skl, msg, sizeof(msg) - 1, sn, &snl);
    track_finish("API_SIGN", NULL, NULL, NULL);
    if (r_sn != 0) return 4;

    g_verify_last = -1;
    sig_verify(pk, pkl, sn, snl, msg, sizeof(msg) - 1);
    printf("VERIFY_OK %d\n", g_verify_last);

    __real_free(pk);
    __real_free(sk);
    __real_free(sn);
    return g_verify_last == 1 ? 0 : 5;
}
EOF

# dec_z forced-retry unit driver (16x32) comparing Ref UVW-128 vs Opt UVW-128
cat > "$tmp/decz_drv.c" <<'EOF'
#include "uvw.h"
#include "gauss.h"
#include "drng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

DRNG_ctx drng_algorithm;

extern void dec_z(const mf3_e *h_z, const vf3_e *s2, vf3_e **e2);

void *__real_malloc(size_t sz);
void *__real_calloc(size_t nm, size_t sz);
void *__real_realloc(void *ptr, size_t sz);
void __real_free(void *ptr);
bool __real_inverse_matrix(mf3_e *inv, const mf3_e *mat);

static int g_inv_calls = 0;
bool __wrap_inverse_matrix(mf3_e *inv, const mf3_e *mat) {
    g_inv_calls++;
    if (g_inv_calls == 1) {
        return false; /* force exactly one singular retry on attempt 1 */
    }
    return __real_inverse_matrix(inv, mat);
}

typedef struct { void *ptr; size_t sz; } rec_t;
static rec_t g_recs[4096];
static size_t g_nrecs = 0;
static int g_track = 0;

void *__wrap_malloc(size_t sz) {
    void *p = __real_malloc(sz);
    if (g_track && p && g_nrecs < 4096) { g_recs[g_nrecs].ptr = p; g_recs[g_nrecs].sz = sz; g_nrecs++; }
    return p;
}
void *__wrap_calloc(size_t nm, size_t sz) {
    void *p = __real_calloc(nm, sz);
    if (g_track && p && g_nrecs < 4096) { g_recs[g_nrecs].ptr = p; g_recs[g_nrecs].sz = nm * sz; g_nrecs++; }
    return p;
}
void *__wrap_realloc(void *ptr, size_t sz) {
    if (g_track && ptr) {
        for (size_t i = g_nrecs; i-- > 0;) if (g_recs[i].ptr == ptr) { g_recs[i] = g_recs[--g_nrecs]; break; }
    }
    void *p = __real_realloc(ptr, sz);
    if (g_track && p && g_nrecs < 4096) { g_recs[g_nrecs].ptr = p; g_recs[g_nrecs].sz = sz; g_nrecs++; }
    return p;
}
void __wrap_free(void *ptr) {
    if (g_track && ptr) {
        for (size_t i = g_nrecs; i-- > 0;) if (g_recs[i].ptr == ptr) { g_recs[i] = g_recs[--g_nrecs]; break; }
    }
    __real_free(ptr);
}

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x22 + i);
    init_random_number(&drng_algorithm, seed, 48 * 8);

    mf3_e *hz = mf3_alloc(16, 32);
    mf3_random(hz);
    vf3_e *s2 = vf3_alloc(16);
    for (size_t r = 0; r < 16; r++) vf3_set_coeff(r, s2, (uint8_t)((r % 2) + 1));

    vf3_e *e2 = NULL;
    g_nrecs = 0;
    g_track = 1;
    dec_z(hz, s2, &e2);
    vf3_free(e2);
    g_track = 0;

    size_t bytes = 0;
    for (size_t i = 0; i < g_nrecs; i++) {
        bytes += g_recs[i].sz;
        __real_free(g_recs[i].ptr);
    }
    printf("DECZ_RETRY retries=%d allocs=%zu bytes=%zu\n", g_inv_calls - 1, g_nrecs, bytes);
    mf3_free(hz);
    vf3_free(s2);
    return g_inv_calls >= 2 ? 0 : 1;
}
EOF

UVW_SRCS="SIG_AlgorithmInstance.c uvw.c gauss.c auxfunc.c drng.c fq_arithmetic/vf3.c fq_arithmetic/mf3.c fq_arithmetic/dp.c"
WRAP_API="-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free,--wrap=uvw_verify"
WRAP_DECZ="-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free,--wrap=inverse_matrix"
OPT_FLAGS="-DUSE_API_PKC -O3 -march=native -mtune=native -w"

build_uvw() {
    srcdir="$1"
    drv="$2"
    out="$3"
    wraps="$4"
    srcs=""
    for s in $UVW_SRCS; do srcs="$srcs $srcdir/$s"; done
    "$CC" $OPT_FLAGS -I"$srcdir" "$drv" $srcs $wraps -o "$out" || bad "compile $out failed"
}

build_uvw "$OPT128"    "$tmp/leak_drv.c" "$tmp/unmod"    "$WRAP_API"
build_uvw "$PAT_G"     "$tmp/leak_drv.c" "$tmp/pat_g"    "$WRAP_API"
build_uvw "$PAT_ALL"   "$tmp/leak_drv.c" "$tmp/pat_all"  "$WRAP_API"
build_uvw "$REF_PAT_G" "$tmp/decz_drv.c" "$tmp/decz_ref" "$WRAP_DECZ"
build_uvw "$PAT_G"     "$tmp/decz_drv.c" "$tmp/decz_opt" "$WRAP_DECZ"

# Run the three full API binaries in parallel + dec_z unit tests
( "$tmp/unmod"    >"$tmp/out_unmod.txt"    2>/dev/null; printf '%s\n' "$?" > "$tmp/rc_unmod" ) &
( "$tmp/pat_g"    >"$tmp/out_pat_g.txt"    2>/dev/null; printf '%s\n' "$?" > "$tmp/rc_pat_g" ) &
( "$tmp/pat_all"  >"$tmp/out_pat_all.txt"  2>/dev/null; printf '%s\n' "$?" > "$tmp/rc_pat_all" ) &
( "$tmp/decz_ref" >"$tmp/out_decz_ref.txt" 2>/dev/null; printf '%s\n' "$?" > "$tmp/rc_decz_ref" ) &
( "$tmp/decz_opt" >"$tmp/out_decz_opt.txt" 2>/dev/null; printf '%s\n' "$?" > "$tmp/rc_decz_opt" ) &
wait

python3 -B - "$tmp" <<'PY' || bad "runtime leak assertions failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])

def load(name):
    rc = int((tmp / f"rc_{name}").read_text().strip())
    assert rc == 0, f"{name} exited rc={rc}"
    out = {}
    for line in (tmp / f"out_{name}.txt").read_text().splitlines():
        parts = line.split()
        if not parts:
            continue
        k = parts[0]
        if len(parts) == 2:
            out[k] = int(parts[1])
        else:
            d = {}
            for kv in parts[1:]:
                a, b = kv.split("=")
                d[a] = int(b)
            out[k] = d
    return out

u = load("unmod")
pg = load("pat_g")
pa = load("pat_all")
dr = load("decz_ref")
do = load("decz_opt")

assert u["VERIFY_OK"] == 1 and pg["VERIFY_OK"] == 1 and pa["VERIFY_OK"] == 1

# Unit tests
assert u["UNIT_INV_SING_64"]["allocs"] == 258 and u["UNIT_INV_SING_64"]["bytes"] == 6168
assert u["UNIT_GJ_TR_64"]["allocs"] == 256 and u["UNIT_GJ_TR_64"]["bytes"] == 2048
assert pg["UNIT_INV_SING_64"]["allocs"] == 0 and pg["UNIT_INV_SING_64"]["bytes"] == 0
assert pg["UNIT_GJ_TR_64"]["allocs"] == 0 and pg["UNIT_GJ_TR_64"]["bytes"] == 0

# Keygen API
assert u["API_KEYGEN"]["overflow"] == 0 and pg["API_KEYGEN"]["overflow"] == 0
assert u["API_KEYGEN"]["allocs"] >= 25800 and u["API_KEYGEN"]["bytes"] >= 15686400
assert u["API_KEYGEN"]["nonzero"] > 0
assert pg["API_KEYGEN"]["allocs"] == 0 and pg["API_KEYGEN"]["bytes"] == 0

# Sign API
assert u["API_SIGN"]["overflow"] == 0 and pg["API_SIGN"]["overflow"] == 0 and pa["API_SIGN"]["overflow"] == 0
assert u["API_SIGN"]["bytes"] >= 13323248 and u["API_SIGN"]["nonzero"] > 0
assert pg["API_SIGN"]["allocs"] == 9 and pg["API_SIGN"]["bytes"] == 1712
assert pa["API_SIGN"]["allocs"] == 0 and pa["API_SIGN"]["bytes"] == 0

# dec_z forced retry (47 allocs / 1,480 B leaked per singular retry on 16x32 Ref vs 0/0 on Opt)
assert dr["DECZ_RETRY"]["retries"] >= 1
assert dr["DECZ_RETRY"]["allocs"] == 47 * dr["DECZ_RETRY"]["retries"]
assert dr["DECZ_RETRY"]["bytes"] == 1480 * dr["DECZ_RETRY"]["retries"]
assert do["DECZ_RETRY"]["retries"] >= 1 and do["DECZ_RETRY"]["allocs"] == 0 and do["DECZ_RETRY"]["bytes"] == 0

print(
    f"unit Opt UVW-128: inv_sing_64={u['UNIT_INV_SING_64']['allocs']} allocs/{u['UNIT_INV_SING_64']['bytes']} B, "
    f"gj_tr_64={u['UNIT_GJ_TR_64']['allocs']}/{u['UNIT_GJ_TR_64']['bytes']} B (patched: 0/0)"
)
print(
    f"API Opt UVW-128 sig_keygen: unmodified={u['API_KEYGEN']['allocs']} allocs/{u['API_KEYGEN']['bytes']} B "
    f"({u['API_KEYGEN']['nonzero']} non-zero B) vs gauss-patched=0/0"
)
print(
    f"API Opt UVW-128 sig_sign (uvw_verify=1): unmodified={u['API_SIGN']['allocs']} allocs/{u['API_SIGN']['bytes']} B "
    f"({u['API_SIGN']['nonzero']} non-zero B) vs gauss-patched={pg['API_SIGN']['allocs']}/{pg['API_SIGN']['bytes']} B "
    f"(s1/s2/s1e2hyt) vs fully-patched=0/0"
)
print(
    f"unit dec_z 16x32 forced retry (gauss patched): Ref UVW-128={dr['DECZ_RETRY']['allocs']} allocs/"
    f"{dr['DECZ_RETRY']['bytes']} B vs Opt UVW-128=0/0"
)
PY

printf 'CONFIRMED %s: unzeroed multi-MiB secret matrix leaks verified in gauss.c, dec_z (5/6 trees), and uvw_sign\n' "$ID"
