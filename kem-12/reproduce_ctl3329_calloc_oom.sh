#!/usr/bin/env sh
# kem-12-8: Unchecked candidate-owned calloc/malloc failures in CTL-3329-2048
# (kem3329.c) emit all-zero c1 (kem_enc) or all-zero pk (kem_keygen) with rc=0
# and cause unbounded infinite loops in kem_enc and kem_keygen on persistent
# calloc(2048,4) failure. Passive eavesdropper Q1 check confirms m stays masked
# in c2 = Hash_m(EXPAND(m)) XOR m (0 recovery from public (pk, ct)).
#
# Verifies source lines in Reference/Optimized CTL-3329-2048 (and 中文资料 copies
# if present, plus 0 dynamic allocations in kem257.c/kem769.c), builds unmodified
# Reference (-O2), unmodified Optimized (-O3 -mavx2), and a patched Reference
# control in a temporary directory with -Wl,--wrap=calloc,--wrap=malloc,--wrap=free.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-12-8
bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

command -v gcc >/dev/null 2>&1 || { printf 'SKIP %s: gcc unavailable\n' "$ID"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { printf 'SKIP %s: CPU lacks AVX2\n' "$ID"; exit 77; }

REF="$ROOT/kem-12/Implementations and Test_Vectors/KEM-CTL-x86-Reference_Implementation/crypto_kem/Implementations"
OPT="$ROOT/kem-12/Implementations and Test_Vectors/KEM-CTL-x86-Optimized_Implementation/crypto_kem/Implementations"
CN_REF="$ROOT/kem-12/中文资料/密钥封装-CTL-x86-参考实现版/算法源代码/Implementations"
CN_OPT="$ROOT/kem-12/中文资料/密钥封装-CTL-x86-优化实现版/算法源代码/Implementations"

# 1. Source verification across Reference, Optimized, and 中文资料 trees
for base in "$REF" "$OPT"; do
    for pair in "CTL-257-512:kem257.c" "CTL-769-1024:kem769.c"; do
        f="$base/${pair%:*}/${pair#*:}"
        [ -f "$f" ] || bad "$f missing"
        if grep -Eq '\b(m|c|re)alloc[[:space:]]*\(' "$f"; then
            bad "$f unexpectedly contains dynamic allocation"
        fi
    done
done

REF3329="$REF/CTL-3329-2048"
OPT3329="$OPT/CTL-3329-2048"
[ -f "$REF3329/kem3329.c" ] && [ -f "$OPT3329/kem3329.c" ] && [ -f "$REF3329/api.c" ] || bad "CTL-3329-2048 source missing"

tr -d '\r' <"$REF3329/kem3329.c" | awk '
    NR == 132 && /acc = \(int64_t \*\)calloc\(n, sizeof \*acc\);/ { ok1 = 1 }
    NR == 134 && /memset\(d, 0, n \* sizeof \*d\);/ { ok2 = 1 }
    NR == 402 && /gp = \(int32_t \*\)calloc\(n, sizeof \*gp\);/ { ok3 = 1 }
    NR == 403 && /hp = \(int32_t \*\)calloc\(n, sizeof \*hp\);/ { ok4 = 1 }
    NR == 408 && /return 0;/ { ok5 = 1 }
    NR == 418 && /poly_mul_negacyclic_mod3329\(gp, gp, hp, n\);/ { ok6 = 1 }
    NR == 439 && /sp = \(int32_t \*\)calloc\(n, sizeof \*sp\);/ { ok7 = 1 }
    NR == 446 && /return 0;/ { ok8 = 1 }
    NR == 452 && /poly_mul_negacyclic_mod3329\(tp, hp, sp, n\);/ { ok9 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9) ? 0 : 1 }
' || bad "Ref kem3329.c lines differ from archive"

tr -d '\r' <"$OPT3329/kem3329.c" | awk '
    NR == 269 && /tmp = \(uint16_t \*\)malloc\(3 \* n \* sizeof \*tmp\);/ { ok1 = 1 }
    NR == 290 && /acc = \(int64_t \*\)calloc\(n, sizeof \*acc\);/ { ok2 = 1 }
    NR == 292 && /memset\(d, 0, n \* sizeof \*d\);/ { ok3 = 1 }
    NR == 560 && /gp = \(int32_t \*\)calloc\(n, sizeof \*gp\);/ { ok4 = 1 }
    NR == 566 && /return 0;/ { ok5 = 1 }
    NR == 576 && /poly_mul_negacyclic_mod3329\(gp, gp, hp, n\);/ { ok6 = 1 }
    NR == 597 && /sp = \(int32_t \*\)calloc\(n, sizeof \*sp\);/ { ok7 = 1 }
    NR == 604 && /return 0;/ { ok8 = 1 }
    NR == 610 && /poly_mul_negacyclic_mod3329\(tp, hp, sp, n\);/ { ok9 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9) ? 0 : 1 }
' || bad "Opt kem3329.c lines differ from archive"

cmp -s "$REF3329/api.c" "$OPT3329/api.c" || bad "Ref and Opt api.c differ"
tr -d '\r' <"$REF3329/api.c" | awk '
    NR == 195 && /for \(;;\)/ { ok1 = 1 }
    NR == 197 && /if \(!ctl_keygen_make_fg\(/ { ok2 = 1 }
    NR == 690 && /if \(!XCAT\(ctl_encrypt_, Q\)\(/ { ok3 = 1 }
    NR == 693 && /continue;/ { ok4 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4) ? 0 : 1 }
' || bad "api.c retry loops differ from archive"

cn_note=""
if [ -d "$CN_REF/CTL-3329-2048" ] && [ -d "$CN_OPT/CTL-3329-2048" ]; then
    cmp -s "$REF3329/kem3329.c" "$CN_REF/CTL-3329-2048/kem3329.c" || bad "中文资料 Ref kem3329.c differs"
    cmp -s "$OPT3329/kem3329.c" "$CN_OPT/CTL-3329-2048/kem3329.c" || bad "中文资料 Opt kem3329.c differs"
    cmp -s "$REF3329/api.c" "$CN_REF/CTL-3329-2048/api.c" || bad "中文资料 Ref api.c differs"
    cmp -s "$OPT3329/api.c" "$CN_OPT/CTL-3329-2048/api.c" || bad "中文资料 Opt api.c differs"
    cn_note=" (and byte-identical 中文资料 copies)"
fi
printf 'source: verified CTL-3329-2048 kem3329.c/api.c OOM sites in Ref and Opt%s; 0 dynamic allocations in kem257.c/kem769.c\n' "$cn_note"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem12_ctl3329_oom.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

cat >"$tmp/chk_gmp.c" <<'EOF'
#include <gmp.h>
#include <quadmath.h>
int main(void) { mpz_t a; mpz_init(a); mpz_clear(a); return 0; }
EOF
gcc "$tmp/chk_gmp.c" -lquadmath -lgmp -o "$tmp/chk_gmp" 2>/dev/null || {
    printf 'SKIP %s: GMP or libquadmath unavailable\n' "$ID"; exit 77;
}

# 2. Prepare patched Reference tree in $tmp/patched_ref
mkdir -p "$tmp/patched_ref"
cp "$REF3329"/*.c "$REF3329"/*.h "$tmp/patched_ref/"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp/patched_ref" <<'PY' || bad "failed to generate patched Ref tree"
import sys
from pathlib import Path

d = Path(sys.argv[1])

def patch_once(path: Path, old: str, new: str) -> None:
    src = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert src.count(old) == 1, f"{path.name}: expected 1 match for {old!r}, got {src.count(old)}"
    path.write_text(src.replace(old, new, 1), encoding="utf-8")

# inner.h: ctl_encrypt_3329 returns int (-1 OOM, 0 norm retry, 1 ok)
patch_once(
    d / "inner.h",
    "uint32_t ctl_encrypt_3329(int16_t *c, const uint8_t *sbuf,\n\tconst uint16_t *h, unsigned logn, uint32_t *tmp);",
    "int ctl_encrypt_3329(int16_t *c, const uint8_t *sbuf,\n\tconst uint16_t *h, unsigned logn, uint32_t *tmp);",
)

# kem3329.c: propagate OOM from poly_mul_negacyclic_mod3329, poly_inv_xn1_mod3329,
# ctl_make_public_3329, and ctl_encrypt_3329
kem = d / "kem3329.c"
patch_once(
    kem,
    "static void\npoly_mul_negacyclic_mod3329(int32_t *d,\n\tconst int32_t *a, const int32_t *b, size_t n)\n{\n\tsize_t i, j;\n\tint64_t *acc;\n\n\tacc = (int64_t *)calloc(n, sizeof *acc);\n\tif (acc == NULL) {\n\t\tmemset(d, 0, n * sizeof *d);\n\t\treturn;\n\t}",
    "static int\npoly_mul_negacyclic_mod3329(int32_t *d,\n\tconst int32_t *a, const int32_t *b, size_t n)\n{\n\tsize_t i, j;\n\tint64_t *acc;\n\n\tacc = (int64_t *)calloc(n, sizeof *acc);\n\tif (acc == NULL) {\n\t\tmemset(d, 0, n * sizeof *d);\n\t\treturn 0;\n\t}",
)
patch_once(
    kem,
    "\tfor (i = 0; i < n; i ++) {\n\t\td[i] = mod3329(acc[i]);\n\t}\n\tfree(acc);\n}",
    "\tfor (i = 0; i < n; i ++) {\n\t\td[i] = mod3329(acc[i]);\n\t}\n\tfree(acc);\n\treturn 1;\n}",
)
patch_once(
    kem,
    "\tif (!ok) {\n\t\tfree(r0);\n\t\tfree(r1);\n\t\tfree(r2);\n\t\tfree(s0);\n\t\tfree(s1);\n\t\tfree(s2);\n\t\tfree(q);\n\t\tfree(qred);\n\t\tfree(prod);\n\t\treturn 0;\n\t}",
    "\tif (!ok) {\n\t\tfree(r0);\n\t\tfree(r1);\n\t\tfree(r2);\n\t\tfree(s0);\n\t\tfree(s1);\n\t\tfree(s2);\n\t\tfree(q);\n\t\tfree(qred);\n\t\tfree(prod);\n\t\treturn -1;\n\t}",
)
patch_once(
    kem,
    "\t\tpoly_mul_negacyclic_mod3329(prod, qred, s1, n);",
    "\t\tif (!poly_mul_negacyclic_mod3329(prod, qred, s1, n)) {\n\t\t\tfree(r0); free(r1); free(r2);\n\t\t\tfree(s0); free(s1); free(s2);\n\t\t\tfree(q); free(qred); free(prod);\n\t\t\treturn -1;\n\t\t}",
)
patch_once(
    kem,
    "\tif (!ok) {\n\t\tfree(gp);\n\t\tfree(hp);\n\t\treturn 0;\n\t}\n\tfor (u = 0; u < n; u ++) {\n\t\tgp[u] = mod3329(g[u]);\n\t}\n\tok = poly_inv_xn1_mod3329(h, f, logn);\n\tif (ok) {\n\t\tfor (u = 0; u < n; u ++) {\n\t\t\thp[u] = h[u];\n\t\t}\n\t\tpoly_mul_negacyclic_mod3329(gp, gp, hp, n);\n\t\tfor (u = 0; u < n; u ++) {\n\t\t\th[u] = (uint16_t)gp[u];\n\t\t}\n\t}",
    "\tif (!ok) {\n\t\tfree(gp);\n\t\tfree(hp);\n\t\treturn -1;\n\t}\n\tfor (u = 0; u < n; u ++) {\n\t\tgp[u] = mod3329(g[u]);\n\t}\n\tok = poly_inv_xn1_mod3329(h, f, logn);\n\tif (ok > 0) {\n\t\tfor (u = 0; u < n; u ++) {\n\t\t\thp[u] = h[u];\n\t\t}\n\t\tif (!poly_mul_negacyclic_mod3329(gp, gp, hp, n)) {\n\t\t\tok = -1;\n\t\t} else {\n\t\t\tfor (u = 0; u < n; u ++) {\n\t\t\t\th[u] = (uint16_t)gp[u];\n\t\t\t}\n\t\t}\n\t}",
)
patch_once(
    kem,
    "uint32_t\nctl_encrypt_3329(int16_t *c, const uint8_t *sbuf,\n\tconst uint16_t *h, unsigned logn, uint32_t *tmp)\n{\n\tsize_t u, n;\n\tint32_t *sp, *hp, *tp;\n\tuint32_t e2norm;\n\n\t(void)tmp;\n\tn = (size_t)1 << logn;\n\tsp = (int32_t *)calloc(n, sizeof *sp);\n\thp = (int32_t *)calloc(n, sizeof *hp);\n\ttp = (int32_t *)calloc(n, sizeof *tp);\n\tif (sp == NULL || hp == NULL || tp == NULL) {\n\t\tfree(sp);\n\t\tfree(hp);\n\t\tfree(tp);\n\t\treturn 0;\n\t}\n\tfor (u = 0; u < n; u ++) {\n\t\tsp[u] = (sbuf[u >> 3] >> (u & 7)) & 1;\n\t\thp[u] = h[u];\n\t}\n\tpoly_mul_negacyclic_mod3329(tp, hp, sp, n);",
    "int\nctl_encrypt_3329(int16_t *c, const uint8_t *sbuf,\n\tconst uint16_t *h, unsigned logn, uint32_t *tmp)\n{\n\tsize_t u, n;\n\tint32_t *sp, *hp, *tp;\n\tuint32_t e2norm;\n\n\t(void)tmp;\n\tn = (size_t)1 << logn;\n\tsp = (int32_t *)calloc(n, sizeof *sp);\n\thp = (int32_t *)calloc(n, sizeof *hp);\n\ttp = (int32_t *)calloc(n, sizeof *tp);\n\tif (sp == NULL || hp == NULL || tp == NULL) {\n\t\tfree(sp);\n\t\tfree(hp);\n\t\tfree(tp);\n\t\treturn -1;\n\t}\n\tfor (u = 0; u < n; u ++) {\n\t\tsp[u] = (sbuf[u >> 3] >> (u & 7)) & 1;\n\t\thp[u] = h[u];\n\t}\n\tif (!poly_mul_negacyclic_mod3329(tp, hp, sp, n)) {\n\t\tfree(sp);\n\t\tfree(hp);\n\t\tfree(tp);\n\t\treturn -1;\n\t}",
)
patch_once(
    kem,
    "\t\treturn lhs <= rhs;\n\t}\n}",
    "\t\treturn (lhs <= rhs) ? 1 : 0;\n\t}\n}",
)

# keygen.c: distinguish OOM (<0) from non-invertible (0)
patch_once(
    d / "keygen.c",
    "\tcase 3329:\n\t\tif (logn != 11 || !ctl_make_public_3329(h, f, g, logn, tmp)) {\n\t\t\treturn 0;\n\t\t}\n\t\tbreak;",
    "\tcase 3329: {\n\t\tint r = (logn == 11) ? ctl_make_public_3329(h, f, g, logn, tmp) : 0;\n\t\tif (r <= 0) {\n\t\t\treturn r;\n\t\t}\n\t\tbreak;\n\t}",
)

# api.c: propagate negative OOM errors out of keygen, encapsulate, and decapsulate
api = d / "api.c"
patch_once(
    api,
    "\t\tif (!ctl_keygen_make_fg(sk->f, sk->g,\n\t\t\t(uint16_t *)sk->h, Q, LOGN,\n\t\t\tsk->seed, sizeof sk->seed, tmp))\n\t\t{\n\t\t\tcontinue;\n\t\t}",
    "\t\t{\n\t\t\tint fg_rc = ctl_keygen_make_fg(sk->f, sk->g,\n\t\t\t\t(uint16_t *)sk->h, Q, LOGN,\n\t\t\t\tsk->seed, sizeof sk->seed, tmp);\n\t\t\tif (fg_rc < 0) {\n\t\t\t\treturn CTL_ERR_NOSPACE;\n\t\t\t}\n\t\t\tif (!fg_rc) {\n\t\t\t\tcontinue;\n\t\t\t}\n\t\t}",
)
patch_once(
    api,
    "\t\tif (!XCAT(ctl_encrypt_, Q)(ct->c, sbuf, pk->h, LOGN, tmp)) {\n\t\t\tHASH(m2, LVLBYTES, NULL, 0, m, LVLBYTES);\n\t\t\tm = m2;\n\t\t\tcontinue;\n\t\t}",
    "\t\t{\n\t\t\tint enc_rc = (int)XCAT(ctl_encrypt_, Q)(ct->c, sbuf, pk->h, LOGN, tmp);\n\t\t\tif (enc_rc < 0) {\n\t\t\t\treturn CTL_ERR_NOSPACE;\n\t\t\t}\n\t\t\tif (!enc_rc) {\n\t\t\t\tHASH(m2, LVLBYTES, NULL, 0, m, LVLBYTES);\n\t\t\t\tm = m2;\n\t\t\t\tcontinue;\n\t\t\t}\n\t\t}",
)
patch_once(
    api,
    "\td = XCAT(ctl_encrypt_, Q)(c_alt, sbuf_alt, sk->h, LOGN, tmp);\n\td --;",
    "\t{\n\t\tint enc_rc = (int)XCAT(ctl_encrypt_, Q)(c_alt, sbuf_alt, sk->h, LOGN, tmp);\n\t\tif (enc_rc < 0) {\n\t\t\treturn CTL_ERR_NOSPACE;\n\t\t}\n\t\td = (uint32_t)enc_rc;\n\t}\n\td --;",
)
PY

# 3. Write C test driver
cat >"$tmp/drv.c" <<'EOF'
#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

#include "ctl.h"
#include "inner.h"
#include "auxfunc.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

/* Fault-injection hooks for calloc/malloc/free (candidate-owned fixed sizes only) */
enum {
    FAULT_NONE = 0,
    FAULT_CALLOC_2048_8_ONCE = 1,
    FAULT_OPT_POLYMUL_ONCE = 2,   /* fail malloc(12288) and calloc(2048,8) once */
    FAULT_CALLOC_2048_4_PERSIST = 3,
    FAULT_KG_LAST_POLYMUL = 4     /* arm after poly_inv_xn1_mod3329 frees calloc(2049,4) */
};

static int g_fault = FAULT_NONE;
static int g_armed = 0;
static int g_fail_malloc_done = 0;
static int g_fail_calloc_done = 0;
static void *g_watch_r0 = NULL;
static volatile unsigned long long g_persist_hits = 0;

void *__real_calloc(size_t nmemb, size_t size);
void *__real_malloc(size_t size);
void __real_free(void *ptr);

void *__wrap_calloc(size_t nmemb, size_t size) {
    if (g_fault == FAULT_CALLOC_2048_8_ONCE && !g_fail_calloc_done &&
        nmemb == 2048 && size == 8) {
        g_fail_calloc_done = 1;
        return NULL;
    }
    if (g_fault == FAULT_OPT_POLYMUL_ONCE && !g_fail_calloc_done &&
        nmemb == 2048 && size == 8) {
        g_fail_calloc_done = 1;
        return NULL;
    }
    if (g_fault == FAULT_CALLOC_2048_4_PERSIST && nmemb == 2048 && size == 4) {
        g_persist_hits++;
        return NULL;
    }
    if (g_fault == FAULT_KG_LAST_POLYMUL) {
        if (g_armed && !g_fail_calloc_done && nmemb == 2048 && size == 8) {
            g_fail_calloc_done = 1;
            return NULL;
        }
        void *p = __real_calloc(nmemb, size);
        if (!g_armed && g_watch_r0 == NULL && nmemb == 2049 && size == 4) {
            g_watch_r0 = p;
        }
        return p;
    }
    return __real_calloc(nmemb, size);
}

void *__wrap_malloc(size_t size) {
    if ((g_fault == FAULT_OPT_POLYMUL_ONCE || (g_fault == FAULT_KG_LAST_POLYMUL && g_armed)) &&
        !g_fail_malloc_done && size == 3u * 2048u * sizeof(uint16_t)) {
        g_fail_malloc_done = 1;
        return NULL;
    }
    return __real_malloc(size);
}

void __wrap_free(void *ptr) {
    if (g_fault == FAULT_KG_LAST_POLYMUL && !g_armed && g_watch_r0 != NULL && ptr == g_watch_r0) {
        g_armed = 1;
        g_watch_r0 = NULL;
    }
    __real_free(ptr);
}

static void reset_fault(int mode) {
    g_fault = mode;
    g_armed = 0;
    g_fail_malloc_done = 0;
    g_fail_calloc_done = 0;
    g_watch_r0 = NULL;
    g_persist_hits = 0;
}

/* Exact CTL-3329-2048 KDF helpers (matching api.c for Q=3329, LOGN=11, LVLBYTES=48) */
static void ctl_expand(void *dst, size_t dst_len, const void *seed, size_t seed_len, uint64_t label) {
    uint8_t buf[16 + 48];
    enc64le(buf, label);
    memset(buf + 8, 0, 8);
    memcpy(buf + 16, seed, seed_len);
    pseudoXOF((unsigned long long)dst_len * 8ULL, buf, (unsigned long long)(16 + seed_len) * 8ULL, dst);
}

static void ctl_hash_m(uint8_t dst[48], const uint8_t sbuf[256]) {
    pseudoXOF(48ULL * 8ULL, sbuf, 256ULL * 8ULL, dst);
}

static void ctl_hash_and_sample_s(uint8_t sbuf[256], const uint8_t m[48]) {
    ctl_expand(sbuf, 256, m, 48, 3329ULL | (11ULL << 16) | 0x73000000ULL);
}

static void ctl_make_secret(uint8_t ss[48], const uint8_t m[48], uint32_t good) {
    ctl_expand(ss, 48, m, 48, 3329ULL | (11ULL << 16) | ((uint64_t)(good + 0x66U) << 24));
}

static int count_c1_zeros(const uint8_t *ct_enc, size_t ct_len) {
    ctl_3329_2048_ciphertext ct;
    int z = 0;
    if (ctl_3329_2048_decode_ciphertext(&ct, ct_enc, ct_len) == 0) return -1;
    for (int i = 0; i < 2048; i++) {
        if (ct.c[i] == 0) z++;
    }
    return z;
}

static int count_pk_zeros(const uint8_t *pk_enc, size_t pk_len) {
    ctl_3329_2048_public_key pk;
    int z = 0;
    if (ctl_3329_2048_decode_public_key(&pk, pk_enc, pk_len) == 0) return -1;
    for (int i = 0; i < 2048; i++) {
        if (pk.h[i] == 0) z++;
    }
    return z;
}

static void on_alarm(int sig) {
    (void)sig;
    char msg[128];
    int n = snprintf(msg, sizeof msg, "HANG_TIMEOUT persist_calloc_hits=%llu\n", g_persist_hits);
    if (n > 0) {
        (void)!write(1, msg, (size_t)n);
    }
    _exit(124);
}

typedef struct {
    unsigned long long pk_len;
    unsigned long long sk_len;
    unsigned long long ct_len;
    unsigned long long ss_len;
    uint8_t *pk;
    uint8_t *sk;
} Keys;

static int start_hang_enc(const Keys *k) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        uint8_t *ct = (uint8_t *)malloc(k->ct_len);
        uint8_t ss[48];
        unsigned long long sl = k->ss_len, cl = k->ct_len;
        unsigned long long hits;
        signal(SIGALRM, on_alarm);
        alarm(2);
        reset_fault(FAULT_CALLOC_2048_4_PERSIST);
        int rc = kem_enc(k->pk, k->pk_len, ss, &sl, ct, &cl);
        hits = g_persist_hits;
        reset_fault(FAULT_NONE);
        alarm(0);
        printf("NO_HANG_ENC rc=%d hits=%llu\n", rc, hits);
        fflush(stdout);
        free(ct);
        _exit(rc == -1 ? 0 : 10);
    }
    return (int)pid;
}

static int start_hang_kg(const Keys *k) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        uint8_t *pk = (uint8_t *)malloc(k->pk_len);
        uint8_t *sk = (uint8_t *)malloc(k->sk_len);
        unsigned long long pl = k->pk_len, sl = k->sk_len;
        unsigned long long hits;
        signal(SIGALRM, on_alarm);
        alarm(2);
        reset_fault(FAULT_CALLOC_2048_4_PERSIST);
        int rc = kem_keygen(pk, &pl, sk, &sl);
        hits = g_persist_hits;
        reset_fault(FAULT_NONE);
        alarm(0);
        printf("NO_HANG_KG rc=%d hits=%llu\n", rc, hits);
        fflush(stdout);
        free(pk);
        free(sk);
        _exit(rc == -1 ? 0 : 10);
    }
    return (int)pid;
}

static int wait_child(int pid) {
    int st = 0;
    if (pid < 0) return -1;
    waitpid((pid_t)pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -2;
}

int main(int argc, char **argv) {
    alarm(20);
    if (argc < 2) {
        fprintf(stderr, "usage: drv ref|opt|patched\n");
        return 2;
    }
    const char *variant = argv[1];
    int is_opt = (strcmp(variant, "opt") == 0);
    int is_patched = (strcmp(variant, "patched") == 0);

    uint8_t seed[48];
    memset(seed, 0x79, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);

    Keys k;
    k.pk_len = kem_get_pk_len_bytes();
    k.sk_len = kem_get_sk_len_bytes();
    k.ct_len = kem_get_ct_len_bytes();
    k.ss_len = kem_get_ss_len_bytes();
    k.pk = (uint8_t *)malloc(k.pk_len);
    k.sk = (uint8_t *)malloc(k.sk_len);
    uint8_t *ct = (uint8_t *)malloc(k.ct_len);
    uint8_t ss_enc[48], ss_dec[48];
    unsigned long long pl = k.pk_len, sl = k.sk_len, cl = k.ct_len, s1 = k.ss_len, s2 = k.ss_len;

    if (kem_keygen(k.pk, &pl, k.sk, &sl) != 0) {
        fprintf(stderr, "%s: unfaulted keygen failed\n", variant);
        return 3;
    }

    /* 1. Unfaulted control */
    int enc_rc = kem_enc(k.pk, pl, ss_enc, &s1, ct, &cl);
    int dec_rc = kem_dec(k.sk, sl, ct, cl, ss_dec, &s2);
    int ss_match = (memcmp(ss_enc, ss_dec, 48) == 0);
    int c1_zeros = count_c1_zeros(ct, cl);
    printf("%s UNFAULTED: enc_rc=%d dec_rc=%d ss_match=%d c1_zeros=%d/2048\n",
           variant, enc_rc, dec_rc, ss_match, c1_zeros);
    if (enc_rc != 0 || dec_rc != 0 || !ss_match || c1_zeros >= 2048) return 4;

    /* Save an honest ciphertext & shared secret for decaps OOM check */
    uint8_t *honest_ct = (uint8_t *)malloc(k.ct_len);
    uint8_t honest_ss[48];
    memcpy(honest_ct, ct, k.ct_len);
    memcpy(honest_ss, ss_enc, 48);

    /* 2. Opt calloc-only control (takes NTT malloc fast path and succeeds) */
    if (is_opt) {
        s1 = k.ss_len; cl = k.ct_len; s2 = k.ss_len;
        reset_fault(FAULT_CALLOC_2048_8_ONCE);
        enc_rc = kem_enc(k.pk, pl, ss_enc, &s1, ct, &cl);
        reset_fault(FAULT_NONE);
        dec_rc = kem_dec(k.sk, sl, ct, cl, ss_dec, &s2);
        ss_match = (memcmp(ss_enc, ss_dec, 48) == 0);
        c1_zeros = count_c1_zeros(ct, cl);
        printf("%s CALLOC_ONLY_CTRL: enc_rc=%d dec_rc=%d ss_match=%d c1_zeros=%d/2048\n",
               variant, enc_rc, dec_rc, ss_match, c1_zeros);
        if (enc_rc != 0 || dec_rc != 0 || !ss_match || c1_zeros >= 2048) return 5;
    }

    /* 3. Single-shot poly_mul OOM in kem_enc + Q1 passive eavesdropper check */
    {
        DRNG_ctx shadow = drng_algorithm;
        uint8_t m_real[48], s_real[256], c2_exp[48], ss_real_exp[48];
        get_random_number(&shadow, m_real, 48 * 8);
        ctl_hash_and_sample_s(s_real, m_real);
        ctl_hash_m(c2_exp, s_real);
        for (int i = 0; i < 48; i++) c2_exp[i] ^= m_real[i];
        ctl_make_secret(ss_real_exp, m_real, 1);

        s1 = k.ss_len; cl = k.ct_len; s2 = k.ss_len;
        reset_fault(is_opt ? FAULT_OPT_POLYMUL_ONCE : FAULT_CALLOC_2048_8_ONCE);
        enc_rc = kem_enc(k.pk, pl, ss_enc, &s1, ct, &cl);
        reset_fault(FAULT_NONE);

        if (is_patched) {
            printf("%s ENC_OOM: enc_rc=%d\n", variant, enc_rc);
            if (enc_rc != -1) return 6;
        } else {
            dec_rc = kem_dec(k.sk, sl, ct, cl, ss_dec, &s2);
            ss_match = (memcmp(ss_enc, ss_dec, 48) == 0);
            c1_zeros = count_c1_zeros(ct, cl);
            ctl_3329_2048_ciphertext ct_dec;
            if (ctl_3329_2048_decode_ciphertext(&ct_dec, ct, cl) == 0) return 7;
            int c2_matches_real = (memcmp(ct_dec.c2, c2_exp, 48) == 0);
            int ss_matches_real = (memcmp(ss_enc, ss_real_exp, 48) == 0);

            /* Passive eavesdropper guesses s = 0 */
            uint8_t s_zero[256], h0[48], m_eve[48], ss_eve[48];
            memset(s_zero, 0, sizeof s_zero);
            ctl_hash_m(h0, s_zero);
            for (int i = 0; i < 48; i++) m_eve[i] = h0[i] ^ ct_dec.c2[i];
            ctl_make_secret(ss_eve, m_eve, 1);
            int eve_m = (memcmp(m_eve, m_real, 48) == 0);
            int eve_ss_enc = (memcmp(ss_eve, ss_enc, 48) == 0);
            int eve_ss_dec = (memcmp(ss_eve, ss_dec, 48) == 0);

            printf("%s ENC_OOM: enc_rc=%d c1_zeros=%d/2048 dec_rc=%d ss_match=%d c2_real=%d ss_real=%d eve_m=%d eve_ss_enc=%d eve_ss_dec=%d\n",
                   variant, enc_rc, c1_zeros, dec_rc, ss_match, c2_matches_real, ss_matches_real, eve_m, eve_ss_enc, eve_ss_dec);
            if (enc_rc != 0 || c1_zeros != 2048 || dec_rc != 0 || ss_match != 0 ||
                !c2_matches_real || !ss_matches_real || eve_m || eve_ss_enc || eve_ss_dec) {
                return 8;
            }
        }
    }

    /* 4. Single-shot poly_mul OOM in kem_dec FO re-encryption (honest + crafted) */
    {
        s2 = k.ss_len;
        reset_fault(is_opt ? FAULT_OPT_POLYMUL_ONCE : FAULT_CALLOC_2048_8_ONCE);
        dec_rc = kem_dec(k.sk, sl, honest_ct, k.ct_len, ss_dec, &s2);
        reset_fault(FAULT_NONE);
        ss_match = (memcmp(ss_dec, honest_ss, 48) == 0);

        if (is_patched) {
            printf("%s DEC_OOM: dec_rc=%d\n", variant, dec_rc);
            if (dec_rc != -1) return 9;
        } else {
            /* Crafted (c1=0, c2=Hash_m(0) XOR m_forge) */
            ctl_3329_2048_ciphertext ct_f;
            uint8_t s_zero[256], h0[48], m_forge[48], ss_forge[48];
            uint8_t *ct_f_enc = (uint8_t *)malloc(k.ct_len);
            memset(&ct_f, 0, sizeof ct_f);
            memset(s_zero, 0, sizeof s_zero);
            memset(m_forge, 0xA5, sizeof m_forge);
            ctl_hash_m(h0, s_zero);
            for (int i = 0; i < 48; i++) ct_f.c2[i] = h0[i] ^ m_forge[i];
            ctl_make_secret(ss_forge, m_forge, 1);
            size_t flen = ctl_3329_2048_encode_ciphertext(ct_f_enc, k.ct_len, &ct_f);
            if (flen != k.ct_len) return 10;

            s2 = k.ss_len;
            reset_fault(is_opt ? FAULT_OPT_POLYMUL_ONCE : FAULT_CALLOC_2048_8_ONCE);
            int f_rc = kem_dec(k.sk, sl, ct_f_enc, flen, ss_dec, &s2);
            reset_fault(FAULT_NONE);
            int forged_acc = (memcmp(ss_dec, ss_forge, 48) == 0);
            free(ct_f_enc);

            printf("%s DEC_OOM: honest_dec_rc=%d ss_match=%d crafted_dec_rc=%d forged_ss_accepted=%d\n",
                   variant, dec_rc, ss_match, f_rc, forged_acc);
            if (dec_rc != 0 || ss_match != 0 || f_rc != 0 || forged_acc != 0) return 11;
        }
    }

    /* 5. kem_keygen last poly_mul OOM -> all-zero pk with rc=0 (unmodified) vs rc=-1 (patched) */
    {
        uint8_t *zpk = (uint8_t *)malloc(k.pk_len);
        uint8_t *zsk = (uint8_t *)malloc(k.sk_len);
        unsigned long long zpl = k.pk_len, zsl = k.sk_len;
        reset_fault(FAULT_KG_LAST_POLYMUL);
        int kg_rc = kem_keygen(zpk, &zpl, zsk, &zsl);
        reset_fault(FAULT_NONE);

        if (is_patched) {
            printf("%s KG_POLYMUL_OOM: kg_rc=%d\n", variant, kg_rc);
            if (kg_rc != -1) return 12;
        } else {
            int pk_zeros = count_pk_zeros(zpk, zpl);
            s1 = k.ss_len; cl = k.ct_len; s2 = k.ss_len;
            enc_rc = kem_enc(zpk, zpl, ss_enc, &s1, ct, &cl);
            dec_rc = kem_dec(zsk, zsl, ct, cl, ss_dec, &s2);
            int enc_c1_zeros = count_c1_zeros(ct, cl);
            int rt_match = (memcmp(ss_enc, ss_dec, 48) == 0);
            printf("%s KG_POLYMUL_OOM: kg_rc=%d pk_zeros=%d/2048 enc_rc=%d enc_c1_zeros=%d/2048 rt_match=%d\n",
                   variant, kg_rc, pk_zeros, enc_rc, enc_c1_zeros, rt_match);
            if (kg_rc != 0 || pk_zeros != 2048 || enc_rc != 0 || enc_c1_zeros != 2048 || rt_match != 0) {
                return 13;
            }
        }
        free(zpk);
        free(zsk);
    }

    /* 6. Persistent calloc(2048,4) OOM in kem_enc and kem_keygen (parallel children) */
    {
        fflush(stdout);
        int p_he = start_hang_enc(&k);
        int p_hk = start_hang_kg(&k);
        int rc_he = wait_child(p_he);
        int rc_hk = wait_child(p_hk);
        printf("%s PERSIST_OOM: enc_child_exit=%d kg_child_exit=%d\n", variant, rc_he, rc_hk);
        if (is_patched) {
            if (rc_he != 0 || rc_hk != 0) return 14;
        } else {
            if (rc_he != 124 || rc_hk != 124) return 15;
        }
    }

    free(honest_ct);
    free(ct);
    free(k.pk);
    free(k.sk);
    return 0;
}
EOF

# 4. Compile unmodified Ref, unmodified Opt, and patched Ref in parallel
# Share unmodified Ref object files between ref3329 and pat3329 to keep build fast
mkdir -p "$tmp/obj_ref" "$tmp/obj_opt" "$tmp/obj_pat"
REF_COMMON="codec.c fft.c fnr.c kem257.c kem769.c ntru_utils.c ng_fxp.c ng_mp31.c ng_ntru.c ng_poly.c ng_zint31.c sha3.c modqp.c prng.c auxfunc.c drng.c ntru_solver.c KEM_AlgorithmInstance.c"

(cd "$REF3329" && for f in $REF_COMMON; do
    gcc -D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I. -c "$f" -o "$tmp/obj_ref/$f.o" || exit 1
done) >"$tmp/cc_ref_common.log" 2>&1 &
pid_rc=$!

(cd "$REF3329" && gcc -D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I. -c keygen.c -o "$tmp/obj_ref/keygen.c.o" &&
    gcc -D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I. -c kem3329.c -o "$tmp/obj_ref/kem3329.c.o" &&
    gcc -D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I. -c api_3329_2048.c -o "$tmp/obj_ref/api_3329_2048.c.o" &&
    gcc -D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I. -c "$tmp/drv.c" -o "$tmp/obj_ref/drv.c.o") >"$tmp/cc_ref_kg.log" 2>&1 &
pid_rk=$!

(cd "$tmp/patched_ref" && gcc -D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I. -c keygen.c -o "$tmp/obj_pat/keygen.c.o" &&
    gcc -D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I. -c kem3329.c -o "$tmp/obj_pat/kem3329.c.o" &&
    gcc -D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I. -c api_3329_2048.c -o "$tmp/obj_pat/api_3329_2048.c.o") >"$tmp/cc_pat.log" 2>&1 &
pid_pk=$!

(cd "$OPT3329" && for f in $REF_COMMON kem3329.c api_3329_2048.c modq_asm.S; do
    gcc -D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -std=c99 -w -DCTL_AVX2=1 -DCTL_X86_ASM=1 -DNTRUGEN_PREFIX=ctlng -I. -c "$f" -o "$tmp/obj_opt/$f.o" || exit 1
done && gcc -D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -std=c99 -w -DCTL_AVX2=1 -DCTL_X86_ASM=1 -DNTRUGEN_PREFIX=ctlng -I. -c "$tmp/drv.c" -o "$tmp/obj_opt/drv.c.o") >"$tmp/cc_opt_common.log" 2>&1 &
pid_oc=$!

(cd "$OPT3329" && gcc -D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -std=c99 -w -DCTL_AVX2=1 -DCTL_X86_ASM=1 -DNTRUGEN_PREFIX=ctlng -I. -c keygen.c -o "$tmp/obj_opt/keygen.c.o") >"$tmp/cc_opt_kg.log" 2>&1 &
pid_ok=$!

wait "$pid_rc" || { cat "$tmp/cc_ref_common.log"; bad "Reference common compile failed"; }
wait "$pid_rk" || { cat "$tmp/cc_ref_kg.log"; bad "Reference keygen/kem3329 compile failed"; }
wait "$pid_pk" || { cat "$tmp/cc_pat.log"; bad "Patched Reference compile failed"; }
wait "$pid_oc" || { cat "$tmp/cc_opt_common.log"; bad "Optimized common compile failed"; }
wait "$pid_ok" || { cat "$tmp/cc_opt_kg.log"; bad "Optimized keygen compile failed"; }

REF_COMMON_OBJS=""
for f in $REF_COMMON; do REF_COMMON_OBJS="$REF_COMMON_OBJS $tmp/obj_ref/$f.o"; done

# shellcheck disable=SC2086
gcc -Wl,--wrap=calloc,--wrap=malloc,--wrap=free -o "$tmp/ref3329" \
    "$tmp/obj_ref/drv.c.o" "$tmp/obj_ref/keygen.c.o" "$tmp/obj_ref/kem3329.c.o" "$tmp/obj_ref/api_3329_2048.c.o" \
    $REF_COMMON_OBJS -lquadmath -lgmp -lm || bad "Reference link failed"
# shellcheck disable=SC2086
gcc -Wl,--wrap=calloc,--wrap=malloc,--wrap=free -o "$tmp/pat3329" \
    "$tmp/obj_ref/drv.c.o" "$tmp/obj_pat/keygen.c.o" "$tmp/obj_pat/kem3329.c.o" "$tmp/obj_pat/api_3329_2048.c.o" \
    $REF_COMMON_OBJS -lquadmath -lgmp -lm || bad "Patched Reference link failed"
gcc -Wl,--wrap=calloc,--wrap=malloc,--wrap=free -o "$tmp/opt3329" \
    "$tmp/obj_opt"/*.o -lquadmath -lgmp -lm || bad "Optimized link failed"

# 5. Run Ref, Opt, and Patched Ref in parallel
"$tmp/ref3329" ref >"$tmp/ref.out" 2>&1 &
pid_r1=$!
"$tmp/opt3329" opt >"$tmp/opt.out" 2>&1 &
pid_r2=$!
"$tmp/pat3329" patched >"$tmp/pat.out" 2>&1 &
pid_r3=$!

wait "$pid_r1" || { cat "$tmp/ref.out"; bad "Reference CTL-3329-2048 run failed"; }
wait "$pid_r2" || { cat "$tmp/opt.out"; bad "Optimized CTL-3329-2048 run failed"; }
wait "$pid_r3" || { cat "$tmp/pat.out"; bad "Patched Reference CTL-3329-2048 run failed"; }

cat "$tmp/ref.out" "$tmp/opt.out" "$tmp/pat.out"

grep -Fq 'ref ENC_OOM: enc_rc=0 c1_zeros=2048/2048 dec_rc=0 ss_match=0 c2_real=1 ss_real=1 eve_m=0 eve_ss_enc=0 eve_ss_dec=0' "$tmp/ref.out" || bad "Ref ENC_OOM mismatch"
grep -Fq 'ref DEC_OOM: honest_dec_rc=0 ss_match=0 crafted_dec_rc=0 forged_ss_accepted=0' "$tmp/ref.out" || bad "Ref DEC_OOM mismatch"
grep -Fq 'ref KG_POLYMUL_OOM: kg_rc=0 pk_zeros=2048/2048 enc_rc=0 enc_c1_zeros=2048/2048 rt_match=0' "$tmp/ref.out" || bad "Ref KG_POLYMUL_OOM mismatch"
grep -Fq 'ref PERSIST_OOM: enc_child_exit=124 kg_child_exit=124' "$tmp/ref.out" || bad "Ref PERSIST_OOM mismatch"

grep -Fq 'opt CALLOC_ONLY_CTRL: enc_rc=0 dec_rc=0 ss_match=1 ' "$tmp/opt.out" || bad "Opt CALLOC_ONLY_CTRL mismatch"
grep -Fq 'opt ENC_OOM: enc_rc=0 c1_zeros=2048/2048 dec_rc=0 ss_match=0 c2_real=1 ss_real=1 eve_m=0 eve_ss_enc=0 eve_ss_dec=0' "$tmp/opt.out" || bad "Opt ENC_OOM mismatch"
grep -Fq 'opt DEC_OOM: honest_dec_rc=0 ss_match=0 crafted_dec_rc=0 forged_ss_accepted=0' "$tmp/opt.out" || bad "Opt DEC_OOM mismatch"
grep -Fq 'opt KG_POLYMUL_OOM: kg_rc=0 pk_zeros=2048/2048 enc_rc=0 enc_c1_zeros=2048/2048 rt_match=0' "$tmp/opt.out" || bad "Opt KG_POLYMUL_OOM mismatch"
grep -Fq 'opt PERSIST_OOM: enc_child_exit=124 kg_child_exit=124' "$tmp/opt.out" || bad "Opt PERSIST_OOM mismatch"

grep -Fq 'patched ENC_OOM: enc_rc=-1' "$tmp/pat.out" || bad "Patched ENC_OOM mismatch"
grep -Fq 'patched DEC_OOM: dec_rc=-1' "$tmp/pat.out" || bad "Patched DEC_OOM mismatch"
grep -Fq 'patched KG_POLYMUL_OOM: kg_rc=-1' "$tmp/pat.out" || bad "Patched KG_POLYMUL_OOM mismatch"
grep -Fq 'patched PERSIST_OOM: enc_child_exit=0 kg_child_exit=0' "$tmp/pat.out" || bad "Patched PERSIST_OOM mismatch"

printf 'ATTACK %s CTL-3329-2048 CONFIRMED: Ref and Opt poly_mul OOM return rc=0 with 2048/2048 zero c1 (kem_enc) or zero pk (kem_keygen), Q1 passive recovery=0, persistent calloc(2048,4) hangs kem_enc/kem_keygen (exit 124); patched Ref returns -1 immediately with 0 hangs\n' "$ID"
exit 0
