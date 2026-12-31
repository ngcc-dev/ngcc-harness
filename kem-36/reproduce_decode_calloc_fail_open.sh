#!/usr/bin/env sh
# kem-36-14 (TRIKE): bit_flip_decode has return type void and silently returns early
# on calloc failure for unsat_cnt or s across all 4 Reference trees (src/decoder.c:113-124)
# and all 4 default-CMake Optimized trees (src/decoder.c:310-321, active when
# AVX512_AVAILABLE defaults to OFF in CMakeLists.txt:5), leaving e = (0, 0, 0) so
# kem_dec returns 0 with the implicit-rejection key K(sigma2, ct) (ss_dec != ss_enc).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ID="kem-36-14"
fail() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

IMPL="$ROOT/kem-36/Implementations and Test_Vectors/Implementations"
[ -d "$IMPL/Reference_Implementation/TRIKE-2" ] || { echo "SKIP $ID: TRIKE-2 missing"; exit 77; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/kem36_dec_oom.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT INT TERM

# 1. Verify all 8 Reference and Optimized decoder.c files and Optimized CMakeLists.txt defaults
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || fail "source check failed"
import hashlib, pathlib, sys

impl = pathlib.Path(sys.argv[1])
sets = ("TRIKE-2", "TRIKE-5", "TRIKE-7", "TRIKE-9")

ref_shas = {hashlib.sha256((impl / "Reference_Implementation" / s / "src/decoder.c").read_bytes()).hexdigest() for s in sets}
opt_shas = {hashlib.sha256((impl / "Optimized_Implementation" / s / "src/decoder.c").read_bytes()).hexdigest() for s in sets}
assert len(ref_shas) == 1 and len(opt_shas) == 1, (ref_shas, opt_shas)

ref_lines = (impl / "Reference_Implementation/TRIKE-2/src/decoder.c").read_text(encoding="utf-8").splitlines()
assert "void bit_flip_decode(" in ref_lines[112], ref_lines[112]
assert "calloc(PARAM_N, sizeof(uint32_t))" in ref_lines[116], ref_lines[116]
assert "calloc(R_ZMM_SIZE_BYTES, sizeof(uint8_t))" in ref_lines[117], ref_lines[117]
assert "return;" in ref_lines[122], ref_lines[122]

opt_lines = (impl / "Optimized_Implementation/TRIKE-2/src/decoder.c").read_text(encoding="utf-8").splitlines()
assert "aligned_alloc(64," in opt_lines[146], opt_lines[146]
assert "void bit_flip_decode(" in opt_lines[309], opt_lines[309]
assert "calloc(PARAM_N, sizeof(uint32_t))" in opt_lines[313], opt_lines[313]
assert "calloc(R_ZMM_SIZE_BYTES, sizeof(uint8_t))" in opt_lines[314], opt_lines[314]
assert "return;" in opt_lines[319], opt_lines[319]

for s in sets:
    cm_p = impl / "Optimized_Implementation" / s / "CMakeLists.txt"
    if cm_p.is_file():
        cm = cm_p.read_text(encoding="utf-8")
        assert 'option(AVX512_AVAILABLE "Enable AVX-512 build flags" OFF)' in cm, s

print("source: verified byte-identical Reference src/decoder.c:113-124 and default-OFF Optimized src/decoder.c:310-321 across all 8 trees")
PY

# 2. Build unmodified Reference & default-CMake Optimized TRIKE-2 with -Wl,--wrap=calloc
cat > "$TMP/driver.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"

extern void *__real_calloc(size_t nmemb, size_t size);
DRNG_ctx drng_algorithm;

static int g_arm = 0;
static int g_fail_at = 0;
static int g_count = 0;
static int g_triggered = 0;
static size_t g_trig_bytes = 0;

static int in_bit_flip_decode(void *addr)
{
    Dl_info di;
    if (!addr || !dladdr(addr, &di) || !di.dli_sname) return 0;
    return strcmp(di.dli_sname, "bit_flip_decode") == 0;
}

void *__wrap_calloc(size_t nmemb, size_t size)
{
    if (g_arm && in_bit_flip_decode(__builtin_return_address(0))) {
        int c = ++g_count;
        if (g_fail_at > 0 && c == g_fail_at && !g_triggered) {
            g_triggered = 1;
            g_trig_bytes = nmemb * size;
            errno = ENOMEM;
            return NULL;
        }
    }
    return __real_calloc(nmemb, size);
}

static void seed_drng(void)
{
    unsigned char seed[48];
    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (unsigned char)(0x11u + i * 31u + 7u);
    }
    if (init_random_number(&drng_algorithm, seed, (unsigned long long)sizeof(seed)) != 0) {
        exit(2);
    }
}

static int is_all_zero(const unsigned char *buf, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (buf[i] != 0u) return 0;
    }
    return 1;
}

int main(int argc, char **argv)
{
    const char *tag = (argc > 1) ? argv[1] : "Reference";
    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();

    unsigned char *pk = __real_calloc(1, (size_t)pk_len);
    unsigned char *sk = __real_calloc(1, (size_t)sk_len);
    unsigned char *ct = __real_calloc(1, (size_t)ct_len);
    unsigned char *ss_e = __real_calloc(1, (size_t)ss_len);
    unsigned char *ss_d = __real_calloc(1, (size_t)ss_len);
    unsigned char *ss_oom1 = __real_calloc(1, (size_t)ss_len);
    unsigned char *ss_oom2 = __real_calloc(1, (size_t)ss_len);
    if (!pk || !sk || !ct || !ss_e || !ss_d || !ss_oom1 || !ss_oom2) return 2;

    /* 1. Unfaulted control */
    seed_drng();
    unsigned long long lpk = pk_len, lsk = sk_len, lct = ct_len, lsse = ss_len, lssd = ss_len;
    if (kem_keygen(pk, &lpk, sk, &lsk) != 0) return 3;
    if (kem_enc(pk, lpk, ss_e, &lsse, ct, &lct) != 0) return 4;
    if (kem_dec(sk, lsk, ct, lct, ss_d, &lssd) != 0) return 5;
    if (memcmp(ss_e, ss_d, (size_t)ss_len) != 0) return 6;

    /* 2. Fail calloc #1 (unsat_cnt) and calloc #2 (s) inside bit_flip_decode */
    size_t b1 = 0, b2 = 0;
    lssd = ss_len;
    g_count = 0; g_fail_at = 1; g_triggered = 0; g_arm = 1;
    int rc1 = kem_dec(sk, lsk, ct, lct, ss_oom1, &lssd);
    g_arm = 0;
    int ok1 = (g_triggered && rc1 == 0 && memcmp(ss_oom1, ss_e, (size_t)ss_len) != 0 && !is_all_zero(ss_oom1, (size_t)ss_len));
    b1 = g_trig_bytes;

    lssd = ss_len;
    g_count = 0; g_fail_at = 2; g_triggered = 0; g_arm = 1;
    int rc2 = kem_dec(sk, lsk, ct, lct, ss_oom2, &lssd);
    g_arm = 0;
    int ok2 = (g_triggered && rc2 == 0 && memcmp(ss_oom2, ss_e, (size_t)ss_len) != 0 && !is_all_zero(ss_oom2, (size_t)ss_len));
    b2 = g_trig_bytes;

    /* Both e=0 failures must produce the exact same deterministic implicit-rejection key K(sigma2, ct) */
    int same_rej = (memcmp(ss_oom1, ss_oom2, (size_t)ss_len) == 0);

    printf("%s(TRIKE-2): clean_ok=1 unsat_cnt(%zuB)->rc=%d s(%zuB)->rc=%d implicit_rej_match=%d\n",
           tag, b1, rc1, b2, rc2, (ok1 && ok2 && same_rej));

    free(pk); free(sk); free(ct); free(ss_e); free(ss_d); free(ss_oom1); free(ss_oom2);
    return (ok1 && ok2 && same_rej) ? 0 : 1;
}
EOF

CFLAGS="-O2 -fPIC -std=gnu11 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -w"
for pair in "Reference_Implementation:repro_ref" "Optimized_Implementation:repro_opt"; do
    FAM="${pair%:*}"
    OUT="${pair#*:}"
    S="$IMPL/$FAM/TRIKE-2"
    "$CC" $CFLAGS -I"$S/ICCS" -I"$S/src" \
        "$TMP/driver.c" "$S/ICCS/auxfunc.c" "$S/ICCS/drng.c" \
        "$S/src/KEM_AlgorithmInstance.c" "$S/src/decoder.c" "$S/src/gf2x.c" "$S/src/sample.c" \
        -rdynamic -Wl,--wrap=calloc -ldl -lm -o "$TMP/$OUT" &
done
wait

"$TMP/repro_ref" Reference || fail "Reference TRIKE-2 OOM check failed"
"$TMP/repro_opt" Optimized_default_CMake || fail "Optimized TRIKE-2 OOM check failed"

echo "CONFIRMED $ID: bit_flip_decode silently returns void on both calloc failures (unsat_cnt and s) across Reference and default-CMake Optimized TRIKE trees, making kem_dec return 0 with K(sigma2, ct)"
exit 0
