#!/usr/bin/env sh
# kem-03-9 (BAG-Loong): loong_pke_encrypt_derandomized (src/loong_pke.c:834-866)
# initializes status = LOONG_ERR_ALLOC (:834) and immediately overwrites it with
# status = loong_public_key_parse(...) (:845, 0 on any valid pk) before checking
# the 12 candidate-owned calloc pointers (g, h, s, m, support_re, support_r2,
# r2, r1, e, c1, c2, mg at :850-865). Failing any of those 12 calloc calls makes
# kem_enc return 0 with ct = 0^{LOONG_PKE_CT_BYTES} || salt while honest kem_dec
# rejects (-1, ss_dec != ss_enc on 12/12 sites).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ID="kem-03-9"
fail() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

REF="$ROOT/kem-03/Implementations/Reference_Implementation"
[ -d "$REF/Loong-Block-ms-128" ] || { echo "SKIP $ID: $REF/Loong-Block-ms-128 missing"; exit 77; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/kem03_enc_oom.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT INT TERM

# 1. Verify byte-identity and exact lines across all 4 Reference trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$REF" "$TMP/loong_pke_patched.c" <<'PY' || fail "source check failed"
import hashlib, pathlib, sys

ref = pathlib.Path(sys.argv[1])
sets = ("Loong-Block-ms-128", "Loong-Block-ms-256", "Loong-Block-ms-384", "Loong-Block-ms-512")

for rel in ("src/loong_pke.c", "src/loong_kem.c"):
    shas = {hashlib.sha256((ref / s / rel).read_bytes()).hexdigest() for s in sets}
    assert len(shas) == 1, f"{rel} differs across trees"

pke_path = ref / sets[0] / "src/loong_pke.c"
txt = pke_path.read_text(encoding="utf-8")
lines = txt.splitlines()
assert "int status = LOONG_ERR_ALLOC;" in lines[833], lines[833]
assert "status = loong_public_key_parse(&pk_view, pk, pk_len_bytes);" in lines[844], lines[844]
assert "if (g == 0 || h == 0 || s == 0 || m == 0 || support_re == 0 ||" in lines[861], lines[861]
assert "goto cleanup;" in lines[864], lines[864]

old = """\tif (g == 0 || h == 0 || s == 0 || m == 0 || support_re == 0 ||
\t    support_r2 == 0 || r2 == 0 || r1 == 0 || e == 0 || c1 == 0 ||
\t    c2 == 0 || mg == 0) {
\t\tgoto cleanup;
\t}"""
new = """\tif (g == 0 || h == 0 || s == 0 || m == 0 || support_re == 0 ||
\t    support_r2 == 0 || r2 == 0 || r1 == 0 || e == 0 || c1 == 0 ||
\t    c2 == 0 || mg == 0) {
\t\tstatus = LOONG_ERR_ALLOC;
\t\tgoto cleanup;
\t}"""
assert old in txt, "could not locate 12-pointer check in loong_pke.c"
pathlib.Path(sys.argv[2]).write_text(txt.replace(old, new, 1), encoding="utf-8")
print("source: verified byte-identical src/loong_pke.c:834-866 across all 4 Reference trees")
PY

# 2. Build unmodified and 1-line patched Loong-Block-ms-128 with -Wl,--wrap=calloc
cat > "$TMP/driver.c" <<'EOF'
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "loong_parameters.h"

extern void *__real_calloc(size_t nmemb, size_t size);
DRNG_ctx drng_algorithm;

static int g_arm = 0;
static int g_fail_at = 0;
static int g_count = 0;
static int g_triggered = 0;

void *__wrap_calloc(size_t nmemb, size_t size)
{
    if (g_arm) {
        int c = ++g_count;
        if (g_fail_at > 0 && c == g_fail_at && !g_triggered) {
            g_triggered = 1;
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
    int expect_patched = (argc > 1 && strcmp(argv[1], "patched") == 0);
    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();
    size_t ct_core_len = (size_t)LOONG_PKE_CT_BYTES;

    unsigned char *pk = __real_calloc(1, (size_t)pk_len);
    unsigned char *sk = __real_calloc(1, (size_t)sk_len);
    unsigned char *ct = __real_calloc(1, (size_t)ct_len);
    unsigned char *ss_e = __real_calloc(1, (size_t)ss_len);
    unsigned char *ss_d = __real_calloc(1, (size_t)ss_len);
    if (!pk || !sk || !ct || !ss_e || !ss_d) return 2;

    /* 1. Unfaulted control */
    seed_drng();
    unsigned long long lpk = pk_len, lsk = sk_len, lct = ct_len, lsse = ss_len, lssd = ss_len;
    if (kem_keygen(pk, &lpk, sk, &lsk) != 0) return 3;
    if (kem_enc(pk, lpk, ss_e, &lsse, ct, &lct) != 0) return 4;
    if (kem_dec(sk, lsk, ct, lct, ss_d, &lssd) != 0) return 5;
    if (memcmp(ss_e, ss_d, (size_t)ss_len) != 0 || is_all_zero(ct, ct_core_len)) return 6;

    /* 2. Test all 12 calloc sites in loong_pke_encrypt_derandomized (calls 3..14 of kem_enc;
     * calls 1..2 are m and ct_core in loong_kem_encapsulate). */
    int fail_open_hits = 0;
    int fail_closed_hits = 0;
    int ss_matches = 0;

    for (int k = 3; k <= 14; k++) {
        memset(ct, 0xA5, (size_t)ct_len);
        memset(ss_e, 0xA5, (size_t)ss_len);
        memset(ss_d, 0x5A, (size_t)ss_len);
        lct = ct_len;
        lsse = ss_len;
        g_count = 0;
        g_fail_at = k;
        g_triggered = 0;
        g_arm = 1;
        int rc_enc = kem_enc(pk, lpk, ss_e, &lsse, ct, &lct);
        g_arm = 0;
        if (!g_triggered) return 7;

        if (!expect_patched) {
            if (rc_enc == 0 && is_all_zero(ct, ct_core_len) && !is_all_zero(ss_e, (size_t)ss_len)) {
                lssd = ss_len;
                int rc_dec = kem_dec(sk, lsk, ct, lct, ss_d, &lssd);
                if (memcmp(ss_e, ss_d, (size_t)ss_len) == 0) {
                    ss_matches++;
                }
                if (rc_dec == -1 && memcmp(ss_e, ss_d, (size_t)ss_len) != 0) {
                    fail_open_hits++;
                }
            }
        } else {
            if (rc_enc != 0 && is_all_zero(ct, (size_t)ct_len) && is_all_zero(ss_e, (size_t)ss_len)) {
                fail_closed_hits++;
            }
        }
    }

    free(pk);
    free(sk);
    free(ct);
    free(ss_e);
    free(ss_d);

    if (!expect_patched) {
        printf("unmodified(Loong-Block-ms-128): clean_ok=1 fail_open_rc0_zero_core=%d/12 ss_match=%d/12\n",
               fail_open_hits, ss_matches);
        return (fail_open_hits == 12 && ss_matches == 0) ? 0 : 1;
    }
    printf("patched_control(Loong-Block-ms-128): fail_closed_nonzero_rc=%d/12\n", fail_closed_hits);
    return (fail_closed_hits == 12) ? 0 : 1;
}
EOF

SRC="$REF/Loong-Block-ms-128"
CFLAGS="-O2 -fPIC -std=c99 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -w"
INCS="-I$SRC/src -I$SRC/lib/api_pkc -I$SRC/lib/rbc-47"
COMMON_SRCS="$SRC/src/KEM_AlgorithmInstance.c $SRC/src/augabidulin.c $SRC/src/ct_util.c \
$SRC/src/gabidulin.c $SRC/src/loong_api_random.c $SRC/src/loong_hash.c $SRC/src/loong_kem.c \
$SRC/src/loong_support.c $SRC/src/loong_xof_reader.c $SRC/src/parsing.c $SRC/src/qpoly.c \
$SRC/lib/api_pkc/auxfunc.c $SRC/lib/api_pkc/drng.c \
$SRC/lib/rbc-47/rbc_elt.c $SRC/lib/rbc-47/rbc_vec.c"

"$CC" $CFLAGS $INCS "$TMP/driver.c" "$SRC/src/loong_pke.c" $COMMON_SRCS \
    -Wl,--wrap=calloc -lm -o "$TMP/repro_unmod" &
"$CC" $CFLAGS $INCS "$TMP/driver.c" "$TMP/loong_pke_patched.c" $COMMON_SRCS \
    -Wl,--wrap=calloc -lm -o "$TMP/repro_patched" &
wait

"$TMP/repro_unmod" || fail "unmodified Loong-Block-ms-128 OOM check failed"
"$TMP/repro_patched" patched || fail "patched control check failed"

echo "CONFIRMED $ID: loong_pke_encrypt_derandomized (src/loong_pke.c:834-866) returns 0 on all 12/12 calloc failures across BAG-Loong, emitting ct = 0^{ct_core} || salt rejected by kem_dec (0/12 ss match; patched control 12/12 fail-closed)"
exit 0
