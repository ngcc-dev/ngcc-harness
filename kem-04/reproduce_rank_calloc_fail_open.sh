#!/usr/bin/env sh
# kem-04-13 (BAG-Piglet): rbc_vec_get_rank (src/rbc/rbc_vec.c:49-54, byte-identical
# across all 8 Reference and Optimized trees) is the sole candidate-owned calloc site
# that returns 0 instead of aborting on allocation failure. Because ffi_vec.c (:175,
# :189, :213) never distinguishes OOM from mathematical rank 0, a single failed calloc
# in rbc_vec_get_rank makes kem_keygen return 0 with a mismatched (pk, sk) key pair,
# kem_enc return 0 with a ciphertext implicitly rejected by kem_dec, and kem_dec return
# 0 with the implicit-rejection key on an honest ciphertext, while persistent OOM in
# the rank-sampling while loops reads past the 4,096-byte XOF buffer and faults (SIGSEGV).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ID="kem-04-13"
fail() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

IMPL="$ROOT/kem-04/Implementations"
[ -d "$IMPL/Reference_Implementation/bag_piglet128" ] || { echo "SKIP $ID: bag_piglet128 missing"; exit 77; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/kem04_rank_oom.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT INT TERM

# 1. Verify byte-identity across all 8 Reference and Optimized trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || fail "source check failed"
import hashlib, pathlib, sys

impl = pathlib.Path(sys.argv[1])
fams = ("Reference_Implementation", "Optimized_Implementation")
sets = ("bag_piglet128", "bag_piglet256", "bag_piglet384", "bag_piglet512")

for rel in ("src/rbc/rbc_vec.c", "src/ffi/ffi_vec.c", "src/scheme/bag_piglet.c"):
    shas = {hashlib.sha256((impl / f / s / rel).read_bytes()).hexdigest() for f in fams for s in sets}
    assert len(shas) == 1, f"{rel} differs across trees"

rv = (impl / fams[0] / sets[0] / "src/rbc/rbc_vec.c").read_text(encoding="utf-8").splitlines()
assert "uint32_t rbc_vec_get_rank(" in rv[48], rv[48]
assert "calloc((size_t) size * words, sizeof(uint64_t))" in rv[50], rv[50]
assert "return 0;" in rv[52], rv[52]

fv = (impl / fams[0] / sets[0] / "src/ffi/ffi_vec.c").read_text(encoding="utf-8").splitlines()
assert "rank = ffi_vec_get_rank(o, size);" in fv[174], fv[174]
assert "current_rank = ffi_vec_get_rank(o, rank);" in fv[188], fv[188]
assert "if(ffi_vec_get_rank(o, (unsigned int) count + 1)" in fv[212], fv[212]
print("source: verified byte-identical src/rbc/rbc_vec.c:49-54 and src/ffi/ffi_vec.c:171-218 across all 8 Reference/Optimized trees")
PY

# 2. Build Reference and Optimized bag_piglet128 with -Wl,--wrap=calloc
cat > "$TMP/driver.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"

extern void *__real_calloc(size_t nmemb, size_t size);
DRNG_ctx drng_algorithm;

static int g_arm = 0;
static int g_persistent = 0;
static int g_fail_at = 0;
static int g_count = 0;
static int g_triggered = 0;

static int in_rbc_vec_get_rank(void *addr)
{
    Dl_info di;
    if (!addr || !dladdr(addr, &di) || !di.dli_sname) return 0;
    return strcmp(di.dli_sname, "rbc_vec_get_rank") == 0;
}

void *__wrap_calloc(size_t nmemb, size_t size)
{
    if (g_arm && in_rbc_vec_get_rank(__builtin_return_address(0))) {
        int c = ++g_count;
        if (g_persistent || (g_fail_at > 0 && c == g_fail_at && !g_triggered)) {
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

int main(int argc, char **argv)
{
    const char *tag = (argc > 1) ? argv[1] : "ref";
    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();

    unsigned char *pk = __real_calloc(1, (size_t)pk_len);
    unsigned char *sk = __real_calloc(1, (size_t)sk_len);
    unsigned char *ct = __real_calloc(1, (size_t)ct_len);
    unsigned char *ss_e = __real_calloc(1, (size_t)ss_len);
    unsigned char *ss_d = __real_calloc(1, (size_t)ss_len);
    unsigned char *pk_t = __real_calloc(1, (size_t)pk_len);
    unsigned char *sk_t = __real_calloc(1, (size_t)sk_len);
    unsigned char *ct_t = __real_calloc(1, (size_t)ct_len);
    unsigned char *ss_t = __real_calloc(1, (size_t)ss_len);
    unsigned char *ss_t2 = __real_calloc(1, (size_t)ss_len);
    if (!pk || !sk || !ct || !ss_e || !ss_d || !pk_t || !sk_t || !ct_t || !ss_t || !ss_t2) return 2;

    /* 1. Unfaulted control */
    seed_drng();
    unsigned long long lpk = pk_len, lsk = sk_len, lct = ct_len, lsse = ss_len, lssd = ss_len;
    if (kem_keygen(pk, &lpk, sk, &lsk) != 0) return 3;
    seed_drng();
    if (kem_enc(pk, lpk, ss_e, &lsse, ct, &lct) != 0) return 4;
    seed_drng();
    if (kem_dec(sk, lsk, ct, lct, ss_d, &lssd) != 0) return 5;
    if (memcmp(ss_e, ss_d, (size_t)ss_len) != 0) return 6;

    /* 2. Single-site OOM in kem_keygen (both rank checks: g and support) */
    int kg_hits = 0;
    for (int k = 1; k <= 2; k++) {
        seed_drng();
        unsigned long long lp = pk_len, ls = sk_len, lc = ct_len, l1 = ss_len, l2 = ss_len;
        g_count = 0; g_fail_at = k; g_triggered = 0; g_arm = 1;
        int rkg = kem_keygen(pk_t, &lp, sk_t, &ls);
        g_arm = 0;
        if (g_triggered && rkg == 0 && memcmp(pk_t, pk, (size_t)pk_len) != 0) {
            int re = kem_enc(pk_t, lp, ss_t, &l1, ct_t, &lc);
            int rd = kem_dec(sk_t, ls, ct_t, lc, ss_t2, &l2);
            if (re == 0 && rd == 0 && memcmp(ss_t, ss_t2, (size_t)ss_len) != 0) {
                kg_hits++;
            }
        }
    }

    /* 3. Single-site OOM in kem_enc */
    int enc_hits = 0;
    for (int k = 1; k <= 2; k++) {
        seed_drng();
        unsigned long long lc = ct_len, l1 = ss_len, l2 = ss_len;
        g_count = 0; g_fail_at = k; g_triggered = 0; g_arm = 1;
        int re = kem_enc(pk, lpk, ss_t, &l1, ct_t, &lc);
        g_arm = 0;
        if (g_triggered && re == 0) {
            int rd = kem_dec(sk, lsk, ct_t, lc, ss_t2, &l2);
            if (rd == 0 && memcmp(ss_t, ss_t2, (size_t)ss_len) != 0) {
                enc_hits++;
            }
        }
    }

    /* 4. Single-site OOM in kem_dec */
    int dec_hits = 0;
    for (int k = 1; k <= 4; k++) {
        seed_drng();
        unsigned long long l2 = ss_len;
        g_count = 0; g_fail_at = k; g_triggered = 0; g_arm = 1;
        int rd = kem_dec(sk, lsk, ct, lct, ss_t2, &l2);
        g_arm = 0;
        if (g_triggered && rd == 0 && memcmp(ss_t2, ss_e, (size_t)ss_len) != 0) {
            dec_hits++;
        }
    }

    /* 5. Persistent OOM in kem_keygen rank loop -> unbounded XOF buffer overread SIGSEGV */
    int persistent_crash = 0;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        seed_drng();
        unsigned long long lp = pk_len, ls = sk_len;
        g_count = 0; g_persistent = 1; g_arm = 1;
        (void)kem_keygen(pk_t, &lp, sk_t, &ls);
        _exit(0);
    } else if (pid > 0) {
        int st = 0;
        if (waitpid(pid, &st, 0) == pid && WIFSIGNALED(st)) {
            persistent_crash = WTERMSIG(st);
        }
    }

    printf("%s(bag_piglet128): clean_ok=1 kg_fail_open=%d/2 enc_fail_open=%d/2 dec_fail_open=%d persistent_oom_sig=%d\n",
           tag, kg_hits, enc_hits, dec_hits, persistent_crash);

    free(pk); free(sk); free(ct); free(ss_e); free(ss_d);
    free(pk_t); free(sk_t); free(ct_t); free(ss_t); free(ss_t2);

    return (kg_hits == 2 && enc_hits == 2 && dec_hits >= 2 && persistent_crash != 0) ? 0 : 1;
}
EOF

build_tree() {
    fam="$1"
    opt_flags="$2"
    out="$3"
    S="$IMPL/$fam/bag_piglet128"
    # shellcheck disable=SC2086
    "$CC" $opt_flags -fPIC -std=gnu11 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer \
        -D_GNU_SOURCE -DBAG_PIGLET_KAT=1 -w \
        -I"$S/src/common" -I"$S/src/scheme" -I"$S/src/ffi" -I"$S/src/rbc" -I"$S/src/kat" \
        -I"$S/lib/api_pkc" -I"$S/lib/randombytes" \
        "$TMP/driver.c" \
        "$S/src/common/aes256ctr.c" "$S/src/common/augabidulin.c" "$S/src/common/ccakem.c" \
        "$S/src/common/ccapke.c" "$S/src/common/gabidulin.c" "$S/src/common/parsing.c" \
        "$S/src/common/q_polynomial.c" "$S/src/common/tools.c" \
        "$S/src/ffi/ffi_elt.c" "$S/src/ffi/ffi_field.c" "$S/src/ffi/ffi_vec.c" \
        "$S/src/rbc/rbc_elt.c" "$S/src/rbc/rbc_poly.c" "$S/src/rbc/rbc_qre.c" \
        "$S/src/rbc/rbc_vec.c" "$S/src/rbc/rbc_vspace.c" \
        "$S/src/scheme/bag_piglet.c" "$S/src/kat/KEM_AlgorithmInstance.c" \
        "$S/lib/api_pkc/auxfunc.c" "$S/lib/api_pkc/drng.c" "$S/lib/randombytes/randombytes.c" \
        -rdynamic -Wl,--wrap=calloc -ldl -lm -o "$out"
}

OPT_EXTRA="-O2"
if [ -r /proc/cpuinfo ] && grep -qiw pclmulqdq /proc/cpuinfo; then
    OPT_EXTRA="-O3 -mpclmul"
fi

build_tree Reference_Implementation "-O2" "$TMP/repro_ref" &
build_tree Optimized_Implementation "$OPT_EXTRA" "$TMP/repro_opt" &
wait

"$TMP/repro_ref" Reference || fail "Reference bag_piglet128 OOM check failed"
"$TMP/repro_opt" Optimized || fail "Optimized bag_piglet128 OOM check failed"

echo "CONFIRMED $ID: rbc_vec_get_rank (src/rbc/rbc_vec.c:49-54) returns 0 on calloc failure across all 8 BAG-Piglet trees, making kem_keygen, kem_enc, and kem_dec fail open with rc=0 and persistent OOM crash in the unbounded rank-sampling loop"
exit 0
