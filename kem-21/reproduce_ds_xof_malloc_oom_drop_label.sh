#!/bin/sh
# kem-21-9 (MAMBA-Viper, GH #581): candidate-owned malloc(14 + inlen) in
# viper_api_hash.c:ds_xof() (:6-19) across all 10/10 Reference and Optimized
# Implementations/ trees (+ 10 byte-identical API_PKC/API_PKC/Implementations/
# copies) has an explicit OOM fallback (if (!buf) { pseudoXOF(..., in, ...);
# return; }) that silently drops the 14-byte domain-separation label instead of
# failing, causing kem_keygen, kem_enc, and kem_dec to return 0 with unlabeled
# digests and mismatched session keys.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-21-9"
fail() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

for tool in gcc python3; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done

CLANG=""
for c in "${CLANG_BIN:-}" /usr/bin/clang clang; do
    [ -n "$c" ] || continue
    if command -v "$c" >/dev/null 2>&1 && "$c" --version 2>/dev/null | grep -q 'Target: x86_64'; then
        CLANG=$c
        break
    fi
done

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem21_ds_xof_oom.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$ROOT/kem-21" "$TMP/_k21"
K21="$TMP/_k21"

# 1. Source audit across all 22 trees (10 Implementations/ + 10 API_PKC copies + 2 unaffected Native trees)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$K21" <<'PY' || fail "source check failed"
import hashlib, pathlib, re, sys

k21 = pathlib.Path(sys.argv[1])
levels = ("128", "192", "256", "384", "512")

ref_shas = set()
opt_shas = set()
for base in (k21 / "Implementations", k21 / "API_PKC/API_PKC/Implementations"):
    for lvl in levels:
        rf = base / f"Reference_Implementation/MAMBA-Viper-{lvl}/viper_api_hash.c"
        of = base / f"Optimized_Implementation/MAMBA-Viper-{lvl}/viper_api_hash.c"
        assert rf.is_file() and of.is_file(), (rf, of)
        ref_shas.add(hashlib.sha256(rf.read_bytes()).hexdigest()[:12])
        opt_shas.add(hashlib.sha256(of.read_bytes()).hexdigest()[:12])
        for f in (rf, of):
            lines = f.read_text(encoding="utf-8").splitlines()
            assert "unsigned char stack_buf[256];" in lines[7], lines[7]
            assert "buf = (unsigned char *)malloc((size_t)total);" in lines[11], lines[11]
            assert "if (!buf) { pseudoXOF(outlen * 8ULL, in, inlen * 8ULL, out); return; }" in lines[12], lines[12]

assert len(ref_shas) == 1 and len(opt_shas) == 1, (ref_shas, opt_shas)
for nat in ("Reference_Implementation_KEM", "AVX_Implementation_KEM"):
    assert not (k21 / f"API_PKC/Native_Implementation/{nat}/viper_api_hash.c").exists()

params = (k21 / "Implementations/Reference_Implementation/MAMBA-Viper-128/viper_params.h").read_text(encoding="utf-8")
def global_macro(name):
    return int(re.search(rf"#define\s+{name}\s+(\d+)", params).group(1))
n, seed_bytes, mu_bytes = global_macro("VIPER_N"), global_macro("VIPER_SEEDBYTES"), global_macro("VIPER_MU_BYTES")
expected_alloc = {"128": (622, 750), "192": (1006, 1102), "256": (1326, 1486),
                  "384": (2510, 2670), "512": (3214, 3470)}
computed_alloc = {}
for lvl in levels:
    m = re.search(rf"#\s*(?:if|elif)\s+VIPER_LEVEL\s*==\s*{lvl}\b(.*?)(?=#\s*(?:elif|else|endif))", params, re.S)
    assert m, lvl
    blk = m.group(1)
    def level_macro(name):
        return int(re.search(rf"#define\s+{name}\s+(\d+)", blk).group(1))
    k, tpk, tu, tv = (level_macro(x) for x in ("VIPER_K", "VIPER_T_PK", "VIPER_T_U", "VIPER_T_V"))
    pk = seed_bytes + k * (n * tpk // 8)
    ct = mu_bytes + k * (n * tu // 8) + (n * tv // 8)
    computed_alloc[lvl] = (pk + 14, ct + 14)
assert computed_alloc == expected_alloc, computed_alloc
print("source: labeled ds_xof allocation sizes (pk/ct bytes) = " + ", ".join(
    f"{lvl}:{computed_alloc[lvl][0]}/{computed_alloc[lvl][1]}" for lvl in levels
))
print(
    f"source: verified ds_xof() candidate malloc(14+inlen) unlabeled OOM fallback at viper_api_hash.c:12-13 "
    f"across all 10/10 Ref & Opt Implementations/ trees + 10/10 API_PKC copies (Ref={next(iter(ref_shas))}, Opt={next(iter(opt_shas))})"
)
PY

# 2. Live C verification across Reference (-O2) and Optimized (-O3 -mavx2) MAMBA-Viper-128
cat > "$TMP/drv.c" <<'EOF'
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEM_AlgorithmInstance.h"
#include "auxfunc.h"
#include "drng.h"
#include "viper_params.h"

extern void *__real_malloc(size_t sz);
DRNG_ctx drng_algorithm;

static size_t g_target_sz = 0;
static int g_fail_arm = 0;
static int g_seen = 0;

void *__wrap_malloc(size_t sz)
{
    if (g_fail_arm && sz == g_target_sz && g_seen == 0) {
        g_seen = 1;
        errno = ENOMEM;
        return NULL;
    }
    return __real_malloc(sz);
}

static void reseed(unsigned char tag)
{
    unsigned char seed[48];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (unsigned char)(tag + i * 17U);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) exit(2);
}

int main(int argc, char **argv)
{
    const char *lbl = (argc > 1) ? argv[1] : "Ref";
    const size_t pk_alloc = 14U + VIPER_PUBLICKEYBYTES;  /* 622 at Viper-128 */
    const size_t ct_alloc = 14U + VIPER_CIPHERTEXTBYTES; /* 750 at Viper-128 */

    unsigned char pk[VIPER_PUBLICKEYBYTES], sk[VIPER_SECRETKEYBYTES];
    unsigned char ct[VIPER_CIPHERTEXTBYTES];
    unsigned char ss_e[VIPER_SSBYTES], ss_d[VIPER_SSBYTES];
    unsigned long long lpk, lsk, lct, lsse, lssd;

    /* 0. Unfaulted control */
    reseed(0x10);
    lpk = sizeof(pk); lsk = sizeof(sk); lct = sizeof(ct); lsse = sizeof(ss_e); lssd = sizeof(ss_d);
    if (kem_keygen(pk, &lpk, sk, &lsk) != 0) return 3;
    if (kem_enc(pk, lpk, ss_e, &lsse, ct, &lct) != 0) return 4;
    if (kem_dec(sk, lsk, ct, lct, ss_d, &lssd) != 0) return 5;
    if (memcmp(ss_e, ss_d, sizeof(ss_e)) != 0) return 6;

    /* 1. kem_keygen ds_xof(pk) OOM: fails candidate malloc(622), stores unlabeled pseudoXOF(pk) in sk.hpk */
    reseed(0x20);
    g_target_sz = pk_alloc; g_seen = 0; g_fail_arm = 1;
    lpk = sizeof(pk); lsk = sizeof(sk);
    int rkg = kem_keygen(pk, &lpk, sk, &lsk);
    g_fail_arm = 0;
    int kg_seen = g_seen;
    unsigned char unlabeled_hpk[32];
    if (pseudoXOF(256ULL, pk, (unsigned long long)sizeof(pk) * 8ULL, unlabeled_hpk) != 0) return 7;
    const unsigned char *sk_hpk = sk + VIPER_SECRETKEY_PKE_BYTES + VIPER_PUBLICKEYBYTES;
    int hpk_is_unlabeled = (memcmp(sk_hpk, unlabeled_hpk, 32) == 0);
    lct = sizeof(ct); lsse = sizeof(ss_e); lssd = sizeof(ss_d);
    int re1 = kem_enc(pk, lpk, ss_e, &lsse, ct, &lct);
    int rd1 = kem_dec(sk, lsk, ct, lct, ss_d, &lssd);
    int kg_agree = (memcmp(ss_e, ss_d, sizeof(ss_e)) == 0);

    /* Fresh valid keypair for encapsulation OOM checks */
    reseed(0x30);
    lpk = sizeof(pk); lsk = sizeof(sk);
    if (kem_keygen(pk, &lpk, sk, &lsk) != 0) return 8;

    /* 2. kem_enc ds_xof(pk) OOM: fails candidate malloc(622) */
    g_target_sz = pk_alloc; g_seen = 0; g_fail_arm = 1;
    lct = sizeof(ct); lsse = sizeof(ss_e); lssd = sizeof(ss_d);
    int re2 = kem_enc(pk, lpk, ss_e, &lsse, ct, &lct);
    g_fail_arm = 0;
    int enc_pk_seen = g_seen;
    int rd2 = kem_dec(sk, lsk, ct, lct, ss_d, &lssd);
    int enc_pk_agree = (memcmp(ss_e, ss_d, sizeof(ss_e)) == 0);

    /* 3. kem_enc ds_xof(ct) OOM: fails candidate malloc(750) */
    g_target_sz = ct_alloc; g_seen = 0; g_fail_arm = 1;
    lct = sizeof(ct); lsse = sizeof(ss_e); lssd = sizeof(ss_d);
    int re3 = kem_enc(pk, lpk, ss_e, &lsse, ct, &lct);
    g_fail_arm = 0;
    int enc_ct_seen = g_seen;
    int rd3 = kem_dec(sk, lsk, ct, lct, ss_d, &lssd);
    int enc_ct_agree = (memcmp(ss_e, ss_d, sizeof(ss_e)) == 0);

    printf("%s MAMBA-Viper-128: clean_agree=1 | kg_pk_oom(sz=%zu,seen=%d,rc=%d/%d/%d,hpk_unlabeled=%d,agree=%d) | "
           "enc_pk_oom(sz=%zu,seen=%d,rc=%d/%d,agree=%d) | enc_ct_oom(sz=%zu,seen=%d,rc=%d/%d,agree=%d)\n",
           lbl, pk_alloc, kg_seen, rkg, re1, rd1, hpk_is_unlabeled, kg_agree,
           pk_alloc, enc_pk_seen, re2, rd2, enc_pk_agree,
           ct_alloc, enc_ct_seen, re3, rd3, enc_ct_agree);

    if (kg_seen != 1 || rkg != 0 || re1 != 0 || rd1 != 0 || !hpk_is_unlabeled || kg_agree != 0) return 9;
    if (enc_pk_seen != 1 || re2 != 0 || rd2 != 0 || enc_pk_agree != 0) return 10;
    if (enc_ct_seen != 1 || re3 != 0 || rd3 != 0 || enc_ct_agree != 0) return 11;
    return 0;
}
EOF

RDIR="$K21/Implementations/Reference_Implementation/MAMBA-Viper-128"
ODIR="$K21/Implementations/Optimized_Implementation/MAMBA-Viper-128"
COMMON_SRCS="KEM_AlgorithmInstance.c kem.c viper.c viper_arith.c viper_e8.c viper_message_codec.c verify.c drng.c auxfunc.c viper_api_rng.c viper_api_hash.c"

build_viper() {
    cc="$1"; flags="$2"; dir="$3"; extra="$4"; out="$5"
    srcs=""
    for f in $COMMON_SRCS $extra; do srcs="$srcs $dir/$f"; done
    # shellcheck disable=SC2086
    "$cc" $flags -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$dir" \
        "$TMP/drv.c" $srcs -Wl,--wrap=malloc -o "$out"
}

build_viper gcc "-O2 -std=c99" "$RDIR" "" "$TMP/ref_gcc" &
p1=$!
has_avx2=0
if grep -qw avx2 /proc/cpuinfo 2>/dev/null; then
    has_avx2=1
    build_viper gcc "-O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -DVIPER_ARITH_AVX" "$ODIR" "polymul/toom-cook_4way.c" "$TMP/opt_gcc" &
    p2=$!
fi
if [ -n "$CLANG" ]; then
    build_viper "$CLANG" "-O2 -std=c99" "$RDIR" "" "$TMP/ref_clang" &
    p3=$!
fi

wait "$p1" || rc1=$?
if [ "$has_avx2" -eq 1 ]; then
    wait "$p2" || rc2=$?
fi
if [ -n "$CLANG" ]; then
    wait "$p3" || rc3=$?
fi
[ "${rc1:-0}" -eq 0 ] || fail "Ref gcc build failed"
[ "${rc2:-0}" -eq 0 ] || fail "Opt gcc build failed"
[ "${rc3:-0}" -eq 0 ] || fail "Ref clang build failed"

"$TMP/ref_gcc" "Ref(gcc_-O2)" || fail "Ref gcc OOM verification failed"
if [ "$has_avx2" -eq 1 ]; then
    "$TMP/opt_gcc" "Opt(gcc_-O3_-mavx2)" || fail "Opt gcc OOM verification failed"
fi
if [ -n "$CLANG" ]; then
    "$TMP/ref_clang" "Ref(clang_-O2)" || fail "Ref clang OOM verification failed"
fi

RUNTIME_SCOPE="Reference GCC -O2"
[ "$has_avx2" -eq 0 ] || RUNTIME_SCOPE="$RUNTIME_SCOPE + Optimized GCC -O3 -mavx2"
[ -z "$CLANG" ] || RUNTIME_SCOPE="$RUNTIME_SCOPE + Reference Clang -O2"
printf 'CONFIRMED %s: source audit covers all 10/10 Ref & Opt trees (+10 API_PKC copies); runtime scope at MAMBA-Viper-128 = %s; ds_xof() OOM drops the label and returns 0 with unlabeled digests/mismatched session keys (kem_dec source-only; no public-data recovery claim)\n' "$ID" "$RUNTIME_SCOPE"
exit 0
