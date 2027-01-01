#!/bin/sh
# kex-03-31 (#607): Across 38/50 submitted CreTAKE KEX_AlgorithmInstance.c trees
# (14 K2K + 12 S2K + 12 S2S = 76 unchecked call sites; 12 K2S trees unaffected),
# kex_generate_pass1_msg_a() and kex_derive_ss_a() discard the integer OOM error
# status of pseudohash(..., seed_kg) during ephemeral key generation, deriving
# ephemeral keys from uninitialized stack residue and failing open (Q1 = No).
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}" || exit 2

ID="kex-03-31"
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc_kex03_31.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

ln -s "$PWD/kex-03/Implementations" "$WORK/impl"

# 1. Source audit across all 50 KEX_AlgorithmInstance.c trees
total_files=0
aff_files=0
aff_sites=0
k2s_files=0
for tree in Reference_Implementation Optimized_Implementation; do
    for lvl in CreTAKE128 CreTAKE256 CreTAKE512; do
        for f in "$WORK/impl/$tree/$lvl"/CreTAKE-*/KEX_AlgorithmInstance.c; do
            [ -f "$f" ] || continue
            total_files=$((total_files + 1))
            cnt="$(grep -Ec 'pseudohash[[:space:]]*\([^;]*seed_kg[[:space:]]*\)' "$f" || true)"
            chk="$(grep -Ec 'if[[:space:]]*\([^)]*pseudohash[[:space:]]*\([^)]*seed_kg' "$f" || true)"
            case "$f" in
                *-K2S-*)
                    [ "$cnt" -eq 0 ] ||
                        { echo "NOT CONFIRMED $ID: unexpected seed_kg in $f"; exit 1; }
                    k2s_files=$((k2s_files + 1))
                    ;;
                *)
                    [ "$cnt" -eq 2 ] && [ "$chk" -eq 0 ] ||
                        { echo "NOT CONFIRMED $ID: $f expected 2 unchecked seed_kg calls, got ($cnt,$chk)"; exit 1; }
                    aff_files=$((aff_files + 1))
                    aff_sites=$((aff_sites + cnt))
                    ;;
            esac
        done
    done
done
[ "$total_files" -eq 50 ] && [ "$aff_files" -eq 38 ] && [ "$aff_sites" -eq 76 ] && [ "$k2s_files" -eq 12 ] ||
    { echo "NOT CONFIRMED $ID: counts total=$total_files aff=$aff_files sites=$aff_sites k2s=$k2s_files"; exit 1; }
echo "[1] Source audit: 38/50 KEX_AlgorithmInstance.c trees (14 K2K + 12 S2K + 12 S2S, 76 sites) discard pseudohash(..., seed_kg) OOM; 12/50 K2S trees unaffected"

# 2. Runtime witness across representative K2K (PLAC & ZEN), S2K, and S2S instances
cat <<'EOF' > "$WORK/driver.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "KEX_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

void *__real_malloc(size_t sz);
int __real_pseudohash(int dlen, const unsigned char *msg, unsigned long long mlen, unsigned char *out);

static int g_fail_mask = 0; /* bit 0: pass1 seed_kg, bit 1: derive_ss_a seed_kg */
static int g_phase = 0;     /* 1 = pass1, 2 = derive_ss_a */
static int g_in_target_ph = 0;
static int g_oom_cnt = 0;
static int g_last_ph_rc = 0;

void *__wrap_malloc(size_t sz) {
    if (g_in_target_ph == 1) {
        g_in_target_ph = 2;
        g_oom_cnt++;
        return NULL;
    }
    return __real_malloc(sz);
}

int __wrap_pseudohash(int dlen, const unsigned char *msg, unsigned long long mlen, unsigned char *out) {
    if ((g_phase == 1 && (g_fail_mask & 1)) || (g_phase == 2 && (g_fail_mask & 2))) {
        /* First pseudohash inside pass1 or derive_ss_a is always pseudohash(..., seed_kg) */
        g_fail_mask &= ~(g_phase == 1 ? 1 : 2);
        g_in_target_ph = 1;
        int rc = __real_pseudohash(dlen, msg, mlen, out);
        g_last_ph_rc = rc;
        g_in_target_ph = 0;
        return rc;
    }
    return __real_pseudohash(dlen, msg, mlen, out);
}

static void __attribute__((noinline)) scrub_stack(unsigned char fill) {
    volatile unsigned char pad[8192];
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = fill;
}

static int run_session(unsigned char *pka, unsigned long long pka_l,
                       unsigned char *ska, unsigned long long ska_l,
                       unsigned char *pkb, unsigned long long pkb_l,
                       unsigned char *skb, unsigned long long skb_l,
                       int mask, int *r1, int *r2, int *da, int *db, int *agree) {
    unsigned char *sta = __real_malloc((size_t)kex_get_sta_len_bytes() + 64);
    unsigned char *stb = __real_malloc((size_t)kex_get_stb_len_bytes() + 64);
    unsigned char *m1  = __real_malloc((size_t)kex_get_total_msg_len_bytes() + 64);
    unsigned char *m2  = __real_malloc((size_t)kex_get_total_msg_len_bytes() + 64);
    unsigned char *ssa = __real_malloc((size_t)kex_get_ss_len_bytes() + 64);
    unsigned char *ssb = __real_malloc((size_t)kex_get_ss_len_bytes() + 64);
    if (!sta || !stb || !m1 || !m2 || !ssa || !ssb) return 2;

    unsigned long long sta_l = 0, stb_l = 0, m1_l = 0, m2_l = 0, ssa_l = 0, ssb_l = 0;
    memset(ssa, 0x11, (size_t)kex_get_ss_len_bytes());
    memset(ssb, 0x22, (size_t)kex_get_ss_len_bytes());

    g_fail_mask = mask;
    g_oom_cnt = 0;
    g_last_ph_rc = 0;

    g_phase = 1;
    scrub_stack(0xA5);
    *r1 = kex_generate_pass1_msg_a(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l);
    g_phase = 0;
    *r2 = kex_generate_pass2_msg_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l);
    g_phase = 2;
    scrub_stack(0x5A);
    *da = kex_derive_ss_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, sta_l, ssa, &ssa_l);
    g_phase = 0;
    *db = kex_derive_ss_b(skb, skb_l, pka, pka_l, NULL, 0, stb, stb_l, ssb, &ssb_l);

    *agree = (*da == 0 && *db == 0 && ssa_l == ssb_l && memcmp(ssa, ssb, (size_t)ssa_l) == 0);
    free(sta); free(stb); free(m1); free(m2); free(ssa); free(ssb);
    return 0;
}

int main(int argc, char **argv) {
    const char *label = (argc > 1) ? argv[1] : "CreTAKE";
    int is_s2s = (argc > 2 && strcmp(argv[2], "s2s") == 0);
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x53u + (unsigned)i * 9u);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned char *pka = __real_malloc((size_t)kex_get_pk_len_bytes_initiator() + 64);
    unsigned char *ska = __real_malloc((size_t)kex_get_sk_len_bytes_initiator() + 64);
    unsigned char *pkb = __real_malloc((size_t)kex_get_pk_len_bytes_responder() + 64);
    unsigned char *skb = __real_malloc((size_t)kex_get_sk_len_bytes_responder() + 64);
    unsigned char *sta0 = __real_malloc((size_t)kex_get_sta_len_bytes() + 64);
    unsigned char *stb0 = __real_malloc((size_t)kex_get_stb_len_bytes() + 64);
    if (!pka || !ska || !pkb || !skb || !sta0 || !stb0) return 2;

    unsigned long long pka_l = 0, ska_l = 0, pkb_l = 0, skb_l = 0, st_l = 0;
    g_phase = 0; g_fail_mask = 0;
    if (kex_init_a(pka, &pka_l, ska, &ska_l, sta0, &st_l) != 0) return 1;
    if (kex_init_b(pkb, &pkb_l, skb, &skb_l, stb0, &st_l) != 0) return 1;

    int r1, r2, da, db, agree;
    /* Control */
    if (run_session(pka, pka_l, ska, ska_l, pkb, pkb_l, skb, skb_l, 0, &r1, &r2, &da, &db, &agree) != 0) return 2;
    if (r1 != 0 || r2 != 1 || da != 0 || db != 0 || agree != 1) return 1;

    /* Pass 1 seed_kg OOM */
    if (run_session(pka, pka_l, ska, ska_l, pkb, pkb_l, skb, skb_l, 1, &r1, &r2, &da, &db, &agree) != 0) return 2;
    if (g_oom_cnt != 1 || g_last_ph_rc == 0 || r1 != 0 || agree != 0) return 1;
    int p1_da = da;

    /* Both pass 1 and derive_ss_a seed_kg OOM */
    int b_r1 = 0, b_da = 0, b_agree = 0;
    if (!is_s2s) {
        if (run_session(pka, pka_l, ska, ska_l, pkb, pkb_l, skb, skb_l, 3, &b_r1, &r2, &b_da, &db, &b_agree) != 0) return 2;
        if (g_oom_cnt != 2 || g_last_ph_rc == 0 || b_r1 != 0 || b_da != 0 || b_agree != 0) return 1;
    }

    printf("[runtime] %s: ctrl_agree=1 | pass1_oom=(ph_rc=%d,r1=%d,da=%d,agree=%d)%s\n",
           label, g_last_ph_rc, r1, p1_da, agree,
           is_s2s ? "" : " | both_oom=(r1=0,da=0,agree=0)");
    free(pka); free(ska); free(pkb); free(skb); free(sta0); free(stb0);
    return 0;
}
EOF

PRIM="$WORK/impl/Reference_Implementation/Common/primitives"
PLAC_SRCS="$PRIM/kem/POLARLAC-128/fips202.c $PRIM/kem/POLARLAC-128/symmetric.c $PRIM/kem/POLARLAC-128/sample.c $PRIM/kem/POLARLAC-128/poly.c $PRIM/kem/POLARLAC-128/pke.c $PRIM/kem/POLARLAC-128/polar.c $PRIM/kem/POLARLAC-128/ntt.c $PRIM/kem/POLARLAC-128/fft.c $PRIM/kem/POLARLAC-128/KEM_AlgorithmInstance.c"
ZEN_SRCS="$PRIM/kem/ZEN_128/sample.c $PRIM/kem/ZEN_128/ntt.c $PRIM/kem/ZEN_128/poly.c $PRIM/kem/ZEN_128/symmetric.c $PRIM/kem/ZEN_128/pke.c $PRIM/kem/ZEN_128/KEM_AlgorithmInstance.c"
BIT_SRCS="$PRIM/sig/BiT-128/SIG_AlgorithmInstance.c $PRIM/sig/BiT-128/fips202.c $PRIM/sig/BiT-128/ntt.c $PRIM/sig/BiT-128/packing.c $PRIM/sig/BiT-128/poly.c $PRIM/sig/BiT-128/polyvec.c $PRIM/sig/BiT-128/sample.c $PRIM/sig/BiT-128/sign.c $PRIM/sig/BiT-128/symmetric.c"
CDEFS="-O2 -std=c99 -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0"

# K2K-PLAC128
IDIR="$WORK/impl/Reference_Implementation/CreTAKE128/CreTAKE-K2K-PLAC128"
# shellcheck disable=SC2086
"$CC" $CDEFS -I"$IDIR" -I"$PRIM/kem/POLARLAC-128" "$WORK/driver.c" \
    "$IDIR/KEX_AlgorithmInstance.c" "$IDIR/twokem.c" "$IDIR/auxfunc.c" "$IDIR/drng.c" "$IDIR/secure_bzero.c" \
    $PLAC_SRCS -Wl,--wrap=malloc,--wrap=pseudohash -o "$WORK/test_k2k_plac"
"$WORK/test_k2k_plac" "Reference/CreTAKE-K2K-PLAC128" "k2k"

# K2K-ZEN128
IDIR="$WORK/impl/Reference_Implementation/CreTAKE128/CreTAKE-K2K-ZEN128"
# shellcheck disable=SC2086
"$CC" $CDEFS -I"$IDIR" -I"$PRIM/kem/ZEN_128" "$WORK/driver.c" \
    "$IDIR/KEX_AlgorithmInstance.c" "$IDIR/twokem.c" "$IDIR/auxfunc.c" "$IDIR/drng.c" "$IDIR/secure_bzero.c" \
    $ZEN_SRCS -Wl,--wrap=malloc,--wrap=pseudohash -o "$WORK/test_k2k_zen"
"$WORK/test_k2k_zen" "Reference/CreTAKE-K2K-ZEN128" "k2k"

# S2K-BiT128-PLAC128
IDIR="$WORK/impl/Reference_Implementation/CreTAKE128/CreTAKE-S2K-BiT128-PLAC128"
# shellcheck disable=SC2086
"$CC" $CDEFS -I"$IDIR" -I"$PRIM/kem/POLARLAC-128" -I"$PRIM/sig/BiT-128" "$WORK/driver.c" \
    "$IDIR/KEX_AlgorithmInstance.c" "$IDIR/auxfunc.c" "$IDIR/drng.c" "$IDIR/secure_bzero.c" \
    $PLAC_SRCS $BIT_SRCS -Wl,--wrap=malloc,--wrap=pseudohash -o "$WORK/test_s2k"
"$WORK/test_s2k" "Reference/CreTAKE-S2K-BiT128-PLAC128" "s2k"

# S2S-BiT128-ePLAC128
IDIR="$WORK/impl/Reference_Implementation/CreTAKE128/CreTAKE-S2S-BiT128-ePLAC128"
# shellcheck disable=SC2086
"$CC" $CDEFS -I"$IDIR" -I"$PRIM/kem/POLARLAC-128" -I"$PRIM/sig/BiT-128" "$WORK/driver.c" \
    "$IDIR/KEX_AlgorithmInstance.c" "$IDIR/auxfunc.c" "$IDIR/drng.c" "$IDIR/secure_bzero.c" \
    $PLAC_SRCS $BIT_SRCS -Wl,--wrap=malloc,--wrap=pseudohash -o "$WORK/test_s2s"
"$WORK/test_s2s" "Reference/CreTAKE-S2S-BiT128-ePLAC128" "s2s"

echo "CONFIRMED $ID: 38/50 CreTAKE KEX_AlgorithmInstance.c trees (76 sites) discard pseudohash(..., seed_kg) OOM (r1=0, agree=0)"
