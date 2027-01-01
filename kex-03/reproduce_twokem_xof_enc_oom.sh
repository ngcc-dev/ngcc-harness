#!/bin/sh
# kex-03-32 (#624): Across 10/14 CreTAKE K2K twokem.c trees (30 call sites),
# twokem_enc() and twokem_dec() discard pseudoXOF() OOM error codes, and across
# all 14/14 K2K KEX_AlgorithmInstance.c trees kex_generate_pass2_msg_b()
# discards the return code of twokem_enc(), causing K2K handshakes to proceed on
# uninitialized stack residue and derive mismatched session keys (Q1 = No).
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}" || exit 2

ID="kex-03-32"
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc_kex03_32.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

ln -s "$PWD/kex-03/Implementations" "$WORK/impl"

# 1. Source audit across all 14 twokem.c and 14 K2K KEX_AlgorithmInstance.c files
unchecked_twokem=0
unchecked_sites=0
checked_twokem=0
unchecked_enc_callers=0

for tree in Reference_Implementation Optimized_Implementation; do
    for rel in \
        "CreTAKE128/CreTAKE-K2K-PLAC128:unchecked" \
        "CreTAKE128/CreTAKE-K2K-ZEN128:unchecked" \
        "CreTAKE256/CreTAKE-K2K-PLAC256:unchecked" \
        "CreTAKE256/CreTAKE-K2K-ZEN256:unchecked" \
        "CreTAKE512/CreTAKE-K2K-ZEN512:unchecked" \
        "CreTAKE512/CreTAKE-K2K-PLAC512:checked" \
        "CreTAKE512/CreTAKE-K2K-PLAC512Star:checked"; do
        sub="${rel%%:*}"
        mode="${rel#*:}"
        tf="$WORK/impl/$tree/$sub/twokem.c"
        kf="$WORK/impl/$tree/$sub/KEX_AlgorithmInstance.c"
        [ -f "$tf" ] && [ -f "$kf" ] || { echo "NOT CONFIRMED $ID: missing $tf or $kf"; exit 1; }
        px_all="$(grep -c 'pseudoXOF(' "$tf" || true)"
        px_if="$(grep -Ec 'if[[:space:]]*\([^)]*pseudoXOF\(' "$tf" || true)"
        if [ "$mode" = "unchecked" ]; then
            [ "$px_all" -eq 3 ] && [ "$px_if" -eq 0 ] ||
                { echo "NOT CONFIRMED $ID: $tf expected 3 unchecked pseudoXOF, got ($px_all,$px_if)"; exit 1; }
            unchecked_twokem=$((unchecked_twokem + 1))
            unchecked_sites=$((unchecked_sites + px_all))
        else
            [ "$px_all" -eq 3 ] && [ "$px_if" -eq 3 ] ||
                { echo "NOT CONFIRMED $ID: $tf expected 3 checked pseudoXOF, got ($px_all,$px_if)"; exit 1; }
            checked_twokem=$((checked_twokem + 1))
        fi
        te_all="$(grep -c 'twokem_enc(' "$kf" || true)"
        te_chk="$(grep -Ec '(if|=)[[:space:]]*[^;]*twokem_enc\(' "$kf" || true)"
        [ "$te_all" -eq 1 ] && [ "$te_chk" -eq 0 ] ||
            { echo "NOT CONFIRMED $ID: $kf expected 1 unchecked twokem_enc call, got ($te_all,$te_chk)"; exit 1; }
        unchecked_enc_callers=$((unchecked_enc_callers + 1))
    done
done

[ "$unchecked_twokem" -eq 10 ] && [ "$unchecked_sites" -eq 30 ] &&
[ "$checked_twokem" -eq 4 ] && [ "$unchecked_enc_callers" -eq 14 ] ||
    { echo "NOT CONFIRMED $ID: counts ($unchecked_twokem,$unchecked_sites,$checked_twokem,$unchecked_enc_callers)"; exit 1; }
echo "[1] Source audit: 10/14 twokem.c files discard pseudoXOF() OOM (30 sites; 4 PLAC512* files check it), and 14/14 K2K KEX_AlgorithmInstance.c files discard twokem_enc() return code"

# 2. Runtime witness on K2K-PLAC128, K2K-ZEN128, and K2K-PLAC512
cat <<'EOF' > "$WORK/driver.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "KEX_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

void *__real_malloc(size_t sz);
int __real_pseudoXOF(unsigned long long olen, const unsigned char *msg, unsigned long long mlen, unsigned char *out);
int __real_twokem_enc(unsigned char *pk1, unsigned long long pk1_l,
                      unsigned char *pk2, unsigned long long pk2_l,
                      unsigned char *ss, unsigned long long *ss_l,
                      unsigned char *ct, unsigned long long *ct_l);
#ifdef TWOKEM_DEC_7ARGS
int __real_twokem_dec(unsigned char *sk1, unsigned long long sk1_l,
                      unsigned char *sk2, unsigned long long sk2_l,
                      unsigned char *pk2, unsigned long long pk2_l,
                      unsigned char *ct, unsigned long long ct_l,
                      unsigned char *ss, unsigned long long *ss_l);
#else
int __real_twokem_dec(unsigned char *sk1, unsigned long long sk1_l,
                      unsigned char *sk2, unsigned long long sk2_l,
                      unsigned char *ct, unsigned long long ct_l,
                      unsigned char *ss, unsigned long long *ss_l);
#endif

static int g_in_twokem_enc = 0;
static int g_in_twokem_dec = 0;
static int g_enc_px_cnt = 0;
static int g_dec_px_cnt = 0;
static int g_target_site1_mlen16 = 0;
static int g_target_enc_px = 0;
static int g_target_dec_px = 0;
static int g_in_target_px = 0;
static int g_oom_fired = 0;
static int g_last_px_rc = 0;
static int g_last_twokem_enc_rc = 0;

void *__wrap_malloc(size_t sz) {
    if (g_in_target_px && !g_oom_fired) {
        g_oom_fired = 1;
        return NULL;
    }
    return __real_malloc(sz);
}

int __wrap_twokem_enc(unsigned char *pk1, unsigned long long pk1_l,
                      unsigned char *pk2, unsigned long long pk2_l,
                      unsigned char *ss, unsigned long long *ss_l,
                      unsigned char *ct, unsigned long long *ct_l) {
    g_in_twokem_enc++;
    g_enc_px_cnt = 0;
    int rc = __real_twokem_enc(pk1, pk1_l, pk2, pk2_l, ss, ss_l, ct, ct_l);
    g_last_twokem_enc_rc = rc;
    g_in_twokem_enc--;
    return rc;
}

#ifdef TWOKEM_DEC_7ARGS
int __wrap_twokem_dec(unsigned char *sk1, unsigned long long sk1_l,
                      unsigned char *sk2, unsigned long long sk2_l,
                      unsigned char *pk2, unsigned long long pk2_l,
                      unsigned char *ct, unsigned long long ct_l,
                      unsigned char *ss, unsigned long long *ss_l) {
    g_in_twokem_dec++;
    g_dec_px_cnt = 0;
    int rc = __real_twokem_dec(sk1, sk1_l, sk2, sk2_l, pk2, pk2_l, ct, ct_l, ss, ss_l);
    g_in_twokem_dec--;
    return rc;
}
#else
int __wrap_twokem_dec(unsigned char *sk1, unsigned long long sk1_l,
                      unsigned char *sk2, unsigned long long sk2_l,
                      unsigned char *ct, unsigned long long ct_l,
                      unsigned char *ss, unsigned long long *ss_l) {
    g_in_twokem_dec++;
    g_dec_px_cnt = 0;
    int rc = __real_twokem_dec(sk1, sk1_l, sk2, sk2_l, ct, ct_l, ss, ss_l);
    g_in_twokem_dec--;
    return rc;
}
#endif

int __wrap_pseudoXOF(unsigned long long olen, const unsigned char *msg, unsigned long long mlen, unsigned char *out) {
    if (g_in_twokem_enc > 0) {
        g_enc_px_cnt++;
        if ((g_target_site1_mlen16 && mlen <= 64ULL && !g_oom_fired) ||
            (g_target_enc_px > 0 && g_enc_px_cnt == g_target_enc_px)) {
            g_in_target_px = 1;
            int rc = __real_pseudoXOF(olen, msg, mlen, out);
            g_last_px_rc = rc;
            g_in_target_px = 0;
            return rc;
        }
    } else if (g_in_twokem_dec > 0) {
        g_dec_px_cnt++;
        if (g_target_dec_px > 0 && g_dec_px_cnt == g_target_dec_px) {
            g_in_target_px = 1;
            int rc = __real_pseudoXOF(olen, msg, mlen, out);
            g_last_px_rc = rc;
            g_in_target_px = 0;
            return rc;
        }
    }
    return __real_pseudoXOF(olen, msg, mlen, out);
}

static void __attribute__((noinline)) scrub_stack(unsigned char fill) {
    volatile unsigned char pad[8192];
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = fill;
}

static int run_handshake(unsigned char *pka, unsigned long long pka_l,
                         unsigned char *ska, unsigned long long ska_l,
                         unsigned char *pkb, unsigned long long pkb_l,
                         unsigned char *skb, unsigned long long skb_l,
                         int target_enc_px, int target_dec_px,
                         int *r1, int *r2, int *da, int *db, int *agree,
                         unsigned char *out_ssa) {
    unsigned char *sta = __real_malloc((size_t)kex_get_sta_len_bytes() + 64);
    unsigned char *stb = __real_malloc((size_t)kex_get_stb_len_bytes() + 64);
    unsigned char *m1  = __real_malloc((size_t)kex_get_total_msg_len_bytes() + 64);
    unsigned char *m2  = __real_malloc((size_t)kex_get_total_msg_len_bytes() + 64);
    unsigned char *ssa = __real_malloc((size_t)kex_get_ss_len_bytes() + 64);
    unsigned char *ssb = __real_malloc((size_t)kex_get_ss_len_bytes() + 64);
    if (!sta || !stb || !m1 || !m2 || !ssa || !ssb) return 2;

    unsigned long long sta_l = 0, stb_l = 0, m1_l = 0, m2_l = 0, ssa_l = 0, ssb_l = 0;
    g_target_enc_px = target_enc_px;
    g_target_dec_px = target_dec_px;
    g_oom_fired = 0;
    g_last_px_rc = 0;
    g_last_twokem_enc_rc = 99;

    *r1 = kex_generate_pass1_msg_a(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l);
    scrub_stack(0xA5);
    *r2 = kex_generate_pass2_msg_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l);
    scrub_stack(0x5A);
    *da = kex_derive_ss_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, sta_l, ssa, &ssa_l);
    *db = kex_derive_ss_b(skb, skb_l, pka, pka_l, NULL, 0, stb, stb_l, ssb, &ssb_l);

    *agree = (*da == 0 && *db == 0 && ssa_l == ssb_l && memcmp(ssa, ssb, (size_t)ssa_l) == 0);
    if (out_ssa && ssa_l > 0) memcpy(out_ssa, ssa, (size_t)ssa_l);
    free(sta); free(stb); free(m1); free(m2); free(ssa); free(ssb);
    return 0;
}

int main(int argc, char **argv) {
    const char *label = (argc > 1) ? argv[1] : "CreTAKE-K2K";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x67u + (unsigned)i * 11u);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned char *pka = __real_malloc((size_t)kex_get_pk_len_bytes_initiator() + 64);
    unsigned char *ska = __real_malloc((size_t)kex_get_sk_len_bytes_initiator() + 64);
    unsigned char *pkb = __real_malloc((size_t)kex_get_pk_len_bytes_responder() + 64);
    unsigned char *skb = __real_malloc((size_t)kex_get_sk_len_bytes_responder() + 64);
    unsigned char *sta0 = __real_malloc((size_t)kex_get_sta_len_bytes() + 64);
    unsigned char *stb0 = __real_malloc((size_t)kex_get_stb_len_bytes() + 64);
    if (!pka || !ska || !pkb || !skb || !sta0 || !stb0) return 2;

    unsigned long long pka_l = 0, ska_l = 0, pkb_l = 0, skb_l = 0, st_l = 0;
    if (kex_init_a(pka, &pka_l, ska, &ska_l, sta0, &st_l) != 0) return 1;
    if (kex_init_b(pkb, &pkb_l, skb, &skb_l, stb0, &st_l) != 0) return 1;

    int r1, r2, da, db, agree;
    unsigned char ss_ctrl[256], ss_s1_a5[256];
    DRNG_ctx saved_drng = drng_algorithm;
    if (run_handshake(pka, pka_l, ska, ska_l, pkb, pkb_l, skb, skb_l, 0, 0, &r1, &r2, &da, &db, &agree, ss_ctrl) != 0) return 2;
    if (r1 != 0 || r2 != 1 || da != 0 || db != 0 || agree != 1) return 1;
    int ctrl_enc_px = g_enc_px_cnt;
    int ctrl_dec_px = g_dec_px_cnt;

#ifdef TWOKEM_DEC_7ARGS
    /* PLAC512: twokem_enc's own pseudoXOF is #1 (before twopke_enc) and returns -1 on OOM,
     * yet kex_generate_pass2_msg_b discards twokem_enc's -1 and still returns 1 ("finished")! */
    drng_algorithm = saved_drng;
    if (run_handshake(pka, pka_l, ska, ska_l, pkb, pkb_l, skb, skb_l, 1, 0, &r1, &r2, &da, &db, &agree, NULL) != 0) return 2;
    if (!g_oom_fired || g_last_px_rc == 0 || g_last_twokem_enc_rc != -1 || r2 != 1 || agree != 0) return 1;
    printf("[runtime] %s: ctrl_agree=1 | twokem_enc_oom=(px_rc=%d,twokem_enc_rc=%d,pass2_rc=%d,da=%d,db=%d,agree=%d)\n",
           label, g_last_px_rc, g_last_twokem_enc_rc, r2, da, db, agree);
#else
    /* Unchecked twokem.c:
     *   site 1 = twokem_enc's pseudoXOF(..., buf, SEED_BYTES, buf2) (mlen <= 64): encrypts uninit stack m under uninit stack seed_enc (rc=(0,1,0,0), ss != ss_ctrl)
     *   site 2 = twokem_enc's final pseudoXOF (ctrl_enc_px): leaves responder k_i unwritten (rc=(0,1,0,0), agree=0)
     *   site 3 = twokem_dec's final pseudoXOF (ctrl_dec_px): leaves initiator k_i unwritten (rc=(0,1,0,0), agree=0) */
    if (ctrl_enc_px < 2 || ctrl_dec_px < 1) return 1;
    drng_algorithm = saved_drng;
    g_target_site1_mlen16 = 1;
    if (run_handshake(pka, pka_l, ska, ska_l, pkb, pkb_l, skb, skb_l, 0, 0, &r1, &r2, &da, &db, &agree, ss_s1_a5) != 0) return 2;
    g_target_site1_mlen16 = 0;
    int s1_diff_ctrl = (memcmp(ss_s1_a5, ss_ctrl, (size_t)kex_get_ss_len_bytes()) != 0);
    if (!g_oom_fired || g_last_px_rc == 0 || g_last_twokem_enc_rc != 0 ||
        r1 != 0 || r2 != 1 || da != 0 || db != 0 || !s1_diff_ctrl) {
        fprintf(stderr, "site1 (%s): fired=%d px=%d te=%d rc=(%d,%d,%d,%d) diff=%d agree=%d\n",
                label, g_oom_fired, g_last_px_rc, g_last_twokem_enc_rc, r1, r2, da, db, s1_diff_ctrl, agree);
        return 1;
    }
    int s1_agree = agree;

    drng_algorithm = saved_drng;
    if (run_handshake(pka, pka_l, ska, ska_l, pkb, pkb_l, skb, skb_l, ctrl_enc_px, 0, &r1, &r2, &da, &db, &agree, NULL) != 0) return 2;
    if (!g_oom_fired || g_last_px_rc == 0 || g_last_twokem_enc_rc != 0 ||
        r1 != 0 || r2 != 1 || da != 0 || db != 0 || agree != 0) return 1;

    drng_algorithm = saved_drng;
    if (run_handshake(pka, pka_l, ska, ska_l, pkb, pkb_l, skb, skb_l, 0, ctrl_dec_px, &r1, &r2, &da, &db, &agree, NULL) != 0) return 2;
    if (!g_oom_fired || g_last_px_rc == 0 || r1 != 0 || r2 != 1 || da != 0 || db != 0 || agree != 0) return 1;
    printf("[runtime] %s: ctrl_agree=1 | site1_buf2_oom=(px_rc=%d,rc=(0,1,0,0),agree=%d,diff_ctrl=1) | site2_3_ki_oom=(rc=(0,1,0,0),agree=0)\n",
           label, g_last_px_rc, s1_agree);
#endif

    free(pka); free(ska); free(pkb); free(skb); free(sta0); free(stb0);
    return 0;
}
EOF

PRIM="$WORK/impl/Reference_Implementation/Common/primitives"
CDEFS="-O2 -std=c99 -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0"
WRAPS="-Wl,--wrap=malloc,--wrap=pseudoXOF,--wrap=twokem_enc,--wrap=twokem_dec"

# K2K-PLAC128
IDIR="$WORK/impl/Reference_Implementation/CreTAKE128/CreTAKE-K2K-PLAC128"
"$CC" $CDEFS -I"$IDIR" -I"$PRIM/kem/POLARLAC-128" "$WORK/driver.c" \
    "$IDIR/KEX_AlgorithmInstance.c" "$IDIR/twokem.c" "$IDIR/auxfunc.c" "$IDIR/drng.c" "$IDIR/secure_bzero.c" \
    "$PRIM/kem/POLARLAC-128/fips202.c" "$PRIM/kem/POLARLAC-128/symmetric.c" "$PRIM/kem/POLARLAC-128/sample.c" \
    "$PRIM/kem/POLARLAC-128/poly.c" "$PRIM/kem/POLARLAC-128/pke.c" "$PRIM/kem/POLARLAC-128/polar.c" \
    "$PRIM/kem/POLARLAC-128/ntt.c" "$PRIM/kem/POLARLAC-128/fft.c" "$PRIM/kem/POLARLAC-128/KEM_AlgorithmInstance.c" \
    $WRAPS -o "$WORK/test_plac128"
"$WORK/test_plac128" "Reference/CreTAKE-K2K-PLAC128"

# K2K-ZEN128
IDIR="$WORK/impl/Reference_Implementation/CreTAKE128/CreTAKE-K2K-ZEN128"
"$CC" $CDEFS -I"$IDIR" -I"$PRIM/kem/ZEN_128" "$WORK/driver.c" \
    "$IDIR/KEX_AlgorithmInstance.c" "$IDIR/twokem.c" "$IDIR/auxfunc.c" "$IDIR/drng.c" "$IDIR/secure_bzero.c" \
    "$PRIM/kem/ZEN_128/sample.c" "$PRIM/kem/ZEN_128/ntt.c" "$PRIM/kem/ZEN_128/poly.c" \
    "$PRIM/kem/ZEN_128/symmetric.c" "$PRIM/kem/ZEN_128/pke.c" "$PRIM/kem/ZEN_128/KEM_AlgorithmInstance.c" \
    $WRAPS -o "$WORK/test_zen128"
"$WORK/test_zen128" "Reference/CreTAKE-K2K-ZEN128"

# K2K-PLAC512 (twokem.c checks pseudoXOF and returns -1, but KEX_AlgorithmInstance.c ignores twokem_enc return!)
IDIR="$WORK/impl/Reference_Implementation/CreTAKE512/CreTAKE-K2K-PLAC512"
"$CC" $CDEFS -DTWOKEM_DEC_7ARGS -I"$IDIR" -I"$PRIM/kem/POLARLAC-512" "$WORK/driver.c" \
    "$IDIR/KEX_AlgorithmInstance.c" "$IDIR/twokem.c" "$IDIR/twopke.c" "$IDIR/auxfunc.c" "$IDIR/drng.c" "$IDIR/secure_bzero.c" \
    "$PRIM/kem/POLARLAC-512/fips202.c" "$PRIM/kem/POLARLAC-512/symmetric.c" "$PRIM/kem/POLARLAC-512/sample.c" \
    "$PRIM/kem/POLARLAC-512/poly.c" "$PRIM/kem/POLARLAC-512/pke.c" "$PRIM/kem/POLARLAC-512/polar.c" \
    "$PRIM/kem/POLARLAC-512/ntt.c" "$PRIM/kem/POLARLAC-512/fft.c" "$PRIM/kem/POLARLAC-512/KEM_AlgorithmInstance.c" \
    $WRAPS -o "$WORK/test_plac512"
"$WORK/test_plac512" "Reference/CreTAKE-K2K-PLAC512"

echo "CONFIRMED $ID: 10/14 twokem.c files discard pseudoXOF() OOM (30 sites) and 14/14 K2K KEX_AlgorithmInstance.c files discard twokem_enc() return code"
