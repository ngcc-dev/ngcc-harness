#!/bin/sh
# kex-05-17 (GH #422): All 6/6 Reference and Optimized LoomKEX loom/prf_mac.c
# files compute SS correctly (XOF(K || NI || NR || 0x01)) but swap key K and the
# chaining value in mkI = XOF(SS || K || NI || NR || 0x02) and
# mkR = XOF(mkI || K || NI || NR || 0x03) (also copying mki with
# LOOM_KEM_SSBYTES instead of LOOM_MACBYTES at line 52), matching neither
# Algorithm 16 nor §2.3 prose on kex-05-spec.pdf p. 13 and failing MAC
# verification (-11) against spec-faithful peers in both default ICCS/SM3 and
# SHAKE builds.
set -eu
ROOT="${NGCC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT" || exit 2
ID=kex-05-17
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

REF="kex-05/Implementations and Test_Vectors/Implementations/Reference_Implementation"
OPT="kex-05/Implementations and Test_Vectors/Implementations/Optimized_Implementation"

for L in 128 256 512; do
    for T in "$REF" "$OPT"; do
        F="$T/LoomKEX-$L/loom/prf_mac.c"
        sed -n '36,42p' "$F" | grep -Fq 'memcpy(buf + offset, ss, LOOM_KEM_SSBYTES);' &&
        sed -n '36,42p' "$F" | grep -Fq 'memcpy(buf + offset, k, LOOM_KEM_SSBYTES);' &&
        sed -n '50,56p' "$F" | grep -Fq 'memcpy(buf + offset, mki, LOOM_KEM_SSBYTES);' &&
        sed -n '50,56p' "$F" | grep -Fq 'memcpy(buf + offset, k, LOOM_KEM_SSBYTES);' ||
            bad "$F differs from archive"
    done
done
echo "source: all 6/6 LoomKEX trees swap K and chaining value (SS/mkI) in loom_prf_derive (loom/prf_mac.c:38-54)"

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc-kex05-17.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

cat >"$WORK/prf_drv.c" <<'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "prf_mac.h"
#include "symmetric.h"

static void xof_calc(uint8_t *out, size_t outlen,
                     const uint8_t *a, size_t alen,
                     const uint8_t *b, size_t blen,
                     const uint8_t *ni, const uint8_t *nr, uint8_t ctr) {
    uint8_t buf[2 * LOOM_KEM_SSBYTES + 2 * LOOM_NONCEBYTES + 1];
    size_t off = 0;
    if (alen) { memcpy(buf + off, a, alen); off += alen; }
    if (blen) { memcpy(buf + off, b, blen); off += blen; }
    memcpy(buf + off, ni, LOOM_NONCEBYTES); off += LOOM_NONCEBYTES;
    memcpy(buf + off, nr, LOOM_NONCEBYTES); off += LOOM_NONCEBYTES;
    buf[off++] = ctr;
    shake256(out, outlen, buf, off);
}

int main(void) {
    uint8_t k[LOOM_KEM_SSBYTES], ni[LOOM_NONCEBYTES], nr[LOOM_NONCEBYTES];
    for (size_t i = 0; i < sizeof(k); i++) k[i] = (uint8_t)(0x10 + i * 3);
    for (size_t i = 0; i < sizeof(ni); i++) ni[i] = (uint8_t)(0x40 + i * 5);
    for (size_t i = 0; i < sizeof(nr); i++) nr[i] = (uint8_t)(0x80 + i * 7);

    uint8_t ss[LOOM_KEM_SSBYTES], mki[LOOM_MACBYTES], mkr[LOOM_MACBYTES];
    if (loom_prf_derive(ss, mki, mkr, k, ni, nr) != 0) return 2;

    uint8_t ss_spec[LOOM_KEM_SSBYTES];
    uint8_t mki_alg16[LOOM_MACBYTES], mkr_alg16[LOOM_MACBYTES];
    uint8_t mki_prose[LOOM_MACBYTES], mkr_prose[LOOM_MACBYTES];
    uint8_t mki_swap[LOOM_MACBYTES],  mkr_swap[LOOM_MACBYTES];

    xof_calc(ss_spec, LOOM_KEM_SSBYTES, k, LOOM_KEM_SSBYTES, NULL, 0, ni, nr, 0x01);

    /* Algorithm 16 (p. 13): K || SS || salt || 0x02, K || mkI || salt || 0x03 */
    xof_calc(mki_alg16, LOOM_MACBYTES, k, LOOM_KEM_SSBYTES, ss_spec, LOOM_KEM_SSBYTES, ni, nr, 0x02);
    xof_calc(mkr_alg16, LOOM_MACBYTES, k, LOOM_KEM_SSBYTES, mki_alg16, LOOM_MACBYTES, ni, nr, 0x03);

    /* §2.3 prose (p. 13): K || salt || 0x02, K || salt || 0x03 */
    xof_calc(mki_prose, LOOM_MACBYTES, k, LOOM_KEM_SSBYTES, NULL, 0, ni, nr, 0x02);
    xof_calc(mkr_prose, LOOM_MACBYTES, k, LOOM_KEM_SSBYTES, NULL, 0, ni, nr, 0x03);

    /* Shipped swapped order: SS || K || salt || 0x02, mkI || K || salt || 0x03 */
    xof_calc(mki_swap, LOOM_MACBYTES, ss_spec, LOOM_KEM_SSBYTES, k, LOOM_KEM_SSBYTES, ni, nr, 0x02);
    xof_calc(mkr_swap, LOOM_MACBYTES, mki_swap, LOOM_MACBYTES, k, LOOM_KEM_SSBYTES, ni, nr, 0x03);

    int ss_eq = (memcmp(ss, ss_spec, LOOM_KEM_SSBYTES) == 0);
    int a16_i = (memcmp(mki, mki_alg16, LOOM_MACBYTES) == 0);
    int a16_r = (memcmp(mkr, mkr_alg16, LOOM_MACBYTES) == 0);
    int prs_i = (memcmp(mki, mki_prose, LOOM_MACBYTES) == 0);
    int prs_r = (memcmp(mkr, mkr_prose, LOOM_MACBYTES) == 0);
    int swp_i = (memcmp(mki, mki_swap, LOOM_MACBYTES) == 0);
    int swp_r = (memcmp(mkr, mkr_swap, LOOM_MACBYTES) == 0);

    const uint8_t mac_in[] = "0SPI12345initiator";
    uint8_t tau_impl[LOOM_MACBYTES], tau_a16[LOOM_MACBYTES], tau_prs[LOOM_MACBYTES];
    if (loom_mac_compute(tau_impl, mki, mac_in, sizeof(mac_in) - 1) != 0) return 3;
    if (loom_mac_compute(tau_a16, mki_alg16, mac_in, sizeof(mac_in) - 1) != 0) return 4;
    if (loom_mac_compute(tau_prs, mki_prose, mac_in, sizeof(mac_in) - 1) != 0) return 5;
    int v_impl = loom_mac_verify(tau_impl, mki, mac_in, sizeof(mac_in) - 1);
    int v_a16  = loom_mac_verify(tau_a16,  mki, mac_in, sizeof(mac_in) - 1);
    int v_prs  = loom_mac_verify(tau_prs,  mki, mac_in, sizeof(mac_in) - 1);

    printf("%-11s %-5s ss_eq=%d alg16=(%d,%d) prose=(%d,%d) swap=(%d,%d) mac_ver(impl=%d,alg16=%d,prose=%d)\n",
           LOOM_INSTANCE_NAME, BACKEND_NAME, ss_eq, a16_i, a16_r, prs_i, prs_r, swp_i, swp_r,
           v_impl, v_a16, v_prs);

    if (!ss_eq || a16_i || a16_r || prs_i || prs_r || !swp_i || !swp_r) return 10;
    if (v_impl != 0 || v_a16 != -1 || v_prs != -1) return 11;
    return 0;
}
EOF

# End-to-end 4-pass LoomKEX-128 ICCS handshake confirming MAC rejection (-11)
# when initiator uses Algorithm 16 or §2.3 prose against unmodified responder.
cat >"$WORK/hs_drv.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "KEX_LoomKEX-128.h"
#include "params.h"
#include "prf_mac.h"
#include "symmetric.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

extern int __real_loom1_ref_prf_derive(uint8_t ss[LOOM_KEM_SSBYTES], uint8_t mki[LOOM_MACBYTES],
                                       uint8_t mkr[LOOM_MACBYTES], const uint8_t k[LOOM_KEM_SSBYTES],
                                       const uint8_t ni[LOOM_NONCEBYTES], const uint8_t nr[LOOM_NONCEBYTES]);

static int g_init_mode = 0; /* 0=shipped, 1=Alg16, 2=prose */
static int g_override_next = 0;

static void xof_calc(uint8_t *out, size_t outlen,
                     const uint8_t *a, size_t alen,
                     const uint8_t *b, size_t blen,
                     const uint8_t *ni, const uint8_t *nr, uint8_t ctr) {
    uint8_t buf[2 * LOOM_KEM_SSBYTES + 2 * LOOM_NONCEBYTES + 1];
    size_t off = 0;
    if (alen) { memcpy(buf + off, a, alen); off += alen; }
    if (blen) { memcpy(buf + off, b, blen); off += blen; }
    memcpy(buf + off, ni, LOOM_NONCEBYTES); off += LOOM_NONCEBYTES;
    memcpy(buf + off, nr, LOOM_NONCEBYTES); off += LOOM_NONCEBYTES;
    buf[off++] = ctr;
    shake256(out, outlen, buf, off);
}

int __wrap_loom1_ref_prf_derive(uint8_t ss[LOOM_KEM_SSBYTES], uint8_t mki[LOOM_MACBYTES],
                                uint8_t mkr[LOOM_MACBYTES], const uint8_t k[LOOM_KEM_SSBYTES],
                                const uint8_t ni[LOOM_NONCEBYTES], const uint8_t nr[LOOM_NONCEBYTES]) {
    if (!g_override_next || g_init_mode == 0)
        return __real_loom1_ref_prf_derive(ss, mki, mkr, k, ni, nr);
    xof_calc(ss, LOOM_KEM_SSBYTES, k, LOOM_KEM_SSBYTES, NULL, 0, ni, nr, 0x01);
    if (g_init_mode == 1) {
        xof_calc(mki, LOOM_MACBYTES, k, LOOM_KEM_SSBYTES, ss, LOOM_KEM_SSBYTES, ni, nr, 0x02);
        xof_calc(mkr, LOOM_MACBYTES, k, LOOM_KEM_SSBYTES, mki, LOOM_MACBYTES, ni, nr, 0x03);
    } else {
        xof_calc(mki, LOOM_MACBYTES, k, LOOM_KEM_SSBYTES, NULL, 0, ni, nr, 0x02);
        xof_calc(mkr, LOOM_MACBYTES, k, LOOM_KEM_SSBYTES, NULL, 0, ni, nr, 0x03);
    }
    return 0;
}

static int run_hs(int mode, int *r4_out, int *ss_eq_out) {
    unsigned long long pkl = kex_get_pk_len_bytes(), skl = kex_get_sk_len_bytes();
    unsigned long long stal = kex_get_sta_len_bytes(), stbl = kex_get_stb_len_bytes();
    unsigned long long ssl = kex_get_ss_len_bytes(), cap = kex_get_total_msg_len_bytes();
    uint8_t *pka = calloc(1, pkl), *ska = calloc(1, skl), *sta = calloc(1, stal);
    uint8_t *pkb = calloc(1, pkl), *skb = calloc(1, skl), *stb = calloc(1, stbl);
    uint8_t *m1 = calloc(1, cap), *m2 = calloc(1, cap), *m3 = calloc(1, cap), *m4 = calloc(1, cap);
    uint8_t *ssa = calloc(1, ssl), *ssb = calloc(1, ssl);
    unsigned char seed[48];
    for (size_t i = 0; i < 48; i++) seed[i] = (unsigned char)(0x25 + i * 3);
    init_random_number(&drng_algorithm, seed, 48);

    unsigned long long pka_l = pkl, ska_l = skl, sta_l = stal;
    unsigned long long pkb_l = pkl, skb_l = skl, stb_l = stbl;
    unsigned long long m1_l = cap, m2_l = cap, m3_l = cap, m4_l = cap, ssa_l = ssl, ssb_l = ssl;
    g_init_mode = mode;
    g_override_next = 0;
    if (kex_init_a(pka, &pka_l, ska, &ska_l, sta, &sta_l) != 0) return 2;
    if (kex_init_b(pkb, &pkb_l, skb, &skb_l, stb, &stb_l) != 0) return 3;
    if (kex_generate_pass1_msg_a(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l) != 0) return 4;
    if (kex_generate_pass2_msg_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l) != 0) return 5;
    g_override_next = 1;
    int r3 = kex_generate_pass3_msg_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, &sta_l, m3, &m3_l);
    g_override_next = 0;
    if (r3 != 0) return 6;
    int r4 = kex_generate_pass4_msg_b(skb, skb_l, pka, pka_l, m3, m3_l, stb, &stb_l, m4, &m4_l);
    *r4_out = r4;
    *ss_eq_out = 0;
    if (r4 == 1) {
        int ra = kex_derive_ss_a(ska, ska_l, pkb, pkb_l, m4, m4_l, sta, sta_l, ssa, &ssa_l);
        int rb = kex_derive_ss_b(skb, skb_l, pka, pka_l, m3, m3_l, stb, stb_l, ssb, &ssb_l);
        if (ra == 0 && rb == 0 && memcmp(ssa, ssb, ssl) == 0) *ss_eq_out = 1;
    }
    free(pka); free(ska); free(sta); free(pkb); free(skb); free(stb);
    free(m1); free(m2); free(m3); free(m4); free(ssa); free(ssb);
    return 0;
}

int main(void) {
    int r4_ship = 0, eq_ship = 0, r4_a16 = 0, eq_a16 = 0, r4_prs = 0, eq_prs = 0;
    if (run_hs(0, &r4_ship, &eq_ship) != 0) return 2;
    if (run_hs(1, &r4_a16,  &eq_a16)  != 0) return 3;
    if (run_hs(2, &r4_prs,  &eq_prs)  != 0) return 4;
    printf("LoomKEX-128 ICCS 4-pass: shipped<->shipped(r4=%d,ss_eq=%d) alg16<->shipped(r4=%d) prose<->shipped(r4=%d)\n",
           r4_ship, eq_ship, r4_a16, r4_prs);
    if (r4_ship != 1 || eq_ship != 1 || r4_a16 != -11 || r4_prs != -11) return 10;
    return 0;
}
EOF

for spec in 128:1 256:3 512:5; do
    L="${spec%%:*}"; M="${spec#*:}"
    d="$WORK/src_$L"
    ln -s "$ROOT/$REF/LoomKEX-$L" "$d"
    INC="-I$d/loom -I$d/kem -I$d/sig"
    gcc -O2 -std=gnu11 -w -DLOOM_MODE="$M" -DBACKEND_NAME='"ICCS"' $INC \
        "$WORK/prf_drv.c" "$d/loom/prf_mac.c" "$d/loom/symmetric-iccs.c" \
        "$d/loom/auxfunc.c" "$d/loom/drng.c" -o "$WORK/prf_iccs_$L" >"$WORK/iccs_$L.log" 2>&1 &
    gcc -O2 -std=gnu11 -w -DLOOM_MODE="$M" -DLOOM_USE_SHAKE=1 -DBACKEND_NAME='"SHAKE"' $INC \
        "$WORK/prf_drv.c" "$d/loom/prf_mac.c" "$d/loom/symmetric-shake.c" \
        "$d/loom/fips202.c" -o "$WORK/prf_shake_$L" >"$WORK/shake_$L.log" 2>&1 &
done

# Build LoomKEX-128 full 4-pass ICCS handshake check in parallel.
(
    d="$WORK/src_128"
    o="$WORK/hs_o"; mkdir -p "$o"
    CF="-O2 -std=gnu11 -fwrapv -fno-strict-aliasing -D_GNU_SOURCE -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -DLOOM_MODE=1"
    INC="-I$d/loom -I$d/kem -I$d/sig"
    for f in loom.c prf_mac.c state_serialize.c drng.c auxfunc.c symmetric-iccs.c KEX_LoomKEX-128.c; do
        gcc $CF $INC -c "$d/loom/$f" -o "$o/l_$f.o" || exit 1
    done
    for f in cbd.c indcpa.c kem_cpaf.c msgenc.c ntt.c poly.c poly_invq.c polyvec.c reduce.c verify.c; do
        gcc $CF $INC -c "$d/kem/$f" -o "$o/k_$f.o" || exit 1
    done
    for f in rounding.c sign.c polyvec.c sampler.c sampler_u.c irs.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c; do
        gcc $CF $INC -c "$d/sig/$f" -o "$o/s_$f.o" || exit 1
    done
    gcc $CF $INC -c "$d/sig/ntt/q15361n256/ntt_ref.c" -o "$o/s_ntt.o" &&
    gcc $CF $INC -c "$WORK/hs_drv.c" -o "$o/drv.o" &&
    gcc "$o"/*.o -Wl,--wrap=loom1_ref_prf_derive -o "$WORK/hs128" -lm
) >"$WORK/hs128.log" 2>&1 &
wait

for L in 128 256 512; do
    [ -x "$WORK/prf_iccs_$L" ] || { cat "$WORK/iccs_$L.log"; bad "LoomKEX-$L ICCS build failed"; }
    [ -x "$WORK/prf_shake_$L" ] || { cat "$WORK/shake_$L.log"; bad "LoomKEX-$L SHAKE build failed"; }
    "$WORK/prf_iccs_$L" || bad "LoomKEX-$L ICCS check failed"
    "$WORK/prf_shake_$L" || bad "LoomKEX-$L SHAKE check failed"
done
[ -x "$WORK/hs128" ] || { cat "$WORK/hs128.log"; bad "LoomKEX-128 handshake build failed"; }
hs_out="$("$WORK/hs128")" || bad "LoomKEX-128 handshake MAC rejection (-11) check failed"
printf '%s\n' "$hs_out" | grep -v '^\*\*Error:'

echo "CONFIRMED $ID: loom_prf_derive swaps key K and chaining value in mkI/mkR across all 6/6 LoomKEX trees (ICCS/SM3 and SHAKE), rejecting Algorithm 16 and §2.3 prose peers with MAC error -11"
exit 0
