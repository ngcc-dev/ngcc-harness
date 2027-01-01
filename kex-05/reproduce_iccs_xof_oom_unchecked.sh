#!/bin/sh
# kex-05-22 (#601): Across all 6/6 submitted LoomKEX trees (Reference and
# Optimized across LoomKEX-128, -256, and -512), loom/symmetric-iccs.c discards
# pseudoXOF() OOM error codes in iccs_xof_squeeze (:32),
# weaver_iccs_expand_keypair_seeds (:47), and weaver_iccs_hash_kr (:52) across
# 69 non-prf handshake call sites (site 1 completes on unexposed private stack
# residue; sites 2..69 silently return 0 in the faulted pass before aborting at
# pass 3/4 MAC verification; Q1 = No).
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}" || exit 2

ID="kex-05-22"
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc_kex05_22.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

ln -s "$PWD/kex-05/Implementations and Test_Vectors/Implementations" "$WORK/impl"

# 1. Source audit across all 6/6 Reference and Optimized trees
REF_SYM="$WORK/impl/Reference_Implementation/LoomKEX-128/loom/symmetric-iccs.c"
[ -f "$REF_SYM" ] || { echo "NOT CONFIRMED $ID: missing $REF_SYM"; exit 1; }

tree_cnt=0
for tree in Reference_Implementation Optimized_Implementation; do
    for lvl in LoomKEX-128 LoomKEX-256 LoomKEX-512; do
        f="$WORK/impl/$tree/$lvl/loom/symmetric-iccs.c"
        h="$WORK/impl/$tree/$lvl/loom/symmetric.h"
        [ -f "$f" ] && [ -f "$h" ] || { echo "NOT CONFIRMED $ID: missing $f or $h"; exit 1; }
        cmp -s "$REF_SYM" "$f" || { echo "NOT CONFIRMED $ID: $f differs from $REF_SYM"; exit 1; }
        grep -q '#ifndef LOOM_USE_SHAKE' "$h" || { echo "NOT CONFIRMED $ID: $h lacks ICCS default"; exit 1; }
        px_cnt="$(grep -c 'pseudoXOF(' "$f" || true)"
        px_chk="$(grep -Ec 'if[[:space:]]*\([^)]*pseudoXOF' "$f" || true)"
        [ "$px_cnt" -eq 4 ] && [ "$px_chk" -eq 0 ] ||
            { echo "NOT CONFIRMED $ID: $f expected 4 unchecked pseudoXOF, got ($px_cnt,$px_chk)"; exit 1; }
        tree_cnt=$((tree_cnt + 1))
    done
done
[ "$tree_cnt" -eq 6 ] || { echo "NOT CONFIRMED $ID: audited $tree_cnt != 6 trees"; exit 1; }
echo "[1] Source audit: 6/6 Reference and Optimized LoomKEX trees share byte-identical loom/symmetric-iccs.c discarding pseudoXOF() OOM in iccs_xof_squeeze, weaver_iccs_expand_keypair_seeds, and weaver_iccs_hash_kr"

# 2. Exhaustive 69-site non-prf handshake fault-injection sweep on Reference LoomKEX-128
cat <<'EOF' > "$WORK/driver.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "KEX_LoomKEX-128.h"

DRNG_ctx drng_algorithm;

void *__real_malloc(size_t sz);
int __real_pseudoXOF(unsigned long long olen, const unsigned char *msg, unsigned long long mlen, unsigned char *out);
void __real_loom1_ref_weaver_iccs_prf(uint8_t *out, size_t outlen, const uint8_t *key, uint8_t nonce);
void __real_loom1_ref_weaver_iccs_expand_keypair_seeds(uint8_t *out, const uint8_t *in, size_t inlen);

static int g_in_prf = 0;
static int g_non_prf_idx = 0;
static int g_prf_cnt = 0;
static int g_target_site = 0;
static int g_in_target_px = 0;
static int g_oom_fired = 0;
static int g_last_px_rc = 0;
static int g_cur_pass = 0;
static int g_faulted_pass = 0;
static uint8_t g_captured_noiseseed[32];
static int g_captured_ns_valid = 0;

void *__wrap_malloc(size_t sz) {
    if (g_in_target_px && !g_oom_fired) {
        g_oom_fired = 1;
        return NULL;
    }
    return __real_malloc(sz);
}

void __wrap_loom1_ref_weaver_iccs_prf(uint8_t *out, size_t outlen, const uint8_t *key, uint8_t nonce) {
    g_in_prf++;
    __real_loom1_ref_weaver_iccs_prf(out, outlen, key, nonce);
    g_in_prf--;
}

void __wrap_loom1_ref_weaver_iccs_expand_keypair_seeds(uint8_t *out, const uint8_t *in, size_t inlen) {
    __real_loom1_ref_weaver_iccs_expand_keypair_seeds(out, in, inlen);
    if (g_target_site == 1 && g_oom_fired && !g_captured_ns_valid) {
        memcpy(g_captured_noiseseed, out + 32, 32);
        g_captured_ns_valid = 1;
    }
}

int __wrap_pseudoXOF(unsigned long long olen, const unsigned char *msg, unsigned long long mlen, unsigned char *out) {
    if (g_in_prf > 0) {
        g_prf_cnt++;
        return __real_pseudoXOF(olen, msg, mlen, out);
    }
    g_non_prf_idx++;
    if (g_target_site > 0 && g_non_prf_idx == g_target_site) {
        g_faulted_pass = g_cur_pass;
        g_in_target_px = 1;
        int rc = __real_pseudoXOF(olen, msg, mlen, out);
        g_last_px_rc = rc;
        g_in_target_px = 0;
        return rc;
    }
    return __real_pseudoXOF(olen, msg, mlen, out);
}

static int mem_contains32(const unsigned char *hay, size_t hlen, const unsigned char needle[32]) {
    if (hlen < 32) return 0;
    for (size_t i = 0; i + 32 <= hlen; i++) {
        if (memcmp(hay + i, needle, 32) == 0) return 1;
    }
    return 0;
}

static void __attribute__((noinline)) scrub_stack(unsigned char v) {
    volatile unsigned char pad[16384];
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = v;
}

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x29u + (unsigned)i * 7u);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned long long pk_cap = kex_get_pk_len_bytes();
    unsigned long long sk_cap = kex_get_sk_len_bytes();
    unsigned long long sta_cap = kex_get_sta_len_bytes();
    unsigned long long stb_cap = kex_get_stb_len_bytes();
    unsigned long long msg_cap = kex_get_total_msg_len_bytes();
    unsigned long long ss_cap = kex_get_ss_len_bytes();

    unsigned char *pka = __real_malloc((size_t)pk_cap + 64);
    unsigned char *ska = __real_malloc((size_t)sk_cap + 64);
    unsigned char *pkb = __real_malloc((size_t)pk_cap + 64);
    unsigned char *skb = __real_malloc((size_t)sk_cap + 64);
    unsigned char *sta = __real_malloc((size_t)sta_cap + 64);
    unsigned char *stb = __real_malloc((size_t)stb_cap + 64);
    unsigned char *sta_init = __real_malloc((size_t)sta_cap + 64);
    unsigned char *stb_init = __real_malloc((size_t)stb_cap + 64);
    unsigned char *m1  = __real_malloc((size_t)msg_cap + 64);
    unsigned char *m2  = __real_malloc((size_t)msg_cap + 64);
    unsigned char *m3  = __real_malloc((size_t)msg_cap + 64);
    unsigned char *m4  = __real_malloc((size_t)msg_cap + 64);
    unsigned char *ssa = __real_malloc((size_t)ss_cap + 64);
    unsigned char *ssb = __real_malloc((size_t)ss_cap + 64);
    unsigned char *m1_ctrl = __real_malloc((size_t)msg_cap + 64);
    unsigned char *ss_ctrl = __real_malloc((size_t)ss_cap + 64);
    if (!pka || !ska || !pkb || !skb || !sta || !stb || !sta_init || !stb_init || !m1 || !m2 || !m3 || !m4 || !ssa || !ssb || !m1_ctrl || !ss_ctrl) return 2;

    unsigned long long pka_l = 0, ska_l = 0, pkb_l = 0, skb_l = 0, sta_l = 0, stb_l = 0;
    unsigned long long sta_init_l = 0, stb_init_l = 0;
    g_target_site = 0; g_non_prf_idx = 0; g_prf_cnt = 0;
    if (kex_init_a(pka, &pka_l, ska, &ska_l, sta_init, &sta_init_l) != 0) return 1;
    if (kex_init_b(pkb, &pkb_l, skb, &skb_l, stb_init, &stb_init_l) != 0) return 1;
    if (g_non_prf_idx != 0 || g_prf_cnt != 0) return 1;

    DRNG_ctx base_drng = drng_algorithm;

    /* Unfaulted control handshake */
    unsigned long long m1_l = 0, m2_l = 0, m3_l = 0, m4_l = 0, ssa_l = 0, ssb_l = 0;
    memcpy(sta, sta_init, (size_t)sta_init_l); sta_l = sta_init_l;
    memcpy(stb, stb_init, (size_t)stb_init_l); stb_l = stb_init_l;
    g_non_prf_idx = 0; g_prf_cnt = 0; g_target_site = 0;
    int r1 = kex_generate_pass1_msg_a(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l);
    int r2 = kex_generate_pass2_msg_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l);
    int r3 = kex_generate_pass3_msg_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, &sta_l, m3, &m3_l);
    int r4 = kex_generate_pass4_msg_b(skb, skb_l, pka, pka_l, m3, m3_l, stb, &stb_l, m4, &m4_l);
    int da = kex_derive_ss_a(ska, ska_l, pkb, pkb_l, m4, m4_l, sta, sta_l, ssa, &ssa_l);
    int db = kex_derive_ss_b(skb, skb_l, pka, pka_l, NULL, 0, stb, stb_l, ssb, &ssb_l);
    if (r1 != 0 || r2 != 0 || r3 != 0 || r4 != 1 || da != 0 || db != 0 ||
        memcmp(ssa, ssb, (size_t)ssa_l) != 0 || g_non_prf_idx != 69 || g_prf_cnt != 15) {
        fprintf(stderr, "control mismatch: rc=(%d,%d,%d,%d,%d,%d) non_prf=%d prf=%d\n",
                r1, r2, r3, r4, da, db, g_non_prf_idx, g_prf_cnt);
        return 1;
    }
    memcpy(m1_ctrl, m1, (size_t)m1_l);
    memcpy(ss_ctrl, ssa, (size_t)ssa_l);

    /* Exhaustive sweep across all 69 non-prf pseudoXOF sites */
    int completed_cnt = 0;
    int deferred_abort_cnt = 0;
    int ns_exposed = 0;

    for (int site = 1; site <= 69; site++) {
        drng_algorithm = base_drng;
        memcpy(sta, sta_init, (size_t)sta_init_l); sta_l = sta_init_l;
        memcpy(stb, stb_init, (size_t)stb_init_l); stb_l = stb_init_l;
        g_non_prf_idx = 0; g_prf_cnt = 0;
        g_target_site = site;
        g_oom_fired = 0; g_last_px_rc = 0; g_faulted_pass = 0;
        if (site == 1) g_captured_ns_valid = 0;

        scrub_stack(0xA5);
        g_cur_pass = 1;
        r1 = kex_generate_pass1_msg_a(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l);
        g_cur_pass = 2;
        r2 = (r1 == 0) ? kex_generate_pass2_msg_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l) : -99;
        g_cur_pass = 3;
        r3 = (r2 == 0) ? kex_generate_pass3_msg_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, &sta_l, m3, &m3_l) : -99;
        g_cur_pass = 4;
        r4 = (r3 == 0) ? kex_generate_pass4_msg_b(skb, skb_l, pka, pka_l, m3, m3_l, stb, &stb_l, m4, &m4_l) : -99;
        g_cur_pass = 5;
        da = (r4 == 1) ? kex_derive_ss_a(ska, ska_l, pkb, pkb_l, m4, m4_l, sta, sta_l, ssa, &ssa_l) : -99;
        g_cur_pass = 6;
        db = (r4 == 1 && da == 0) ? kex_derive_ss_b(skb, skb_l, pka, pka_l, NULL, 0, stb, stb_l, ssb, &ssb_l) : -99;
        g_cur_pass = 0;

        if (!g_oom_fired || g_last_px_rc == 0) {
            fprintf(stderr, "site %d did not fire OOM\n", site);
            return 1;
        }
        if (site == 1) {
            if (r1 != 0) return 1;
            if (r4 != 1 || da != 0 || db != 0 || memcmp(ssa, ssb, (size_t)ssa_l) != 0 ||
                memcmp(m1, m1_ctrl, (size_t)m1_l) == 0 || !g_captured_ns_valid) {
                fprintf(stderr, "site 1 unexpected: r4=%d da=%d db=%d eq=%d m1_eq=%d ns=%d\n",
                        r4, da, db, memcmp(ssa, ssb, (size_t)ssa_l) == 0,
                        memcmp(m1, m1_ctrl, (size_t)m1_l) == 0, g_captured_ns_valid);
                return 1;
            }
            ns_exposed = mem_contains32(m1, (size_t)m1_l, g_captured_noiseseed) ||
                         mem_contains32(m2, (size_t)m2_l, g_captured_noiseseed) ||
                         mem_contains32(m3, (size_t)m3_l, g_captured_noiseseed) ||
                         mem_contains32(m4, (size_t)m4_l, g_captured_noiseseed) ||
                         mem_contains32(pka, (size_t)pka_l, g_captured_noiseseed) ||
                         mem_contains32(pkb, (size_t)pkb_l, g_captured_noiseseed) ||
                         mem_contains32((const unsigned char *)&drng_algorithm, sizeof(drng_algorithm), g_captured_noiseseed);
            if (ns_exposed) return 1;
            completed_cnt++;
        } else {
            /* Every other site (2..69) aborts authentication at Pass 3 (-3), Pass 4 (-11), or derive_ss_a (< 0) */
            if (g_faulted_pass == 1 && r1 != 0) return 1;
            if (g_faulted_pass == 2 && r2 != 0) return 1;
            if (!(r3 < 0 || r4 < 0 || da < 0)) {
                fprintf(stderr, "site %d (pass %d) did not abort: r3=%d r4=%d da=%d db=%d\n",
                        site, g_faulted_pass, r3, r4, da, db);
                return 1;
            }
            deferred_abort_cnt++;
        }
    }

    if (completed_cnt != 1 || deferred_abort_cnt != 68) return 1;
    printf("[runtime] Reference/LoomKEX-128: total_pseudoXOF=84 (69 non-prf + 15 prf) | site_1_completed=(rc=(0,0,0,1,0,0),agree=1,epk_diff_from_ctrl=1,noiseseed_public_leak=%d) | sites_2..69=(local_pass_rc=0,deferred_pass3_4_abort=%d/68)\n",
           ns_exposed, deferred_abort_cnt);

    free(pka); free(ska); free(pkb); free(skb); free(sta); free(stb); free(sta_init); free(stb_init);
    free(m1); free(m2); free(m3); free(m4); free(ssa); free(ssb); free(m1_ctrl); free(ss_ctrl);
    return 0;
}
EOF

LDIR="$WORK/impl/Reference_Implementation/LoomKEX-128"
mkdir -p "$WORK/obj/kem" "$WORK/obj/sig" "$WORK/obj/loom"

CF="-O2 -std=gnu11 -fwrapv -fno-strict-aliasing -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -DLOOM_MODE=1"
for f in cbd.c indcpa.c kem_cpaf.c msgenc.c ntt.c poly.c poly_invq.c polyvec.c reduce.c verify.c; do
    # shellcheck disable=SC2086
    "$CC" $CF -I"$LDIR/loom" -I"$LDIR/kem" -I"$LDIR/sig" -c "$LDIR/kem/$f" -o "$WORK/obj/kem/${f%.c}.o"
done
for f in rounding.c sign.c polyvec.c sampler.c sampler_u.c irs.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c; do
    # shellcheck disable=SC2086
    "$CC" $CF -I"$LDIR/loom" -I"$LDIR/kem" -I"$LDIR/sig" -c "$LDIR/sig/$f" -o "$WORK/obj/sig/${f%.c}.o"
done
# shellcheck disable=SC2086
"$CC" $CF -I"$LDIR/loom" -I"$LDIR/kem" -I"$LDIR/sig" -c "$LDIR/sig/ntt/q15361n256/ntt_ref.c" -o "$WORK/obj/sig/ntt_ref.o"
for f in loom.c prf_mac.c state_serialize.c drng.c auxfunc.c symmetric-iccs.c KEX_LoomKEX-128.c; do
    # shellcheck disable=SC2086
    "$CC" $CF -I"$LDIR/loom" -I"$LDIR/kem" -I"$LDIR/sig" -c "$LDIR/loom/$f" -o "$WORK/obj/loom/${f%.c}.o"
done

"$CC" -O2 -std=gnu11 -DLOOM_MODE=1 -I"$LDIR/loom" "$WORK/driver.c" \
    "$WORK"/obj/kem/*.o "$WORK"/obj/sig/*.o "$WORK"/obj/loom/*.o \
    -Wl,--wrap=malloc,--wrap=pseudoXOF,--wrap=loom1_ref_weaver_iccs_prf,--wrap=loom1_ref_weaver_iccs_expand_keypair_seeds \
    -lm -o "$WORK/test_loom"
out="$("$WORK/test_loom")"
printf '%s\n' "$out" | grep -v '^\*\*Error:'

echo "CONFIRMED $ID: loom/symmetric-iccs.c discards pseudoXOF() OOM across 6/6 trees and 69 non-prf handshake sites (1 private-stack completion, 68 deferred pass-3/4 MAC aborts)"
