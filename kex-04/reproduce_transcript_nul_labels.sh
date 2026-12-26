#!/bin/sh
# kex-04-10 (GH #415): All 12 DKEX trees define 15-byte domain-separation labels
# "DKEX-KSIG-{128,256,512}-{A,B}" while setting ADKEX_LABEL_BITS = 128 (16 B),
# so adkex_derand.c:22-23 copies each literal's trailing 0x00 NUL terminator
# into the transcript hash T at offsets 15 and 31 against kex-04-spec.pdf §2.4
# Algorithms 16-17 (pp. 18-20).
#
# Verifies:
# 1. Source lines across all 12 DKEX trees.
# 2. Exact label strlen=15, sizeof=16, ADKEX_LABEL_BITS=128, NUL bytes at [15,31].
# 3. Full 3-pass public-API cross-interop via RTLD_LOCAL shared libraries
#    (unmodified 128-bit vs spec-literal 120-bit/15-byte labels): 10/10 self-
#    interop controls vs 0/10 cross-interop in both directions at all 3 levels.
set -eu
ROOT="${NGCC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT" || exit 2
ID=kex-04-10
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

IMPL="kex-04/Implementations"
for N in 128 256 512; do
    for T in Reference_Implementation Optimized_Implementation \
             Additional_Implementation/AArch64_NEON Additional_Implementation/Cortex-M4; do
        D="$IMPL/$T/DKEX-$N"
        grep -Fq '#  define ADKEX_LABEL_A         "DKEX-KSIG-128-A"' "$D/ADKEX_parameters.h" &&
        grep -Fq '#  define ADKEX_LABEL_A         "DKEX-KSIG-256-A"' "$D/ADKEX_parameters.h" &&
        grep -Fq '#  define ADKEX_LABEL_A         "DKEX-KSIG-512-A"' "$D/ADKEX_parameters.h" &&
        grep -Fq '#define ADKEX_LABEL_BITS       128' "$D/ADKEX_parameters.h" &&
        grep -Fq 'memcpy(p, ADKEX_LABEL_A, ADKEX_LABEL_BITS / 8);' "$D/adkex_derand.c" &&
        grep -Fq 'memcpy(p, ADKEX_LABEL_B, ADKEX_LABEL_BITS / 8);' "$D/adkex_derand.c" ||
            bad "$D differs from archive"
    done
done
echo "source: all 12 DKEX trees define 15-byte labels with ADKEX_LABEL_BITS=128 and copy 16 bytes each into transcript T"

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc-kex04-10.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

cat >"$WORK/byte_check.c" <<'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "ADKEX_parameters.h"

int main(void) {
    uint8_t buf[2 * (ADKEX_LABEL_BITS / 8)];
    memset(buf, 0xFF, sizeof(buf));
    memcpy(buf, ADKEX_LABEL_A, ADKEX_LABEL_BITS / 8);
    memcpy(buf + ADKEX_LABEL_BITS / 8, ADKEX_LABEL_B, ADKEX_LABEL_BITS / 8);
    printf("DKEX-%d bytes: strlen_A=%zu sizeof_A=%zu label_bits=%d buf[15]=0x%02x buf[31]=0x%02x\n",
           ADKEX_MODE, strlen(ADKEX_LABEL_A), sizeof(ADKEX_LABEL_A),
           ADKEX_LABEL_BITS, buf[15], buf[31]);
    if (strlen(ADKEX_LABEL_A) != 15 || sizeof(ADKEX_LABEL_A) != 16 ||
        strlen(ADKEX_LABEL_B) != 15 || sizeof(ADKEX_LABEL_B) != 16 ||
        ADKEX_LABEL_BITS != 128 || buf[15] != 0x00 || buf[31] != 0x00)
        return 10;
    return 0;
}
EOF

cat >"$WORK/interop_drv.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef unsigned long long (*u64_fn)(void);
typedef int (*init_fn)(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *,
                       unsigned char *, unsigned long long *);
typedef int (*p1_fn)(unsigned char *, unsigned long long, unsigned char *, unsigned long long,
                     unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
typedef int (*p2_fn)(unsigned char *, unsigned long long, unsigned char *, unsigned long long,
                     unsigned char *, unsigned long long, unsigned char *, unsigned long long *,
                     unsigned char *, unsigned long long *);
typedef int (*p3_fn)(unsigned char *, unsigned long long, unsigned char *, unsigned long long,
                     unsigned char *, unsigned long long, unsigned char *, unsigned long long *,
                     unsigned char *, unsigned long long *);
typedef int (*da_fn)(unsigned char *, unsigned long long, unsigned char *, unsigned long long,
                     unsigned char *, unsigned long long, unsigned char *, unsigned long long,
                     unsigned char *, unsigned long long *);
typedef int (*db_fn)(unsigned char *, unsigned long long, unsigned char *, unsigned long long,
                     unsigned char *, unsigned long long, unsigned char *, unsigned long long,
                     unsigned char *, unsigned long long *);
typedef int (*seed_fn)(void *, const unsigned char *, unsigned long long);

struct api {
    void *h;
    void *drng;
    seed_fn seed;
    u64_fn pk_len, sk_len, sta_len, stb_len, ss_len, msg_len;
    init_fn init_a, init_b;
    p1_fn pass1;
    p2_fn pass2;
    p3_fn pass3;
    da_fn derive_a;
    db_fn derive_b;
};

static int load_api(struct api *a, const char *path) {
    a->h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!a->h) { fprintf(stderr, "dlopen %s: %s\n", path, dlerror()); return -1; }
    a->drng = dlsym(a->h, "drng_algorithm");
    a->seed = (seed_fn)dlsym(a->h, "init_random_number");
    a->pk_len = (u64_fn)dlsym(a->h, "kex_get_pk_len_bytes");
    a->sk_len = (u64_fn)dlsym(a->h, "kex_get_sk_len_bytes");
    a->sta_len = (u64_fn)dlsym(a->h, "kex_get_sta_len_bytes");
    a->stb_len = (u64_fn)dlsym(a->h, "kex_get_stb_len_bytes");
    a->ss_len = (u64_fn)dlsym(a->h, "kex_get_ss_len_bytes");
    a->msg_len = (u64_fn)dlsym(a->h, "kex_get_total_msg_len_bytes");
    a->init_a = (init_fn)dlsym(a->h, "kex_init_a");
    a->init_b = (init_fn)dlsym(a->h, "kex_init_b");
    a->pass1 = (p1_fn)dlsym(a->h, "kex_generate_pass1_msg_a");
    a->pass2 = (p2_fn)dlsym(a->h, "kex_generate_pass2_msg_b");
    a->pass3 = (p3_fn)dlsym(a->h, "kex_generate_pass3_msg_a");
    a->derive_a = (da_fn)dlsym(a->h, "kex_derive_ss_a");
    a->derive_b = (db_fn)dlsym(a->h, "kex_derive_ss_b");
    if (!a->drng || !a->seed || !a->init_a || !a->pass3 || !a->derive_b) return -2;
    return 0;
}

static void run_pair(const struct api *A, const struct api *B, int n, int *ok_out, int *p3fail_out) {
    unsigned long long pkl = A->pk_len(), skl = A->sk_len();
    unsigned long long stal = A->sta_len(), stbl = B->stb_len();
    unsigned long long ssl = A->ss_len(), cap = A->msg_len();
    uint8_t *pka = calloc(1, pkl), *ska = calloc(1, skl), *sta = calloc(1, stal);
    uint8_t *pkb = calloc(1, pkl), *skb = calloc(1, skl), *stb = calloc(1, stbl);
    uint8_t *m1 = calloc(1, cap), *m2 = calloc(1, cap), *m3 = calloc(1, cap);
    uint8_t *ssa = calloc(1, ssl), *ssb = calloc(1, ssl);
    int ok = 0, p3f = 0;

    for (int t = 0; t < n; t++) {
        unsigned char sA[48], sB[48];
        for (size_t i = 0; i < 48; i++) {
            sA[i] = (unsigned char)(0x11 + t * 17 + i * 3);
            sB[i] = (unsigned char)(0x81 + t * 23 + i * 5);
        }
        A->seed(A->drng, sA, 48);
        B->seed(B->drng, sB, 48);
        unsigned long long pka_l = pkl, ska_l = skl, sta_l = stal;
        unsigned long long pkb_l = pkl, skb_l = skl, stb_l = stbl;
        unsigned long long m1_l = cap, m2_l = cap, m3_l = cap, ssa_l = ssl, ssb_l = ssl;
        if (A->init_a(pka, &pka_l, ska, &ska_l, sta, &sta_l) != 0) continue;
        if (B->init_b(pkb, &pkb_l, skb, &skb_l, stb, &stb_l) != 0) continue;
        if (A->pass1(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l) != 0) continue;
        if (B->pass2(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l) != 0) continue;
        int r3 = A->pass3(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, &sta_l, m3, &m3_l);
        if (r3 == -1) { p3f++; continue; }
        if (r3 != 1) continue;
        int ra = A->derive_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, sta_l, ssa, &ssa_l);
        int rb = B->derive_b(skb, skb_l, pka, pka_l, m3, m3_l, stb, stb_l, ssb, &ssb_l);
        if (ra == 0 && rb == 0 && ssa_l == ssl && ssb_l == ssl && memcmp(ssa, ssb, ssl) == 0)
            ok++;
    }
    free(pka); free(ska); free(sta); free(pkb); free(skb); free(stb);
    free(m1); free(m2); free(m3); free(ssa); free(ssb);
    *ok_out = ok;
    *p3fail_out = p3f;
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    struct api ship, spec;
    if (load_api(&ship, argv[2]) != 0 || load_api(&spec, argv[3]) != 0) return 3;
    int ok_ss = 0, f_ss = 0, ok_pp = 0, f_pp = 0, ok_sp = 0, f_sp = 0, ok_ps = 0, f_ps = 0;
    run_pair(&ship, &ship, 10, &ok_ss, &f_ss);
    run_pair(&spec, &spec, 10, &ok_pp, &f_pp);
    run_pair(&ship, &spec, 10, &ok_sp, &f_sp);
    run_pair(&spec, &ship, 10, &ok_ps, &f_ps);
    printf("DKEX-%s interop: ship<->ship=%d/10(p3fail=%d) spec15<->spec15=%d/10(p3fail=%d) "
           "ship(A)<->spec15(B)=%d/10(p3fail=%d) spec15(A)<->ship(B)=%d/10(p3fail=%d)\n",
           argv[1], ok_ss, f_ss, ok_pp, f_pp, ok_sp, f_sp, ok_ps, f_ps);
    dlclose(ship.h);
    dlclose(spec.h);
    if (ok_ss != 10 || f_ss != 0 || ok_pp != 10 || f_pp != 0 ||
        ok_sp != 0 || f_sp != 10 || ok_ps != 0 || f_ps != 10)
        return 10;
    return 0;
}
EOF

cat >"$WORK/drng_def.c" <<'EOF'
#include "drng.h"
DRNG_ctx drng_algorithm;
EOF

gcc -O2 -Wall "$WORK/interop_drv.c" -ldl -o "$WORK/interop_drv" || bad "interop_drv build failed"

build_pair() {
    N="$1"; lv="$2"
    D="$IMPL/Reference_Implementation/DKEX-$N"
    CF="-std=c99 -O2 -fPIC -w -fcommon -DDKE_FORCE_SCALAR -DADKEX_MODE=$N -DDKE_MODE=$N -DDKE_HASH=0 -DDKE_RANDOM=0 -DADKEX_SIG_BACKEND_MLDSA -DADKEX_SIG_MLDSA_LEVEL=$lv -DDILITHIUM_MODE=$lv"

    gcc $CF -I"$D" "$WORK/byte_check.c" -o "$WORK/bc_$N" || return 1

    mkdir -p "$WORK/o_ship_$N" "$WORK/o_spec_$N" "$WORK/inc_spec_$N"
    sed 's/^#define ADKEX_LABEL_BITS[[:space:]]*128$/#define ADKEX_LABEL_BITS       120/' \
        "$D/ADKEX_parameters.h" > "$WORK/inc_spec_$N/ADKEX_parameters.h"
    grep -Fq '#define ADKEX_LABEL_BITS       120' "$WORK/inc_spec_$N/ADKEX_parameters.h" || return 1

    # Shared core & dilithium objects (do not depend on ADKEX_LABEL_BITS)
    gcc $CF -I"$D" -c "$WORK/drng_def.c" -o "$WORK/o_ship_$N/core_drng_def.o" || return 1
    for f in sm3 dke_sm3 dke_hash reduce ntt poly polyvec random_sampling dke_utils packing verify dkecpa drng auxfunc; do
        gcc $CF -I"$D" -c "$D/$f.c" -o "$WORK/o_ship_$N/core_$f.o" || return 1
    done
    for f in fips202 ntt packing poly polyvec reduce rounding sign symmetric-shake; do
        gcc $CF -I"$D/dilithium" -c "$D/dilithium/$f.c" -o "$WORK/o_ship_$N/dil_$f.o" || return 1
    done

    # Layer objects for unmodified ship (128-bit) and spec-literal (120-bit).
    # Copy adkex_derand.{c,h} into inc_spec_$N so #include "ADKEX_parameters.h"
    # (including from adkex_derand.h) resolves to the 120-bit header, and assert
    # ADKEX_LABEL_BITS == 120 at compile time.
    cp "$D/adkex_derand.h" "$WORK/inc_spec_$N/adkex_derand.h" || return 1
    {
        cat "$D/adkex_derand.c"
        printf '\n#if ADKEX_LABEL_BITS != 120\n#error "ADKEX_LABEL_BITS not 120"\n#endif\n'
    } > "$WORK/inc_spec_$N/adkex_derand.c"
    for f in adkex_derand adkex_sig_mldsa KEX_AlgorithmInstance randombytes; do
        gcc $CF -I"$D" -I"$D/dilithium" -c "$D/$f.c" -o "$WORK/o_ship_$N/lay_$f.o" || return 1
        src="$D/$f.c"
        [ "$f" = "adkex_derand" ] && src="$WORK/inc_spec_$N/adkex_derand.c"
        gcc $CF -I"$WORK/inc_spec_$N" -I"$D" -I"$D/dilithium" -c "$src" -o "$WORK/o_spec_$N/lay_$f.o" || return 1
    done

    gcc -shared "$WORK/o_ship_$N"/*.o -o "$WORK/libship_$N.so" -lm || return 1
    gcc -shared "$WORK/o_ship_$N"/core_*.o "$WORK/o_ship_$N"/dil_*.o "$WORK/o_spec_$N"/lay_*.o \
        -o "$WORK/libspec15_$N.so" -lm || return 1
}

for spec in 128:2 256:5 512:5; do
    N="${spec%%:*}"; lv="${spec#*:}"
    build_pair "$N" "$lv" >"$WORK/b_$N.log" 2>&1 &
done
wait

for N in 128 256 512; do
    [ -x "$WORK/bc_$N" ] && [ -f "$WORK/libship_$N.so" ] && [ -f "$WORK/libspec15_$N.so" ] ||
        { cat "$WORK/b_$N.log"; bad "DKEX-$N build failed"; }
    "$WORK/bc_$N" || bad "DKEX-$N label byte check failed"
    "$WORK/interop_drv" "$N" "$WORK/libship_$N.so" "$WORK/libspec15_$N.so" ||
        bad "DKEX-$N cross-interop check failed"
done

echo "CONFIRMED $ID: all 12 DKEX trees absorb trailing 0x00 NUL bytes at offsets 15 and 31 in transcript T, breaking 3-pass interop (0/10 in both directions at DKEX-128/256/512) against spec-literal 15-byte-label peers"
exit 0
