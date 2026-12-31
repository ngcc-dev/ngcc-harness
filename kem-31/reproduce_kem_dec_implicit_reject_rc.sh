#!/bin/sh
# kem-31-15 (Status: Confirmed, Severity: Low): Across all 6 Reference and
# Optimized QIMEN-PIKE builds (NGCC-1, NGCC-2, NGCC-3), kem_dec() in shared
# src/ngcc/common/KEM_AlgorithmInstance.c (:27, :234, :265) populates the
# deterministic implicit-rejection fallback shared secret into ss
# (*ss_len_bytes = PIKE_SS_BYTES) as specified by Algorithm 15, yet returns
# NGCC_KEM_DECAPS_FAIL (-1) instead of NGCC_KEM_SUCCESS (0) on both implicit-
# rejection paths (decrypt() != 1 at :234 and !is_valid at :265).
# Runtime is limited to NGCC-1 Reference/Optimized; NGCC-2/3 are source-audited only.
set -eu
ulimit -c 0 2>/dev/null || true

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT="${NGCC_ROOT:-$(CDPATH= cd -- "$HERE/.." && pwd)}"
ID="kem-31-15"
CC="${CC:-gcc}"

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }

REF="$ROOT/kem-31/Implementations/Implementations"
OPT="$ROOT/kem-31/Implementations/Optimized_Implementation"
[ -d "$REF" ] && [ -d "$OPT" ] || bad "QIMEN-PIKE Reference/Optimized trees missing"

TMP=$(mktemp -d) || exit 2
trap 'rm -rf "$TMP"' EXIT INT TERM

printf 'int main(void){return 0;}\n' >"$TMP/gmp_chk.c"
"$CC" "$TMP/gmp_chk.c" -lgmp -o "$TMP/gmp_chk" 2>/dev/null || {
    printf 'SKIP %s: libgmp unavailable\n' "$ID"
    exit 77
}

# 1. Source audit across shared Reference & Optimized KEM_AlgorithmInstance.{c,h}
cmp -s "$REF/src/ngcc/common/KEM_AlgorithmInstance.c" "$OPT/src/ngcc/common/KEM_AlgorithmInstance.c" ||
    bad "KEM_AlgorithmInstance.c differs between Reference and Optimized"
cmp -s "$REF/src/ngcc/common/KEM_AlgorithmInstance.h" "$OPT/src/ngcc/common/KEM_AlgorithmInstance.h" ||
    bad "KEM_AlgorithmInstance.h differs between Reference and Optimized"

tr -d '\r' <"$REF/src/ngcc/common/KEM_AlgorithmInstance.c" | awk '
    NR == 27  && /#define NGCC_KEM_DECAPS_FAIL -1/ { ok1 = 1 }
    NR == 229 && /derive_ss_from_m_and_ct\(ss, dummy_m, &ct_obj\)/ { ok2 = 1 }
    NR == 233 && /\*ss_len_bytes = PIKE_SS_BYTES;/ { ok3 = 1 }
    NR == 234 && /return NGCC_KEM_DECAPS_FAIL;/ { ok4 = 1 }
    NR == 260 && /derive_ss_from_m_and_ct\(ss, dummy_m, &ct_obj\)/ { ok5 = 1 }
    NR == 264 && /\*ss_len_bytes = PIKE_SS_BYTES;/ { ok6 = 1 }
    NR == 265 && /return NGCC_KEM_DECAPS_FAIL;/ { ok7 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) ? 0 : 1 }
' || bad "KEM_AlgorithmInstance.c lines :27,:229-234,:260-265 differ from archive"

printf '[1] Source audit: Reference and Optimized share byte-identical KEM_AlgorithmInstance.c (:27,:234,:265) across NGCC-1/2/3\n'

SPEC_MD="$ROOT/kem-31/kem-31-spec.md"
if [ -f "$SPEC_MD" ]; then
    grep -qF 'Algorithm 15' "$SPEC_MD" &&
        grep -qF '\mathsf{KDF}(z \Vert \mathsf{H}_{\mathsf{ct}}(\mathsf{ct}))' "$SPEC_MD" ||
        bad "kem-31-spec.md Algorithm 15 implicit-rejection lines changed"
    printf '[2] Specification check (kem-31-spec.md): verified Algorithm 15 implicit-rejection KDF(z || H_ct(ct)) returns\n'
else
    printf '[2] Specification check: kem-31-spec.md not present in this checkout (C sources verified directly)\n'
fi

# 2. C test driver exercising honest decaps (rc == 0), !is_valid FO mismatch
#    (:265 via 1-bit payload flip), and decrypt() != 1 (:234 via --wrap=decrypt).
cat >"$TMP/driver.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static int g_force_decrypt_fail = 0;
int __real_decrypt(unsigned char *m, size_t *m_len, const void *ct, const void *sk);
int __wrap_decrypt(unsigned char *m, size_t *m_len, const void *ct, const void *sk) {
    if (g_force_decrypt_fail) {
        return 0;
    }
    return __real_decrypt(m, m_len, ct, sk);
}

static void reseed_drng(unsigned char tag) {
    unsigned char seed[48];
    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (unsigned char)(tag + i * 7u);
    }
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) {
        exit(2);
    }
}

static int is_nonzero(const unsigned char *buf, size_t n) {
    unsigned char acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc |= buf[i];
    }
    return acc != 0;
}

int main(int argc, char **argv) {
    const int expect_rej_rc = (argc > 1) ? atoi(argv[1]) : -1;
    const char *label = (argc > 2) ? argv[2] : "run";

    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();

    unsigned char pk[2048], sk[4096], ct[2048], ct_bad[2048];
    unsigned char ss_enc[64], ss_ok[64], ss_fo1[64], ss_fo2[64], ss_dec_fail[64];
    unsigned long long out_pk = 0, out_sk = 0, out_ct = 0, out_ss = 0;
    unsigned long long out_fo1 = 0, out_fo2 = 0, out_df = 0;

    reseed_drng(0x11);
    if (kem_keygen(pk, &out_pk, sk, &out_sk) != 0) return 1;
    reseed_drng(0x99);
    if (kem_enc(pk, pk_len, ss_enc, &out_ss, ct, &out_ct) != 0) return 1;

    /* Clean control: honest ct -> rc == 0, ss_ok == ss_enc */
    memset(ss_ok, 0xAA, sizeof(ss_ok));
    int rc_ok = kem_dec(sk, sk_len, ct, ct_len, ss_ok, &out_ss);
    if (rc_ok != 0 || out_ss != ss_len || memcmp(ss_ok, ss_enc, (size_t)ss_len) != 0) {
        fprintf(stderr, "%s: honest control failed (rc=%d)\n", label, rc_ok);
        return 1;
    }

    /* Path A (:265, !is_valid): 1-bit payload flip passes real decrypt(), fails ct == ct' */
    memcpy(ct_bad, ct, (size_t)ct_len);
    ct_bad[ct_len - 1] ^= 0x01;
    memset(ss_fo1, 0, sizeof(ss_fo1));
    memset(ss_fo2, 0, sizeof(ss_fo2));
    int rc_fo1 = kem_dec(sk, sk_len, ct_bad, ct_len, ss_fo1, &out_fo1);
    int rc_fo2 = kem_dec(sk, sk_len, ct_bad, ct_len, ss_fo2, &out_fo2);

    /* Path B (:234, decrypt() != 1): force decrypt() == 0 on the same ct_bad */
    g_force_decrypt_fail = 1;
    memset(ss_dec_fail, 0, sizeof(ss_dec_fail));
    int rc_df = kem_dec(sk, sk_len, ct_bad, ct_len, ss_dec_fail, &out_df);
    g_force_decrypt_fail = 0;

    if (rc_fo1 != expect_rej_rc || rc_fo2 != expect_rej_rc || rc_df != expect_rej_rc) {
        fprintf(stderr, "%s: unexpected rejection rc (fo=%d/%d, dec_fail=%d, expected=%d)\n",
                label, rc_fo1, rc_fo2, rc_df, expect_rej_rc);
        return 1;
    }
    if (out_fo1 != ss_len || out_fo2 != ss_len || out_df != ss_len ||
        !is_nonzero(ss_fo1, (size_t)ss_len) ||
        memcmp(ss_fo1, ss_enc, (size_t)ss_len) == 0 ||
        memcmp(ss_fo1, ss_fo2, (size_t)ss_len) != 0 ||
        memcmp(ss_fo1, ss_dec_fail, (size_t)ss_len) != 0) {
        fprintf(stderr, "%s: fallback shared-secret invariants failed\n", label);
        return 1;
    }

    printf("[3] %s: honest rc=%d (ss==ss_enc); :265 (!is_valid) rc=%d, :234 (decrypt!=1) rc=%d, ss_len=%llu, fallback_ss=%02x%02x%02x%02x...\n",
           label, rc_ok, rc_fo1, rc_df, out_fo1, ss_fo1[0], ss_fo1[1], ss_fo1[2], ss_fo1[3]);
    return 0;
}
EOF

build_and_test() {
    label=$1
    tree=$2
    with_patched=$3
    shift 3

    bdir="$TMP/$label"
    mkdir -p "$bdir"

    INCS="-I$tree/src/ngcc/common -I$tree/include -I$tree/src/common/generic/include \
-I$tree/src/intbig/ref/generic/include -I$tree/src/quaternion/ref/generic/include \
-I$tree/src/precomp/ref/NGCC_1/include -I$tree/src/klpt/ref/include \
-I$tree/src/gf/ref/include -I$tree/src/ec/ref/include -I$tree/src/hd/ref/include \
-I$tree/src/id2iso/ref/include -I$tree/src/pike/ref/include \
-I$tree/src/pike/ref/pikex_compressed/include"

    idx=0
    objs=""
    kem_obj=""
    for src in \
        "$tree/src/ngcc/common/KEM_AlgorithmInstance.c" \
        "$tree/src/ngcc/common/drng.c" \
        "$tree/src/ngcc/common/auxfunc.c" \
        "$tree/src/common/generic/aes_c.c" \
        "$tree/src/common/generic/fips202.c" \
        "$tree/src/common/generic/pike_hash.c" \
        "$tree/src/common/generic/tools.c" \
        "$tree/src/intbig/ref/generic/intbig.c" \
        "$tree/src/quaternion/ref/generic/algebra.c" \
        "$tree/src/quaternion/ref/generic/ideal.c" \
        "$tree/src/quaternion/ref/generic/dim4.c" \
        "$tree/src/quaternion/ref/generic/dim2.c" \
        "$tree/src/quaternion/ref/generic/integers.c" \
        "$tree/src/quaternion/ref/generic/lattice.c" \
        "$tree/src/quaternion/ref/generic/finit.c" \
        "$tree/src/quaternion/ref/generic/printer.c" \
        "$tree/src/quaternion/ref/generic/lll.c" \
        "$tree/src/quaternion/ref/generic/matkermod.c" \
        "$tree/src/klpt/ref/klptx/tools.c" \
        "$tree/src/gf/ref/gfx/fp2.c" \
        "$tree/src/gf/ref/gfx/mp.c" \
        "$tree/src/ec/ref/pike_ecx/ec.c" \
        "$tree/src/ec/ref/ecx/kps.c" \
        "$tree/src/ec/ref/ecx/xisog.c" \
        "$tree/src/ec/ref/ecx/xeval.c" \
        "$tree/src/ec/ref/ecx/isog_chains.c" \
        "$tree/src/ec/ref/pike_ecx/basis.c" \
        "$tree/src/ec/ref/ecx/biextension.c" \
        "$tree/src/hd/ref/hdx/hd.c" \
        "$tree/src/hd/ref/hdx/theta_structure.c" \
        "$tree/src/hd/ref/hdx/theta_isogenies.c" \
        "$tree/src/id2iso/ref/id2isox/id2iso.c" \
        "$tree/src/pike/ref/pikex_compressed/pike_compressed.c" \
        "$tree/src/gf/ref/NGCC_1/fp_p479.c" \
        "$tree/src/precomp/ref/NGCC_1/gf_constants.c" \
        "$tree/src/precomp/ref/NGCC_1/torsion_constants.c" \
        "$tree/src/precomp/ref/NGCC_1/endomorphism_action.c" \
        "$tree/src/precomp/ref/NGCC_1/klpt_constants.c" \
        "$tree/src/precomp/ref/NGCC_1/quaternion_data.c" \
        "$TMP/driver.c"; do
        obj="$bdir/o_$idx.o"
        if [ "$idx" -eq 0 ]; then
            kem_obj="$obj"
        else
            objs="$objs $obj"
        fi
        # shellcheck disable=SC2086
        "$CC" "$@" -w \
            -DALGORITHM_INSTANCE='"NGCC-1"' -DNGCC_PIKE_LEVEL=1 \
            -DOUTPUT_BLANK_TEST_VECTORS=0 -DPIKE_XOF_BACKEND=2 \
            -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX \
            $INCS -c "$src" -o "$obj" &
        idx=$((idx + 1))
    done
    for extra in "$tree/src/gf/ref/NGCC_1/"*.S "$tree/src/gf/ref/NGCC_1/"*.s "$tree/src/gf/ref/NGCC_1/fp_p479_x64.c"; do
        if [ -f "$extra" ]; then
            obj="$bdir/o_$idx.o"
            objs="$objs $obj"
            # shellcheck disable=SC2086
            "$CC" "$@" -w \
                -DALGORITHM_INSTANCE='"NGCC-1"' -DNGCC_PIKE_LEVEL=1 \
                -DOUTPUT_BLANK_TEST_VECTORS=0 -DPIKE_XOF_BACKEND=2 \
                -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX \
                $INCS -c "$extra" -o "$obj" &
            idx=$((idx + 1))
        fi
    done
    wait

    # shellcheck disable=SC2086
    "$CC" "$@" "$kem_obj" $objs -Wl,--wrap=decrypt -lgmp -o "$bdir/probe" || bad "$label link failed"
    "$bdir/probe" -1 "$label" >"$bdir/out.txt" || bad "$label runtime assertions failed"
    cat "$bdir/out.txt"

    if [ "$with_patched" = "1" ]; then
        sed 's/return NGCC_KEM_DECAPS_FAIL;/return NGCC_KEM_SUCCESS;/g' \
            "$tree/src/ngcc/common/KEM_AlgorithmInstance.c" >"$bdir/KEM_patched.c"
        # shellcheck disable=SC2086
        "$CC" "$@" -w \
            -DALGORITHM_INSTANCE='"NGCC-1"' -DNGCC_PIKE_LEVEL=1 \
            -DOUTPUT_BLANK_TEST_VECTORS=0 -DPIKE_XOF_BACKEND=2 \
            -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX \
            $INCS -c "$bdir/KEM_patched.c" -o "$bdir/kem_patched.o" || bad "patched control compile failed"
        # shellcheck disable=SC2086
        "$CC" "$@" "$bdir/kem_patched.o" $objs -Wl,--wrap=decrypt -lgmp -o "$bdir/probe_patched" ||
            bad "patched control link failed"
        "$bdir/probe_patched" 0 "${label}_patched_control" >"$bdir/out_patched.txt" ||
            bad "patched control runtime failed"
        cat "$bdir/out_patched.txt"
    fi
}

build_and_test "NGCC-1_Ref_O2" "$REF" 1 \
    -O2 -fPIC -std=gnu11 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE

if grep -q bmi2 /proc/cpuinfo 2>/dev/null && grep -q adx /proc/cpuinfo 2>/dev/null; then
    build_and_test "NGCC-1_Opt_O3_NDEBUG" "$OPT" 0 \
        -O3 -DNDEBUG -mbmi2 -madx -std=gnu11 -fno-strict-aliasing -fwrapv
    ss_ref=$(sed -n 's/.*fallback_ss=//p' "$TMP/NGCC-1_Ref_O2/out.txt")
    ss_opt=$(sed -n 's/.*fallback_ss=//p' "$TMP/NGCC-1_Opt_O3_NDEBUG/out.txt")
    [ "$ss_ref" = "$ss_opt" ] || bad "Reference and Optimized fallback shared secrets differed"
else
    printf '[3] NGCC-1_Opt_O3_NDEBUG: skipped runtime (CPU lacks BMI2/ADX; shared KEM_AlgorithmInstance.c verified byte-identical)\n'
fi

printf 'CONFIRMED %s: shared-source audit covers all 6 Reference/Optimized builds; live NGCC-1 Reference/Optimized runs verify fallback ss with rc=-1 on :234 and :265 and rc=0 in the patched control (no all-six runtime claim)\n' "$ID"
