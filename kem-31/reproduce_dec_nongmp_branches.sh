#!/bin/sh
# kem-31-13: QIMEN-PIKE decapsulation (KEM_AlgorithmInstance.c:227 -> decrypt(),
# executed before the FO re-encryption check at :245) executes secret-dependent
# branches at non-GMP sites across ALL six Reference and Optimized trees
# (NGCC-1/2/3): fp2_dlog_2e_rec (biextension.c:456,466, including per-bit
# fp2_mul count asymmetry), translate (biextension.c:203,207),
# theta_isogenies.c (base_change, gluing_comput, gluing_eval_point,
# splitting_comput), ec.c (is_jac_equal, DBL, ADD), and ibz_to_digits
# (intbig.c:744,749). In addition, Optimized fp_inv adds a secret-dependent
# zero-check early return across ALL three Optimized levels (NGCC_1/fp_p479.c:342,
# NGCC_2/fp_p765.c:345, NGCC_3/fp_p1534_opt.c:367; Ref fp_inv calls branchless
# modinv), contradicting kem-31-spec.pdf Appendix B (p. 81), and Clang -O3
# compiles Optimized NGCC-1 fp_sqrt (fp_p479.c:363) into a conditional jump.
#
# Checks:
#   1. Source audit across all 6 Ref & Opt trees (byte-identity of
#      biextension.c, ec.c, intbig.c, pike_compressed.c, KEM_AlgorithmInstance.c;
#      PIKE_PROFILE-only diff in theta_isogenies.c; Opt fp_inv zero check at
#      NGCC-1/2/3 vs Ref branchless modinv).
#   2. Disassembly (objdump) of Opt fp_inv across NGCC-1/2/3 ($CC -O3 and
#      optional Clang -O3 when available), plus Opt NGCC-1 fp_sqrt (GCC -O3
#      branchless vs Clang -O3 conditional jump).
#   3. Valgrind Memcheck (ctgrind) on NGCC-1 Ref ($CC -O2) and, when BMI2/ADX
#      are available, Opt ($CC -O2 -mbmi2 -madx) decrypt(), tainting ONLY
#      sk.{deg,alpha,beta,iota} vs 0/0 untainted controls, confirming non-GMP
#      sites and Opt-only fp_inv.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-31-13
CC="${CC:-gcc}"

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
command -v objdump >/dev/null 2>&1 || { printf 'SKIP %s: objdump unavailable\n' "$ID"; exit 77; }

CLANG_BIN="${CLANG:-}"
if [ -z "$CLANG_BIN" ]; then
    if [ -x /usr/bin/clang ]; then
        CLANG_BIN=/usr/bin/clang
    elif command -v clang >/dev/null 2>&1; then
        CLANG_BIN=$(command -v clang)
    fi
fi

REF="$ROOT/kem-31/Implementations/Implementations"
OPT="$ROOT/kem-31/Implementations/Optimized_Implementation"
[ -d "$REF" ] && [ -d "$OPT" ] || bad "QIMEN-PIKE Ref/Opt trees missing"

# 1. Source audit across all 6 trees
for rel in \
    src/ec/ref/ecx/biextension.c \
    src/ec/ref/pike_ecx/ec.c \
    src/intbig/ref/generic/intbig.c \
    src/pike/ref/pikex_compressed/pike_compressed.c \
    src/ngcc/common/KEM_AlgorithmInstance.c; do
    cmp -s "$REF/$rel" "$OPT/$rel" || bad "$rel differs between Ref and Opt"
done

# theta_isogenies.c differs only by PIKE_PROFILE_* / pike_profile.h / blank lines
non_prof_diffs=$(diff -U0 "$REF/src/hd/ref/hdx/theta_isogenies.c" "$OPT/src/hd/ref/hdx/theta_isogenies.c" |
    grep -E '^[+-]' | grep -Ev '^(\+\+\+|---)' |
    grep -Ev '^[+-][[:space:]]*(#include <pike_profile\.h>|PIKE_PROFILE_(START|STOP)\(.*\);)?[[:space:]]*$' || true)
[ -z "$non_prof_diffs" ] || bad "theta_isogenies.c has non-profiling differences between Ref and Opt"

tr -d '\r' <"$REF/src/ec/ref/ecx/biextension.c" | awk '
    NR == 203 && /if \(fp2_is_zero\(&T->z\)\)/ { ok1 = 1 }
    NR == 207 && /else if \(fp2_is_zero\(&T->x\)\)/ { ok2 = 1 }
    NR == 456 && /if \(fp2_is_one\(&pows_f\[stacklen - 1\]\)\)/ { ok3 = 1 }
    NR == 466 && /else if \(fp2_is_equal\(&pows_f\[stacklen - 1\], &pows_g\[stacklen - 1\]\)\)/ { ok4 = 1 }
    NR == 474 && /fp2_mul\(&pows_f\[i\], &pows_f\[i\], &pows_g\[i\]\);/ { ok5 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4 && ok5) ? 0 : 1 }
' || bad "biextension.c lines differ from archive"

tr -d '\r' <"$REF/src/hd/ref/hdx/theta_isogenies.c" | awk '
    NR == 100 && /if \(fp2_is_zero\(&T->P2\.z\) && fp2_is_zero\(&T->P2\.x\)\)/ { ok1 = 1 }
    NR == 387 && /if \(fp2_is_zero\(&TT1\.x\)\)/ { ok2 = 1 }
    NR == 391 && /else if \(fp2_is_zero\(&TT1\.y\)\)/ { ok3 = 1 }
    NR == 395 && /else if \(fp2_is_zero\(&TT1\.z\)\)/ { ok4 = 1 }
    NR == 488 && /if \(!fp2_is_zero\(&z\)\)/ { ok5 = 1 }
    NR == 1147 && /if \(fp2_is_zero\(&U_cst\)\)/ { ok6 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4 && ok5 && ok6) ? 0 : 1 }
' || bad "Ref theta_isogenies.c lines differ from archive"

tr -d '\r' <"$OPT/src/hd/ref/hdx/theta_isogenies.c" | awk '
    NR == 101 && /if \(fp2_is_zero\(&T->P2\.z\) && fp2_is_zero\(&T->P2\.x\)\)/ { ok1 = 1 }
    NR == 390 && /if \(fp2_is_zero\(&TT1\.x\)\)/ { ok2 = 1 }
    NR == 394 && /else if \(fp2_is_zero\(&TT1\.y\)\)/ { ok3 = 1 }
    NR == 398 && /else if \(fp2_is_zero\(&TT1\.z\)\)/ { ok4 = 1 }
    NR == 492 && /if \(!fp2_is_zero\(&z\)\)/ { ok5 = 1 }
    NR == 1158 && /if \(fp2_is_zero\(&U_cst\)\)/ { ok6 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4 && ok5 && ok6) ? 0 : 1 }
' || bad "Opt theta_isogenies.c lines differ from archive"

tr -d '\r' <"$REF/src/ec/ref/pike_ecx/ec.c" | awk '
    NR == 649 && /return fp2_is_zero\(&t0\) && fp2_is_zero\(&t2\);/ { ok1 = 1 }
    NR == 692 && /if \(fp2_is_zero\(&P->x\) && fp2_is_zero\(&P->z\)\)/ { ok2 = 1 }
    NR == 743 && /if \(fp2_is_zero\(&P->x\) && fp2_is_zero\(&P->z\)\)/ { ok3 = 1 }
    NR == 748 && /else if \(fp2_is_zero\(&Q->x\) && fp2_is_zero\(&Q->z\)\)/ { ok4 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4) ? 0 : 1 }
' || bad "ec.c lines differ from archive"

tr -d '\r' <"$REF/src/intbig/ref/generic/intbig.c" | awk '
    NR == 744 && /if \(ibz_limbs == 0\)/ { ok1 = 1 }
    NR == 749 && /for \(int i = 0; i < ibz_limbs; \+\+i\)/ { ok2 = 1 }
    END { exit (ok1 && ok2) ? 0 : 1 }
' || bad "intbig.c lines differ from archive"

tr -d '\r' <"$REF/src/ngcc/common/KEM_AlgorithmInstance.c" | awk '
    NR == 227 && /decrypt\(/ { ok1 = 1 }
    NR == 245 && /compare_ct_for_kdf\(/ { ok2 = 1 }
    END { exit (ok1 && ok2) ? 0 : 1 }
' || bad "KEM_AlgorithmInstance.c:227/245 mismatch"

# Opt fp_inv zero-check across ALL 3 Optimized levels vs Ref branchless modinv
for spec in \
    "NGCC_1:fp_p479.c:342:fp_p479.c:66" \
    "NGCC_2:fp_p765.c:345:fp_p765.c:66" \
    "NGCC_3:fp_p1534_opt.c:367:fp_p1534.c:66"; do
    lvl=$(printf '%s' "$spec" | cut -d: -f1)
    of=$(printf '%s' "$spec" | cut -d: -f2)
    oln=$(printf '%s' "$spec" | cut -d: -f3)
    rf=$(printf '%s' "$spec" | cut -d: -f4)
    rln=$(printf '%s' "$spec" | cut -d: -f5)
    tr -d '\r' <"$OPT/src/gf/ref/$lvl/$of" | sed -n "${oln}p" | grep -Fq 'if (is_zero_montgomery(*a))' ||
        bad "Opt $lvl/$of:$oln missing is_zero_montgomery check"
    tr -d '\r' <"$REF/src/gf/ref/$lvl/$rf" | sed -n "${rln}p" | grep -Fq 'void fp_inv(fp_t *a) { fp_t z; modinv(*a, NULL, z); modcpy(z, *a); }' ||
        bad "Ref $lvl/$rf:$rln differs from archive"
done
tr -d '\r' <"$OPT/src/gf/ref/NGCC_1/fp_p479.c" | sed -n '363p' | grep -Fq 'sign_montgomery(root)' ||
    bad "Opt NGCC_1/fp_p479.c:363 missing sign_montgomery"

printf 'source: verified shared Ref/Opt non-GMP decapsulation sites across NGCC-1/2/3 + Opt-only fp_inv zero-check early-return in NGCC_1(:342), NGCC_2(:345), NGCC_3(:367) vs Ref branchless modinv\n'

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem31_dec_nongmp.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# 2. Disassembly check of Opt fp_inv across NGCC-1/2/3 and Opt NGCC-1 fp_sqrt
cc_tag=$(basename "$CC")
is_gcc=0
if "$CC" --version 2>&1 | grep -qi 'gcc'; then
    is_gcc=1
fi
has_clang=0
clang_tag=""
if [ -n "$CLANG_BIN" ] && { [ -x "$CLANG_BIN" ] || command -v "$CLANG_BIN" >/dev/null 2>&1; }; then
    has_clang=1
    clang_tag=$(basename "$CLANG_BIN")
fi

for spec in \
    "NGCC_1:1:fp_p479.c:-DPIKE_NGCC1_OPTIMIZED_FIELD=1" \
    "NGCC_2:2:fp_p765.c:" \
    "NGCC_3:3:fp_p1534_opt.c:"; do
    lvl=$(printf '%s' "$spec" | cut -d: -f1)
    num=$(printf '%s' "$spec" | cut -d: -f2)
    srcf=$(printf '%s' "$spec" | cut -d: -f3)
    xdef=$(printf '%s' "$spec" | cut -d: -f4)

    for comp in "$CC" "$CLANG_BIN"; do
        [ -n "$comp" ] || continue
        [ -x "$comp" ] || command -v "$comp" >/dev/null 2>&1 || continue
        tag=$(basename "$comp")
        if [ "$comp" = "$CLANG_BIN" ] && [ "$tag" = "$cc_tag" ]; then
            continue
        fi
        # shellcheck disable=SC2086
        "$comp" -O3 -fno-stack-protector -std=gnu99 -w -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX \
            -DNGCC_PIKE_LEVEL="$num" $xdef \
            -I"$OPT/include" -I"$OPT/src/common/generic/include" \
            -I"$OPT/src/precomp/ref/$lvl/include" -I"$OPT/src/gf/ref/include" \
            -c "$OPT/src/gf/ref/$lvl/$srcf" -o "$tmp/opt_${lvl}_${tag}.o"
        inv_jcc=$(objdump -d --disassemble=fp_inv "$tmp/opt_${lvl}_${tag}.o" |
            grep -Ec '[[:space:]]j(e|ne|z|nz)[[:space:]]' || true)
        [ "$inv_jcc" -ge 1 ] || bad "Opt $lvl fp_inv ($tag -O3) missing conditional jump"
        printf 'disasm (%s -O3): Opt %s fp_inv conditional_jumps=%s\n' "$tag" "$lvl" "$inv_jcc"
    done
done

# Check Opt NGCC-1 fp_sqrt: GCC -O3 stays branchless (0 jcc without stack-protector), Clang -O3 emits test $0x1,%al; je
cc_sqrt_jcc=$(objdump -d --disassemble=fp_sqrt "$tmp/opt_NGCC_1_${cc_tag}.o" |
    grep -Ec '[[:space:]]j(e|ne|z|nz|g|ge|l|le|a|ae|b|be|s|ns)[[:space:]]' || true)
if [ "$is_gcc" -eq 1 ]; then
    [ "$cc_sqrt_jcc" = "0" ] || bad "Opt NGCC_1 fp_sqrt ($cc_tag -O3) expected 0 conditional jumps, got $cc_sqrt_jcc"
fi
if [ "$has_clang" -eq 1 ]; then
    cl_sqrt_dis=$(objdump -d --disassemble=fp_sqrt "$tmp/opt_NGCC_1_${clang_tag}.o")
    cl_sqrt_jcc=$(printf '%s\n' "$cl_sqrt_dis" |
        grep -Ec '[[:space:]]j(e|ne|z|nz|g|ge|l|le|a|ae|b|be|s|ns)[[:space:]]' || true)
    printf 'disasm Opt NGCC_1 fp_sqrt: %s -O3 jcc=%s; %s -O3 jcc=%s\n' \
        "$cc_tag" "$cc_sqrt_jcc" "$clang_tag" "$cl_sqrt_jcc"
    [ "$cl_sqrt_jcc" -ge 1 ] || bad "Opt NGCC_1 fp_sqrt ($clang_tag -O3) expected >=1 conditional jump, got $cl_sqrt_jcc"
    printf '%s\n' "$cl_sqrt_dis" | grep -A2 'test[[:space:]]\+\$0x1' | grep -Eq '[[:space:]]j(e|ne)[[:space:]]' ||
        bad "Opt NGCC_1 fp_sqrt ($clang_tag -O3) missing test \$0x1 + je/jne sign branch"
    if [ "$cc_tag" = "$clang_tag" ]; then
        disasm_summary="$clang_tag -O3 (incl. NGCC-1 fp_sqrt branch)"
    else
        disasm_summary="$cc_tag -O3 + $clang_tag -O3 (NGCC-1 fp_sqrt: $cc_tag jcc=$cc_sqrt_jcc vs $clang_tag jcc=$cl_sqrt_jcc)"
    fi
else
    printf 'disasm Opt NGCC_1 fp_sqrt: %s -O3 jcc=%s (clang unavailable)\n' "$cc_tag" "$cc_sqrt_jcc"
    disasm_summary="$cc_tag -O3 only (clang unavailable)"
fi

# Check GMP and Valgrind availability
cat >"$tmp/chk_gmp.c" <<'EOF'
#include <gmp.h>
int main(void) { mpz_t a; mpz_init(a); mpz_clear(a); return 0; }
EOF
"$CC" "$tmp/chk_gmp.c" -lgmp -o "$tmp/chk_gmp" 2>/dev/null || {
    printf 'SKIP %s: GMP unavailable (source/disasm checks passed)\n' "$ID"
    exit 77
}
if ! command -v valgrind >/dev/null 2>&1 || [ ! -f /usr/include/valgrind/memcheck.h ]; then
    printf 'SKIP %s: valgrind or <valgrind/memcheck.h> unavailable (source/disasm checks passed)\n' "$ID"
    exit 77
fi

PIKE_COMMON='src/ngcc/common/KEM_AlgorithmInstance.c src/ngcc/common/drng.c src/ngcc/common/auxfunc.c
    src/common/generic/aes_c.c src/common/generic/fips202.c src/common/generic/pike_hash.c
    src/common/generic/tools.c src/intbig/ref/generic/intbig.c
    src/quaternion/ref/generic/algebra.c src/quaternion/ref/generic/ideal.c
    src/quaternion/ref/generic/dim4.c src/quaternion/ref/generic/dim2.c
    src/quaternion/ref/generic/integers.c src/quaternion/ref/generic/lattice.c
    src/quaternion/ref/generic/finit.c src/quaternion/ref/generic/printer.c
    src/quaternion/ref/generic/lll.c src/quaternion/ref/generic/matkermod.c
    src/klpt/ref/klptx/tools.c src/gf/ref/gfx/fp2.c src/gf/ref/gfx/mp.c
    src/ec/ref/pike_ecx/ec.c src/ec/ref/ecx/kps.c src/ec/ref/ecx/xisog.c src/ec/ref/ecx/xeval.c
    src/ec/ref/ecx/isog_chains.c src/ec/ref/pike_ecx/basis.c src/ec/ref/ecx/biextension.c
    src/hd/ref/hdx/hd.c src/hd/ref/hdx/theta_structure.c src/hd/ref/hdx/theta_isogenies.c
    src/id2iso/ref/id2isox/id2iso.c src/pike/ref/pikex_compressed/pike_compressed.c
    src/gf/ref/NGCC_1/fp_p479.c
    src/precomp/ref/NGCC_1/gf_constants.c src/precomp/ref/NGCC_1/torsion_constants.c
    src/precomp/ref/NGCC_1/endomorphism_action.c src/precomp/ref/NGCC_1/klpt_constants.c
    src/precomp/ref/NGCC_1/quaternion_data.c'

pike_flags() {
    sr=$1
    ir=$2
    printf '%s' \
        "-DALGORITHM_INSTANCE=\"NGCC-1\" -DNGCC_PIKE_LEVEL=1 -DOUTPUT_BLANK_TEST_VECTORS=0 \
        -DPIKE_XOF_BACKEND=2 -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX \
        -I$sr/ngcc/common -I$ir -I$sr/common/generic/include \
        -I$sr/intbig/ref/generic/include -I$sr/quaternion/ref/generic/include \
        -I$sr/precomp/ref/NGCC_1/include -I$sr/klpt/ref/include \
        -I$sr/gf/ref/include -I$sr/ec/ref/include \
        -I$sr/hd/ref/include -I$sr/id2iso/ref/include \
        -I$sr/pike/ref/include -I$sr/pike/ref/pikex_compressed/include"
}

pike_srcs() {
    sr=$1
    extra_s=$2
    out=""
    for f in $PIKE_COMMON; do
        out="$out $sr/${f#src/}"
    done
    if [ -n "$extra_s" ]; then
        out="$out $extra_s"
    fi
    printf '%s' "$out"
}

# 3. Native NGCC-1 fixture generator (encoded sk/ct + expected m, portable across Ref & Opt)
cat >"$tmp/gen_fix.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "pike_compressed.h"

DRNG_ctx drng_algorithm;

typedef struct {
    unsigned char sk_bytes[PIKE_COMPRESSED_SK_ENCODED_BYTES];
    unsigned char ct_bytes[PIKE_COMPRESSED_CT_ENCODED_BYTES];
    unsigned char m[PIKE_COMPRESSED_SHARED_SECRET_BYTES];
} Fixture;

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    unsigned char seed[48], enc_seed[PIKE_COMPRESSED_SHARED_SECRET_BYTES];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x31 + i);
    for (int i = 0; i < PIKE_COMPRESSED_SHARED_SECRET_BYTES; i++) enc_seed[i] = (unsigned char)(0x71 + i);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;

    Fixture fx;
    memset(&fx, 0, sizeof fx);
    for (int i = 0; i < PIKE_COMPRESSED_SHARED_SECRET_BYTES; i++) fx.m[i] = (unsigned char)(0xA1 + i);

    pike_sk_t sk;
    pike_pk_t pk;
    pike_ct_t ct;
    memset(&sk, 0, sizeof sk);
    memset(&pk, 0, sizeof pk);
    memset(&ct, 0, sizeof ct);

    if (keygen(&sk, &pk) != 1) return 3;
    if (encrypt(&ct, &pk, fx.m, sizeof fx.m, enc_seed, sizeof enc_seed) != 1) return 4;
    unsigned char m_chk[PIKE_COMPRESSED_SHARED_SECRET_BYTES];
    size_t m_len = 0;
    if (decrypt(m_chk, &m_len, &ct, &sk) != 1 || m_len != sizeof fx.m || memcmp(m_chk, fx.m, sizeof fx.m) != 0) return 5;

    sk_encode(fx.sk_bytes, &sk);
    ct_encode(fx.ct_bytes, &ct);
    FILE *fp = fopen(argv[1], "wb");
    if (!fp || fwrite(&fx, sizeof fx, 1, fp) != 1) return 6;
    fclose(fp);
    return 0;
}
EOF

# 4. Valgrind Memcheck decrypt() driver (taints ONLY sk.{deg,alpha,beta,iota})
cat >"$tmp/drv_vg.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "pike_compressed.h"

DRNG_ctx drng_algorithm;

typedef struct {
    unsigned char sk_bytes[PIKE_COMPRESSED_SK_ENCODED_BYTES];
    unsigned char ct_bytes[PIKE_COMPRESSED_CT_ENCODED_BYTES];
    unsigned char m[PIKE_COMPRESSED_SHARED_SECRET_BYTES];
} Fixture;

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    const char *path = argv[1];
    int taint = atoi(argv[2]);

    Fixture fx;
    FILE *fp = fopen(path, "rb");
    if (!fp || fread(&fx, sizeof fx, 1, fp) != 1) return 2;
    fclose(fp);

    pike_sk_t sk;
    pike_ct_t ct;
    memset(&sk, 0, sizeof sk);
    memset(&ct, 0, sizeof ct);
    sk_decode(&sk, fx.sk_bytes);
    ct_decode(&ct, fx.ct_bytes);

    VALGRIND_MAKE_MEM_DEFINED(&ct, sizeof ct);
    VALGRIND_MAKE_MEM_DEFINED(&sk, sizeof sk);
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk.deg, sizeof sk.deg);
        VALGRIND_MAKE_MEM_UNDEFINED(sk.alpha, sizeof sk.alpha);
        VALGRIND_MAKE_MEM_UNDEFINED(sk.beta, sizeof sk.beta);
        VALGRIND_MAKE_MEM_UNDEFINED(sk.iota, sizeof sk.iota);
    }

    unsigned char m_out[PIKE_COMPRESSED_SHARED_SECRET_BYTES];
    size_t m_len = 0;
    memset(m_out, 0, sizeof m_out);
    int ok = decrypt(m_out, &m_len, &ct, &sk);
    VALGRIND_MAKE_MEM_DEFINED(m_out, sizeof m_out);
    VALGRIND_MAKE_MEM_DEFINED(&m_len, sizeof m_len);
    int match = (ok == 1 && m_len == sizeof fx.m && memcmp(m_out, fx.m, sizeof fx.m) == 0);
    printf("VG_DEC taint=%d ok=%d match=%d\n", taint, ok, match);
    return (ok == 1 && match == 1) ? 0 : 3;
}
EOF

REF_FLAGS=$(pike_flags "$REF/src" "$REF/include")
REF_SRCS=$(pike_srcs "$REF/src" "")
has_opt=0
if grep -qw bmi2 /proc/cpuinfo 2>/dev/null && grep -qw adx /proc/cpuinfo 2>/dev/null; then
    has_opt=1
fi

# Build fixture generator + Ref (-O2 -g) + Opt (-O2 -g -mbmi2 -madx) in parallel
# shellcheck disable=SC2086
"$CC" -O2 -DNDEBUG -w -std=gnu11 $REF_FLAGS "$tmp/gen_fix.c" $REF_SRCS -lgmp -o "$tmp/gen_fix" >"$tmp/cc_gen.log" 2>&1 &
p_gen=$!
# shellcheck disable=SC2086
"$CC" -O2 -g -DNDEBUG -w -std=gnu11 $REF_FLAGS "$tmp/drv_vg.c" $REF_SRCS -lgmp -o "$tmp/vg_ref" >"$tmp/cc_ref.log" 2>&1 &
p_ref=$!

if [ "$has_opt" = 1 ]; then
    OPT_FLAGS=$(pike_flags "$OPT/src" "$OPT/include")
    OPT_SRCS=$(pike_srcs "$OPT/src" "$OPT/src/gf/ref/NGCC_1/fp_p479_asm.S")
    # shellcheck disable=SC2086
    "$CC" -O2 -g -std=gnu99 -mbmi2 -madx -DNDEBUG -w -DPIKE_NGCC1_OPTIMIZED_FIELD=1 \
        $OPT_FLAGS "$tmp/drv_vg.c" $OPT_SRCS -lgmp -o "$tmp/vg_opt" >"$tmp/cc_opt.log" 2>&1 &
    p_opt=$!
fi

wait "$p_gen" || { cat "$tmp/cc_gen.log"; bad "fixture generator build failed"; }
"$tmp/gen_fix" "$tmp/fix.bin" || bad "fixture generation failed"
wait "$p_ref" || { cat "$tmp/cc_ref.log"; bad "Ref decrypt build failed"; }
if [ "$has_opt" = 1 ]; then
    wait "$p_opt" || { cat "$tmp/cc_opt.log"; bad "Opt decrypt build failed"; }
fi

# 5. Run Valgrind Memcheck on Ref & Opt decrypt() (untainted control vs tainted sk) in parallel
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_ref" "$tmp/fix.bin" 0 >"$tmp/vg_ref0.out" 2>"$tmp/vg_ref0.err" & pv1=$!
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_ref" "$tmp/fix.bin" 1 >"$tmp/vg_ref1.out" 2>"$tmp/vg_ref1.err" & pv2=$!
if [ "$has_opt" = 1 ]; then
    valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
        "$tmp/vg_opt" "$tmp/fix.bin" 0 >"$tmp/vg_opt0.out" 2>"$tmp/vg_opt0.err" & pv3=$!
    valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
        "$tmp/vg_opt" "$tmp/fix.bin" 1 >"$tmp/vg_opt1.out" 2>"$tmp/vg_opt1.err" & pv4=$!
fi

wait "$pv1" || { cat "$tmp/vg_ref0.err"; bad "Ref untainted decrypt failed"; }
wait "$pv2" || { cat "$tmp/vg_ref1.err"; bad "Ref tainted decrypt failed"; }
if [ "$has_opt" = 1 ]; then
    wait "$pv3" || { cat "$tmp/vg_opt0.err"; bad "Opt untainted decrypt failed"; }
    wait "$pv4" || { cat "$tmp/vg_opt1.err"; bad "Opt tainted decrypt failed"; }
fi

vg_errs() { sed -n 's/.*ERROR SUMMARY: \([0-9][0-9,]*\) errors from \([0-9][0-9,]*\) contexts.*/\1\/\2/p' "$1" | tr -d ','; }

r0=$(vg_errs "$tmp/vg_ref0.err")
r1=$(vg_errs "$tmp/vg_ref1.err")
printf 'valgrind NGCC-1 Ref (%s -O2) decrypt(): untainted=%s (%s); tainted=%s (%s)\n' \
    "$cc_tag" "$r0" "$(cat "$tmp/vg_ref0.out")" "$r1" "$(cat "$tmp/vg_ref1.out")"

[ "$r0" = "0/0" ] || bad "Ref untainted control expected 0/0, got $r0"
[ "${r1%/*}" -gt 1000 ] || bad "Ref tainted decrypt expected >1000 errors, got $r1"
for sym in fp2_dlog_2e_rec translate theta_isogenies\.c ec\.c ibz_to_digits; do
    grep -Eq "$sym" "$tmp/vg_ref1.err" || bad "Ref tainted decrypt missing non-GMP site matching $sym"
done
if grep -Fq 'fp_inv (' "$tmp/vg_ref1.err"; then
    bad "Ref tainted decrypt unexpectedly reported branchless fp_inv"
fi

opt_summary="Opt skipped (CPU lacks bmi2/adx)"
if [ "$has_opt" = 1 ]; then
    o0=$(vg_errs "$tmp/vg_opt0.err")
    o1=$(vg_errs "$tmp/vg_opt1.err")
    printf 'valgrind NGCC-1 Opt (%s -O2 -mbmi2 -madx) decrypt(): untainted=%s (%s); tainted=%s (%s)\n' \
        "$cc_tag" "$o0" "$(cat "$tmp/vg_opt0.out")" "$o1" "$(cat "$tmp/vg_opt1.out")"
    [ "$o0" = "0/0" ] || bad "Opt untainted control expected 0/0, got $o0"
    [ "${o1%/*}" -gt 1000 ] || bad "Opt tainted decrypt expected >1000 errors, got $o1"
    for sym in fp2_dlog_2e_rec translate theta_isogenies\.c ec\.c ibz_to_digits fp_inv; do
        grep -Eq "$sym" "$tmp/vg_opt1.err" || bad "Opt tainted decrypt missing non-GMP site matching $sym"
    done
    opt_summary="Opt=$o1 (includes fp_inv)"
fi

printf 'CONFIRMED %s: 6-tree Ref/Opt source audit passed; Opt fp_inv disasm branches across NGCC-1/2/3 (%s); NGCC-1 decrypt() Valgrind (%s -O2) triggers non-GMP branches (fp2_dlog_2e_rec, translate, theta_isogenies, ec, ibz_to_digits; Ref=%s without fp_inv, %s) vs 0/0 untainted controls\n' \
    "$ID" "$disasm_summary" "$cc_tag" "$r1" "$opt_summary"
exit 0
