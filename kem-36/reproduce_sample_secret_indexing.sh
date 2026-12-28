#!/bin/sh
# kem-36-13 (TRIKE): Byte-identical sample.c across all 8 Reference and
# Optimized trees (TRIKE-2, -5, -7, -9) performs secret-dependent memory
# indexing and (under GCC -O2) secret-dependent branching across all three
# public KEM APIs:
#   - weak_key_test() indexes dist[] (15,581-114,043 B / 15.22-111.37 KiB,
#     >= 244-1,782 64-byte cache lines depending on alignment) at
#     sample.c:31,50,69,88,107,126 and cnt[dist[i]]++ at :36,55,74,93,112,131
#     on every candidate including the accepted secret key; GCC -O2 also lowers
#     lmod32_r() (:10) to a secret-dependent branch (cmp/jbe).
#   - generate_secret_key() scatters h0/h1/h2[h*_idx[i] >> 3] at :197-199.
#   - generate_error_vector() scatters e0/e1/e2[pos >> 3] at :252-254 in both
#     kem_enc and kem_dec FO re-encryption prior to ciphertext comparison
#     (pos % PARAM_R at :250 compiles without hardware div/idiv).
#
# Checks (using the single selected $CC, default gcc, at -O2):
#   A. 8-tree byte-identity (SHA-256) and exact source/parameter audit.
#   B. Objdump on TRIKE-2 sample.o ($CC -O2): 0 div/idiv instructions and
#      (when $CC is GCC) secret-dependent cmp/jbe branch in lmod32_r (:10).
#   C. Valgrind Memcheck on TRIKE-2 Reference and Optimized ($CC -O2 -g):
#      keygen, errvec, and full unmodified kem_dec (tainted vs 0 untainted
#      controls).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-36-13
CC=${CC:-gcc}

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
for tool in cmp grep awk sed objdump valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
printf '#include <valgrind/memcheck.h>\n' | "$CC" -E -x c - >/dev/null 2>&1 ||
    { printf 'SKIP %s: <valgrind/memcheck.h> unavailable\n' "$ID"; exit 77; }

IMPL="$ROOT/kem-36/Implementations and Test_Vectors/Implementations"
REF2="$IMPL/Reference_Implementation/TRIKE-2"
OPT2="$IMPL/Optimized_Implementation/TRIKE-2"
[ -f "$REF2/src/sample.c" ] && [ -f "$OPT2/src/sample.c" ] ||
    bad "TRIKE sources not found under $ROOT"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem36_13.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- A. 8-tree byte-identity, SHA-256, and source/parameter audit ---
BASE_SAMPLE="$REF2/src/sample.c"
EXP_SHA="fd8a4b4cf7a3fe7a409d2c810f5816764556b819545126fee57b9a1dfcb4177c"
if command -v sha256sum >/dev/null 2>&1; then
    GOT_SHA=$(sha256sum "$BASE_SAMPLE" | awk '{print $1}')
    [ "$GOT_SHA" = "$EXP_SHA" ] || bad "sample.c SHA-256 mismatch ($GOT_SHA != $EXP_SHA)"
fi

n_trees=0
for fam in Reference_Implementation Optimized_Implementation; do
    if [ "$fam" = "Reference_Implementation" ]; then
        l_kg=182; l_enc=252; l_dec=353
    else
        l_kg=193; l_enc=263; l_dec=364
    fi
    for spec in 2:15581:35:263:1984 5:35363:55:429:4480 7:69691:83:659:8768 9:114043:111:877:14272; do
        lvl=${spec%%:*}; rest=${spec#*:}
        pr=${rest%%:*}; rest=${rest#*:}
        pd=${rest%%:*}; rest=${rest#*:}
        pt=${rest%%:*}; rzmm=${rest#*:}
        d="$IMPL/$fam/TRIKE-$lvl"
        [ -f "$d/src/sample.c" ] || bad "missing $fam/TRIKE-$lvl/src/sample.c"
        cmp -s "$BASE_SAMPLE" "$d/src/sample.c" ||
            bad "$fam/TRIKE-$lvl/src/sample.c differs from Reference TRIKE-2"
        tr -d '\r' <"$d/src/KEM_AlgorithmInstance.c" | awk -v lk="$l_kg" -v le="$l_enc" -v ld="$l_dec" '
            NR == lk && /generate_secret_key\(/ { ok1 = 1 }
            NR == le && /generate_error_vector\(/ { ok2 = 1 }
            NR == ld && /generate_error_vector\(/ { ok3 = 1 }
            NR > ld && NR <= ld + 5 && /compare_vec\(/ { ok4 = 1 }
            END { exit (ok1 && ok2 && ok3 && ok4) ? 0 : 1 }
        ' || bad "$fam/TRIKE-$lvl/src/KEM_AlgorithmInstance.c call sites differ"
        grep -Eq "#define[[:space:]]+PARAM_R[[:space:]]+${pr}\b" "$d/src/trike_params.h" ||
            bad "$fam/TRIKE-$lvl PARAM_R != $pr"
        grep -Eq "#define[[:space:]]+PARAM_D[[:space:]]+${pd}\b" "$d/src/trike_params.h" ||
            bad "$fam/TRIKE-$lvl PARAM_D != $pd"
        grep -Eq "#define[[:space:]]+PARAM_T[[:space:]]+${pt}\b" "$d/src/trike_params.h" ||
            bad "$fam/TRIKE-$lvl PARAM_T != $pt"
        calc_zmm=$(awk -v r="$pr" 'BEGIN { print int((r + 511) / 512) * 64 }')
        [ "$calc_zmm" = "$rzmm" ] || bad "$fam/TRIKE-$lvl R_ZMM_SIZE_BYTES mismatch"
        n_trees=$((n_trees + 1))
    done
done
[ "$n_trees" -eq 8 ] || bad "expected 8 TRIKE trees, saw $n_trees"

tr -d '\r' <"$BASE_SAMPLE" | awk '
    NR == 10  && /uint32_t y = x - \(-\(x >= PARAM_R\) & PARAM_R\);/ { ok1 = 1 }
    NR == 31  && /dist\[lmod32_r\(idx0\[j\] \+ PARAM_R - idx0\[i\]\)\]\+\+;/ { ok2 = 1 }
    NR == 50  && /dist\[lmod32_r\(idx1\[j\] \+ PARAM_R - idx1\[i\]\)\]\+\+;/ { ok3 = 1 }
    NR == 69  && /dist\[lmod32_r\(idx2\[j\] \+ PARAM_R - idx2\[i\]\)\]\+\+;/ { ok4 = 1 }
    NR == 88  && /dist\[mod32_r\(idx1\[j\] \+ PARAM_R - idx0\[i\]\)\]\+\+;/ { ok5 = 1 }
    NR == 107 && /dist\[mod32_r\(idx2\[j\] \+ PARAM_R - idx1\[i\]\)\]\+\+;/ { ok6 = 1 }
    NR == 126 && /dist\[mod32_r\(idx0\[j\] \+ PARAM_R - idx2\[i\]\)\]\+\+;/ { ok7 = 1 }
    (NR == 36 || NR == 55 || NR == 74 || NR == 93 || NR == 112 || NR == 131) && /cnt\[dist\[i\]\]\+\+;/ { cnt_hits++ }
    NR == 197 && /h0\[h0_idx\[i\] >> 3\]/ { ok8 = 1 }
    NR == 198 && /h1\[h1_idx\[i\] >> 3\]/ { ok9 = 1 }
    NR == 199 && /h2\[h2_idx\[i\] >> 3\]/ { ok10 = 1 }
    NR == 250 && /pos = pos % PARAM_R;/ { ok11 = 1 }
    NR == 252 && /e0\[pos >> 3\]/ { ok12 = 1 }
    NR == 253 && /e1\[pos >> 3\]/ { ok13 = 1 }
    NR == 254 && /e2\[pos >> 3\]/ { ok14 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && cnt_hits == 6 && ok8 && ok9 && ok10 && ok11 && ok12 && ok13 && ok14) ? 0 : 1 }
' || bad "sample.c line numbers/statements differ from archive"
printf 'A. source: verified all 8 Ref/Opt TRIKE-{2,5,7,9} trees have byte-identical sample.c (SHA-256 %.16s...) and verified weak_key_test/keygen/errvec call sites\n' "$EXP_SHA"

# --- B. Objdump check on TRIKE-2 sample.o (selected $CC -O2 -g) ---
cc_tag=$(basename "$CC")
"$CC" -std=gnu11 -O2 -g -w -I"$REF2/src" -I"$REF2/ICCS" -c "$REF2/src/sample.c" -o "$tmp/sample.o" ||
    bad "compile sample.c failed"
objdump -d -l "$tmp/sample.o" >"$tmp/sample_dis.txt"

div_cnt=$(grep -Ec '\b(i?div[lqbw]?)\b' "$tmp/sample_dis.txt" || true)
[ "$div_cnt" -eq 0 ] || bad "sample.o unexpectedly contains $div_cnt div/idiv instructions"

lmod_br=$(awk '
    /sample\.c:10$/ { win = 4; next }
    win > 0 {
        win--
        if ($0 ~ /[[:space:]](jbe|jb|jae|ja|jl|jle|jg|jge|je|jne)[[:space:]]/) br++
    }
    END { print br + 0 }
' "$tmp/sample_dis.txt")
is_gcc=0
if "$CC" --version 2>&1 | grep -qi 'gcc'; then
    is_gcc=1
    [ "$lmod_br" -ge 3 ] || { grep -A 8 'sample.c:10$' "$tmp/sample_dis.txt"; bad "expected >=3 GCC -O2 branches at sample.c:10 (lmod32_r), got $lmod_br"; }
fi
printf 'B. objdump (TRIKE-2 sample.o %s -O2): div/idiv=%s (pos %% PARAM_R at :250 uses multiply-shift); lmod32_r (:10) conditional branches=%s\n' \
    "$cc_tag" "$div_cnt" "$lmod_br"

# --- C. Valgrind Memcheck on TRIKE-2 Reference & Optimized (-O2 -g) ---
cat >"$tmp/driver.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "sample.h"
#include "trike_params.h"
#include "trike_types.h"

DRNG_ctx drng_algorithm;

static void init_global_drng(void) {
    unsigned char seed[48];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (unsigned char)(0x3A ^ (i * 11));
    init_random_number(&drng_algorithm, seed, sizeof(seed));
}

static int write_vec(const char *path) {
    init_global_drng();
    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();
    uint8_t *pk = calloc(1, (size_t)pk_len);
    uint8_t *sk = calloc(1, (size_t)sk_len);
    uint8_t *ct = calloc(1, (size_t)ct_len);
    uint8_t *ss = calloc(1, (size_t)ss_len);
    if (!pk || !sk || !ct || !ss) return 2;

    if (kem_keygen(pk, &pk_len, sk, &sk_len) != 0) return 3;
    if (kem_enc(pk, pk_len, ss, &ss_len, ct, &ct_len) != 0) return 4;

    FILE *f = fopen(path, "wb");
    if (!f) return 5;
    if (fwrite(sk, 1, (size_t)sk_len, f) != (size_t)sk_len ||
        fwrite(ct, 1, (size_t)ct_len, f) != (size_t)ct_len ||
        fwrite(ss, 1, (size_t)ss_len, f) != (size_t)ss_len) {
        fclose(f);
        return 6;
    }
    fclose(f);
    free(pk); free(sk); free(ct); free(ss);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (strcmp(mode, "gen_vec") == 0) {
        if (argc < 3) return 2;
        return write_vec(argv[2]);
    }

    if (strcmp(mode, "keygen_ctrl") == 0 || strcmp(mode, "keygen_taint") == 0) {
        uint8_t *h0 = aligned_alloc(64, PADDED_R_SIZE_BYTES);
        uint8_t *h1 = aligned_alloc(64, PADDED_R_SIZE_BYTES);
        uint8_t *h2 = aligned_alloc(64, PADDED_R_SIZE_BYTES);
        uint32_t h0_idx[PARAM_D] = {0}, h1_idx[PARAM_D] = {0}, h2_idx[PARAM_D] = {0};
        uint8_t seed[M_SIZE_BYTES];
        if (!h0 || !h1 || !h2) return 2;
        memset(h0, 0, PADDED_R_SIZE_BYTES);
        memset(h1, 0, PADDED_R_SIZE_BYTES);
        memset(h2, 0, PADDED_R_SIZE_BYTES);
        for (size_t i = 0; i < M_SIZE_BYTES; ++i) seed[i] = (uint8_t)(0x41 + i * 5);

        if (strcmp(mode, "keygen_taint") == 0) {
            VALGRIND_MAKE_MEM_UNDEFINED(seed, M_SIZE_BYTES);
        }
        generate_secret_key(h0, h1, h2, h0_idx, h1_idx, h2_idx, seed);

        VALGRIND_MAKE_MEM_DEFINED(seed, M_SIZE_BYTES);
        VALGRIND_MAKE_MEM_DEFINED(h0, PADDED_R_SIZE_BYTES);
        VALGRIND_MAKE_MEM_DEFINED(h1, PADDED_R_SIZE_BYTES);
        VALGRIND_MAKE_MEM_DEFINED(h2, PADDED_R_SIZE_BYTES);
        volatile uint8_t sink = h0[0] ^ h1[0] ^ h2[0];
        (void)sink;
        free(h0); free(h1); free(h2);
        return 0;
    }

    if (strcmp(mode, "errvec_ctrl") == 0 || strcmp(mode, "errvec_taint") == 0) {
        uint8_t *e = aligned_alloc(64, N_ZMM_SIZE_BYTES);
        uint8_t *r2 = calloc(1, R_SIZE_BYTES);
        uint8_t msg[M_SIZE_BYTES];
        if (!e || !r2) return 2;
        memset(e, 0, N_ZMM_SIZE_BYTES);
        for (size_t i = 0; i < M_SIZE_BYTES; ++i) msg[i] = (uint8_t)(0x73 ^ (i * 9));
        for (size_t i = 0; i < R_SIZE_BYTES; ++i) r2[i] = (uint8_t)((i * 31) & 0xFF);

        if (strcmp(mode, "errvec_taint") == 0) {
            VALGRIND_MAKE_MEM_UNDEFINED(msg, M_SIZE_BYTES);
        }
        generate_error_vector(e, e + R_ZMM_SIZE_BYTES, e + 2 * R_ZMM_SIZE_BYTES, msg, r2);

        VALGRIND_MAKE_MEM_DEFINED(msg, M_SIZE_BYTES);
        VALGRIND_MAKE_MEM_DEFINED(e, N_ZMM_SIZE_BYTES);
        volatile uint8_t sink = e[0] ^ e[R_ZMM_SIZE_BYTES] ^ e[2 * R_ZMM_SIZE_BYTES];
        (void)sink;
        free(r2); free(e);
        return 0;
    }

    if (strcmp(mode, "kem_dec_ctrl") == 0 || strcmp(mode, "kem_dec_taint") == 0) {
        if (argc < 3) return 2;
        unsigned long long sk_len = kem_get_sk_len_bytes();
        unsigned long long ct_len = kem_get_ct_len_bytes();
        unsigned long long ss_len = kem_get_ss_len_bytes();
        uint8_t *sk = calloc(1, (size_t)sk_len);
        uint8_t *ct = calloc(1, (size_t)ct_len);
        uint8_t *ss_exp = calloc(1, (size_t)ss_len);
        uint8_t *ss_got = calloc(1, (size_t)ss_len);
        if (!sk || !ct || !ss_exp || !ss_got) return 2;

        FILE *f = fopen(argv[2], "rb");
        if (!f) return 5;
        if (fread(sk, 1, (size_t)sk_len, f) != (size_t)sk_len ||
            fread(ct, 1, (size_t)ct_len, f) != (size_t)ct_len ||
            fread(ss_exp, 1, (size_t)ss_len, f) != (size_t)ss_len) {
            fclose(f);
            return 6;
        }
        fclose(f);

        if (strcmp(mode, "kem_dec_taint") == 0) {
            VALGRIND_MAKE_MEM_UNDEFINED(sk, (size_t)sk_len);
        }
        unsigned long long out_len = 0;
        int rc = kem_dec(sk, sk_len, ct, ct_len, ss_got, &out_len);

        VALGRIND_MAKE_MEM_DEFINED(sk, (size_t)sk_len);
        VALGRIND_MAKE_MEM_DEFINED(ss_got, (size_t)ss_len);
        if (rc != 0 || out_len != ss_len || memcmp(ss_got, ss_exp, (size_t)ss_len) != 0) {
            fprintf(stderr, "kem_dec round-trip mismatch\n");
            return 7;
        }
        free(sk); free(ct); free(ss_exp); free(ss_got);
        return 0;
    }

    return 2;
}
EOF

build_trike2() {
    dir="$1"; out="$2"
    "$CC" -std=gnu11 -O2 -g -w -I"$dir/src" -I"$dir/ICCS" \
        "$tmp/driver.c" \
        "$dir/src/KEM_AlgorithmInstance.c" \
        "$dir/src/decoder.c" \
        "$dir/src/gf2x.c" \
        "$dir/src/sample.c" \
        "$dir/ICCS/auxfunc.c" \
        "$dir/ICCS/drng.c" \
        -lm -o "$out"
}

build_trike2 "$REF2" "$tmp/trike2_ref" || bad "TRIKE-2 Ref build failed"
build_trike2 "$OPT2" "$tmp/trike2_opt" || bad "TRIKE-2 Opt build failed"

vg_err_count() {
    sed -n 's/.*ERROR SUMMARY: \([0-9][0-9]*\) errors.*/\1/p' "$1" | head -n 1
}

run_tree() {
    tag="$1"; bin="$2"
    vec="$tmp/vec_${tag}.bin"
    "$bin" gen_vec "$vec" || bad "$tag gen_vec failed"

    for m in keygen_ctrl keygen_taint errvec_ctrl errvec_taint kem_dec_ctrl kem_dec_taint; do
        log="$tmp/vg_${tag}_${m}.log"
        case "$m" in
            kem_dec_*)
                valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
                    "$bin" "$m" "$vec" >/dev/null 2>"$log" || bad "$tag $m exited nonzero"
                ;;
            *)
                valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
                    "$bin" "$m" >/dev/null 2>"$log" || bad "$tag $m exited nonzero"
                ;;
        esac
    done

    e_kc=$(vg_err_count "$tmp/vg_${tag}_keygen_ctrl.log")
    e_kt=$(vg_err_count "$tmp/vg_${tag}_keygen_taint.log")
    e_ec=$(vg_err_count "$tmp/vg_${tag}_errvec_ctrl.log")
    e_et=$(vg_err_count "$tmp/vg_${tag}_errvec_taint.log")
    e_dc=$(vg_err_count "$tmp/vg_${tag}_kem_dec_ctrl.log")
    e_dt=$(vg_err_count "$tmp/vg_${tag}_kem_dec_taint.log")

    [ "$e_kc" = "0" ] || { cat "$tmp/vg_${tag}_keygen_ctrl.log"; bad "$tag keygen_ctrl had $e_kc errors"; }
    [ "$e_ec" = "0" ] || { cat "$tmp/vg_${tag}_errvec_ctrl.log"; bad "$tag errvec_ctrl had $e_ec errors"; }
    [ "$e_dc" = "0" ] || { cat "$tmp/vg_${tag}_kem_dec_ctrl.log"; bad "$tag kem_dec_ctrl had $e_dc errors"; }

    [ -n "$e_kt" ] && [ "$e_kt" -ge 1000 ] || { cat "$tmp/vg_${tag}_keygen_taint.log"; bad "$tag keygen_taint had only $e_kt errors"; }
    for ln in 31 50 69 88 107 126 197 198 199; do
        grep -q "sample\.c:${ln}\b" "$tmp/vg_${tag}_keygen_taint.log" ||
            { cat "$tmp/vg_${tag}_keygen_taint.log"; bad "$tag keygen_taint missing sample.c:$ln"; }
    done
    if [ "$is_gcc" -eq 1 ]; then
        grep -q 'sample\.c:10\b' "$tmp/vg_${tag}_keygen_taint.log" ||
            { cat "$tmp/vg_${tag}_keygen_taint.log"; bad "$tag keygen_taint missing GCC lmod32_r branch at sample.c:10"; }
    fi

    [ -n "$e_et" ] && [ "$e_et" -ge 500 ] || { cat "$tmp/vg_${tag}_errvec_taint.log"; bad "$tag errvec_taint had only $e_et errors"; }
    for ln in 252 253 254; do
        grep -q "sample\.c:${ln}\b" "$tmp/vg_${tag}_errvec_taint.log" ||
            { cat "$tmp/vg_${tag}_errvec_taint.log"; bad "$tag errvec_taint missing sample.c:$ln"; }
    done

    [ -n "$e_dt" ] && [ "$e_dt" -ge 500 ] || { cat "$tmp/vg_${tag}_kem_dec_taint.log"; bad "$tag kem_dec_taint had only $e_dt errors"; }
    for ln in 252 253 254; do
        grep -q "sample\.c:${ln}\b" "$tmp/vg_${tag}_kem_dec_taint.log" ||
            { cat "$tmp/vg_${tag}_kem_dec_taint.log"; bad "$tag kem_dec_taint missing sample.c:$ln"; }
    done

    if [ "$is_gcc" -eq 1 ]; then
        kg_sites=":10,:31,:50,:69,:88,:107,:126,:197-199"
    else
        kg_sites=":31,:50,:69,:88,:107,:126,:197-199"
    fi
    printf 'C. valgrind Memcheck (TRIKE-2 %s %s -O2): keygen ctrl=%s taint=%s (hits %s); errvec ctrl=%s taint=%s (hits :252-254); full kem_dec ctrl=%s taint=%s (hits sample.c:252-254)\n' \
        "$tag" "$cc_tag" "$e_kc" "$e_kt" "$kg_sites" "$e_ec" "$e_et" "$e_dc" "$e_dt"
}

run_tree Ref "$tmp/trike2_ref"
run_tree Opt "$tmp/trike2_opt"

if [ "$is_gcc" -eq 1 ]; then
    lmod_note="and lowers lmod32_r (:10) to a secret branch ($lmod_br jumps in sample.o, Valgrind hit at :10)"
else
    lmod_note="with lmod32_r (:10) objdump branches=$lmod_br"
fi
printf 'CONFIRMED %s: 8-tree source audit verified byte-identical sample.c (dist[] 15,581-114,043 B / 15.22-111.37 KiB, >=244-1,782 cache lines depending on alignment); under %s -O2 on TRIKE-2 Ref & Opt, Valgrind confirms secret indexing in weak_key_test/keygen/errvec/full kem_dec %s (0 div/idiv; all untainted controls 0 errors)\n' \
    "$ID" "$cc_tag" "$lmod_note"
exit 0
