#!/usr/bin/env sh
# kem-38-14: shared source audit plus LIMITED Reference/GCC runtime scope.
# UVW-KEM-256 omits the sibling POLY_X_SIZE-1 clamp in uvw_rs_list_decode.
# Reference and Optimized source are compared, but only Reference targets are
# executed below. Tested controls use kem_get_ct_len_bytes() (1032/2199/4820
# bytes for 128/256/512), not hand-written ciphertext lengths.
#
# The script checks the Reference UVW-KEM-256 shipped-flag SIGSEGV, an -O2
# bounds-sanitizer diagnostic, and patched/Reference sibling controls. It does
# NOT execute Optimized targets, instrument row-max trajectories, or prove the
# previously claimed guard-elision/ASan mechanism. Plain -O2 behavior is only
# recorded for the local GCC environment and is not generalized.
set -eu
ulimit -c 0 2>/dev/null || true

HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -d "$HERE/Implementations" ]; then
    ROOT="$(cd "$HERE/.." && pwd)"
else
    ROOT="$(pwd)"
fi
ID=kem-38-14
CC="${CC:-gcc}"

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }

REF="$ROOT/kem-38/Implementations/Reference_Implementation"
OPT="$ROOT/kem-38/Implementations/Optimized_Implementation"
[ -d "$REF" ] && [ -d "$OPT" ] || bad "UVW-KEM implementation trees not found under $ROOT/kem-38"

# 1. Source audit across all 6 trees
for lvl in 128 256 512; do
    rdir="$REF/UVW-KEM-$lvl"
    odir="$OPT/UVW-KEM-$lvl"
    for f in src/KEM_AlgorithmInstance.c src/drng.c src/auxfunc.c src/gf_math.c src/list_decoding.c src/uvw_constants.c \
             include/KEM_AlgorithmInstance.h include/drng.h include/auxfunc.h include/gf_math.h include/params.h include/uvw_constants.h; do
        cmp -s "$rdir/$f" "$odir/$f" || bad "UVW-KEM-$lvl $f differs between Reference and Optimized"
    done
    if [ -f "$rdir/CMakeLists.txt" ] && [ -f "$odir/CMakeLists.txt" ]; then
        grep -Fq -- '-O3 -flto -funroll-all-loops' "$rdir/CMakeLists.txt" || bad "Reference UVW-KEM-$lvl CMakeLists.txt missing -O3 flags"
        grep -Fq -- '-O3 -flto -funroll-all-loops -march=native' "$odir/CMakeLists.txt" || bad "Optimized UVW-KEM-$lvl CMakeLists.txt missing -O3 -march=native flags"
    fi
done

grep -Fq 'if (clear_upto >= POLY_X_SIZE) clear_upto = POLY_X_SIZE - 1;' "$REF/UVW-KEM-128/src/list_decoding.c" ||
    bad "UVW-KEM-128 missing clear_upto clamp"
grep -Fq 'if (clear_upto >= POLY_X_SIZE) clear_upto = POLY_X_SIZE - 1;' "$REF/UVW-KEM-512/src/list_decoding.c" ||
    bad "UVW-KEM-512 missing clear_upto clamp"
if grep -Fq 'clear_upto' "$REF/UVW-KEM-256/src/list_decoding.c"; then
    bad "UVW-KEM-256 unexpectedly contains clear_upto"
fi
tr -d '\r' <"$REF/UVW-KEM-256/src/list_decoding.c" | sed -n '12p' | grep -Fq '#define POLY_X_SIZE 3300' ||
    bad "UVW-KEM-256 POLY_X_SIZE != 3300"
tr -d '\r' <"$REF/UVW-KEM-256/src/list_decoding.c" | sed -n '73p' | grep -Fq 'malloc(POLY_X_SIZE * sizeof(gf_elem_t *))' ||
    bad "UVW-KEM-256 COMB_TABLE allocation line changed"
tr -d '\r' <"$REF/UVW-KEM-256/src/list_decoding.c" | sed -n '356,357p' | grep -Fq 'for (int i = 0; i <= row_max + 1; i++)' ||
    bad "UVW-KEM-256:356 unclamped clear loop changed"
tr -d '\r' <"$REF/UVW-KEM-256/src/list_decoding.c" | sed -n '368p' | grep -Fq 'G[h]->row_max_x[j] = row_max + 1;' ||
    bad "UVW-KEM-256:368 unclamped row_max_x write changed"
printf '[1] Source audit: 6/6 trees verified; UVW-KEM-128 and -512 clamp clear_upto to POLY_X_SIZE-1, while UVW-KEM-256 (:356,:368) leaves row_max+1 unclamped above POLY_X_SIZE=3300\n'

WORK="$(mktemp -d "${TMPDIR:-/tmp}/kem38-rowmax-oob.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

cat <<'EOF' >"$WORK/driver.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "both";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x30 + i);
    init_random_number(&drng_algorithm, seed, 48);

    unsigned long long pk_cap = kem_get_pk_len_bytes();
    unsigned long long sk_cap = kem_get_sk_len_bytes();
    unsigned long long ct_cap = kem_get_ct_len_bytes();
    unsigned long long ss_cap = kem_get_ss_len_bytes();

    unsigned char *pk = calloc(1, pk_cap);
    unsigned char *sk = calloc(1, sk_cap);
    unsigned char *ct = calloc(1, ct_cap);
    unsigned char *ss_enc = calloc(1, ss_cap);
    unsigned char *ss_dec = calloc(1, ss_cap);
    unsigned char *zct = calloc(1, ct_cap);
    if (!pk || !sk || !ct || !ss_enc || !ss_dec || !zct) return 2;

    unsigned long long pk_len = 0, sk_len = 0, ct_len = 0, ss_enc_len = 0, ss_dec_len = 0;
    if (kem_keygen(pk, &pk_len, sk, &sk_len) != 0) return 3;
    if (kem_enc(pk, pk_len, ss_enc, &ss_enc_len, ct, &ct_len) != 0) return 4;
    if (kem_dec(sk, sk_len, ct, ct_len, ss_dec, &ss_dec_len) != 0) return 5;
    if (ss_dec_len != ss_enc_len || memcmp(ss_enc, ss_dec, ss_enc_len) != 0) return 6;

    if (strcmp(mode, "honest") == 0) {
        printf("honest=OK(ct=%llu,ss=%llu)\n", ct_len, ss_dec_len);
        return 0;
    }

    printf("zero_ct_cap=%llu\n", ct_cap);
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) return 7;
    if (pid == 0) {
        unsigned long long zss_len = 0;
        int rc = kem_dec(sk, sk_len, zct, ct_cap, ss_dec, &zss_len);
        printf("zero_rc=%d\n", rc);
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return 8;
    if (WIFSIGNALED(status)) {
        printf("honest=OK zero_signal=%d\n", WTERMSIG(status));
        return 100 + WTERMSIG(status);
    }
    if (WIFEXITED(status)) {
        printf("honest=OK zero_exit=%d\n", WEXITSTATUS(status));
        return WEXITSTATUS(status);
    }
    return 9;
}
EOF

UVW_SRCS="src/KEM_AlgorithmInstance.c src/drng.c src/auxfunc.c src/gf_math.c src/uvw_constants.c"

build_uvw() {
    lvl="$1"
    out="$2"
    ld_c="$3"
    shift 3
    sdir="$REF/UVW-KEM-$lvl"
    srcs=""
    for s in $UVW_SRCS; do srcs="$srcs $sdir/$s"; done
    "$CC" -std=c99 -w "$@" -I"$sdir/include" "$WORK/driver.c" $srcs "$ld_c" -o "$out"
}

# 2. Shipped CMake -O3 flags on unmodified UVW-KEM-256 -> SIGSEGV (signal 11 -> exit 111)
build_uvw 256 "$WORK/uvw256_o3" "$REF/UVW-KEM-256/src/list_decoding.c" -O3 -flto -funroll-all-loops
set +e
out_o3="$("$WORK/uvw256_o3" 2>&1)"
rc_o3=$?
set -e
printf '[2] Unmodified UVW-KEM-256 (-O3 -flto -funroll-all-loops): rc=%d %s\n' "$rc_o3" "$(printf '%s' "$out_o3" | tr '\n' ' ')"
[ "$rc_o3" -eq 111 ] || bad "expected SIGSEGV (exit 111) on UVW-KEM-256 -O3 all-zero ct, got rc=$rc_o3 ($out_o3)"

# Plain -O2 local-GCC control only; behavior is compiler-dependent
build_uvw 256 "$WORK/uvw256_o2" "$REF/UVW-KEM-256/src/list_decoding.c" -O2 -fno-strict-aliasing -fwrapv
out_o2="$("$WORK/uvw256_o2" 2>&1)"
printf '    Unmodified UVW-KEM-256 (plain -O2 harness flags): %s\n' "$(printf '%s' "$out_o2" | tr '\n' ' ')"
printf '%s\n' "$out_o2" | grep -Fq 'zero_rc=-1' || bad "expected zero_rc=-1 under plain -O2, got: $out_o2"

# 3. UBSan bounds check at -O2 (proves index 3300 OOB UB occurs even at -O2, while honest ct is clean)
if build_uvw 256 "$WORK/uvw256_ubsan" "$REF/UVW-KEM-256/src/list_decoding.c" -O2 -g -fsanitize=bounds -fno-sanitize-recover=bounds 2>/dev/null; then
    "$WORK/uvw256_ubsan" honest >/dev/null || bad "UVW-KEM-256 honest ct failed under -fsanitize=bounds"
    set +e
    out_ub="$("$WORK/uvw256_ubsan" 2>&1)"
    rc_ub=$?
    set -e
    printf '[3] Unmodified UVW-KEM-256 (-O2 -fsanitize=bounds): child_exit=%d; %s\n' "$rc_ub" \
        "$(printf '%s\n' "$out_ub" | grep -m1 'out of bounds' || printf 'no-msg')"
    [ "$rc_ub" -ne 0 ] || bad "expected -fsanitize=bounds failure on UVW-KEM-256 all-zero ct"
    printf '%s\n' "$out_ub" | grep -Fq 'index 3300 out of bounds' || bad "missing index 3300 out-of-bounds diagnostic: $out_ub"
    SAN_FLAGS="-fsanitize=bounds -fno-sanitize-recover=bounds"
else
    printf '[3] -fsanitize=bounds unavailable on %s; continuing with -O3 crash/patch controls\n' "$CC"
    SAN_FLAGS=""
fi

# 4. Patched UVW-KEM-256 (porting 128/512 clear_upto clamp + trailing-zero shrink) and sibling 128/512 controls
python3 -B - "$REF/UVW-KEM-256/src/list_decoding.c" "$WORK/list_decoding_256_patched.c" <<'PYEOF'
import sys
src = open(sys.argv[1], encoding="utf-8").read().replace("\r\n", "\n")
old = """                            for (int i = 0; i <= row_max + 1; i++)
                                G[h]->coeffs[j][i] = 0;

                            for (int i = 0; i <= row_max; i++) {
                                gf_elem_t coeff = G_min_copy->coeffs[j][i];
                                if (coeff == 0) continue;
                                gf_elem_t term_x = gf_mul(deltas[min_lod_idx], coeff);
                                gf_elem_t term_c = gf_mul(term_x, x_i);
                                if (i + 1 < POLY_X_SIZE)
                                    G[h]->coeffs[j][i + 1] = gf_add(G[h]->coeffs[j][i + 1], term_x);
                                G[h]->coeffs[j][i] = gf_sub(G[h]->coeffs[j][i], term_c);
                            }
                            G[h]->row_max_x[j] = row_max + 1;"""
new = """                            int clear_upto = row_max + 1;
                            if (clear_upto >= POLY_X_SIZE) clear_upto = POLY_X_SIZE - 1;
                            for (int i = 0; i <= clear_upto; i++)
                                G[h]->coeffs[j][i] = 0;

                            for (int i = 0; i <= row_max; i++) {
                                gf_elem_t coeff = G_min_copy->coeffs[j][i];
                                if (coeff == 0) continue;
                                gf_elem_t term_x = gf_mul(deltas[min_lod_idx], coeff);
                                gf_elem_t term_c = gf_mul(term_x, x_i);
                                if (i + 1 < POLY_X_SIZE)
                                    G[h]->coeffs[j][i + 1] = gf_add(G[h]->coeffs[j][i + 1], term_x);
                                G[h]->coeffs[j][i] = gf_sub(G[h]->coeffs[j][i], term_c);
                            }
                            int new_max = clear_upto;
                            while (new_max >= 0 && G[h]->coeffs[j][new_max] == 0) new_max--;
                            G[h]->row_max_x[j] = new_max;"""
assert old in src, "expected UVW-KEM-256 min_lod_idx block not found"
open(sys.argv[2], "w", encoding="utf-8").write(src.replace(old, new, 1))
PYEOF

# shellcheck disable=SC2086
build_uvw 256 "$WORK/uvw256_patched" "$WORK/list_decoding_256_patched.c" -O3 -funroll-all-loops $SAN_FLAGS
out_p256="$("$WORK/uvw256_patched" 2>&1)"
printf '[4] Patched UVW-KEM-256 (-O3 -funroll-all-loops %s): %s\n' "$SAN_FLAGS" "$(printf '%s' "$out_p256" | tr '\n' ' ')"
printf '%s\n' "$out_p256" | grep -Fq 'zero_rc=-1' || bad "patched UVW-KEM-256 failed: $out_p256"

# shellcheck disable=SC2086
build_uvw 128 "$WORK/uvw128_ctrl" "$REF/UVW-KEM-128/src/list_decoding.c" -O3 $SAN_FLAGS
out_128="$("$WORK/uvw128_ctrl" 2>&1)"
printf '    Sibling UVW-KEM-128 (-O3 %s): %s\n' "$SAN_FLAGS" "$(printf '%s' "$out_128" | tr '\n' ' ')"
printf '%s\n' "$out_128" | grep -Fq 'zero_rc=-1' || bad "sibling UVW-KEM-128 control failed: $out_128"

if [ "${NGCC_LONG:-0}" = "1" ]; then
    # shellcheck disable=SC2086
    build_uvw 512 "$WORK/uvw512_ctrl" "$REF/UVW-KEM-512/src/list_decoding.c" -O3 $SAN_FLAGS
    out_512="$("$WORK/uvw512_ctrl" 2>&1)"
    printf '    Sibling UVW-KEM-512 (-O3 %s): %s\n' "$SAN_FLAGS" "$(printf '%s' "$out_512" | tr '\n' ' ')"
    printf '%s\n' "$out_512" | grep -Fq 'zero_rc=-1' || bad "sibling UVW-KEM-512 control failed: $out_512"
fi

sibling_note='sibling 128 and patched 256'
if [ "${NGCC_LONG:-0}" = "1" ]; then
    sibling_note='sibling 128/512 and patched 256'
fi
printf 'CONFIRMED %s (Reference/GCC scope only): unclamped row_max+1 in UVW-KEM-256 causes OOB and SIGSEGV under tested shipped flags; %s return rc=-1 cleanly; no Optimized/trajectory/ASan-mechanism claim\n' "$ID" "$sibling_note"
