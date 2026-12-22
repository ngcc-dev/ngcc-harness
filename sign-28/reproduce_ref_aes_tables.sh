#!/bin/sh
# sign-28-10 (GitHub #357): Reference AES and Rijndael index S-box and 4-KiB
# T-tables with secret witness positions and secret tree seeds.
#
# Checks source lines across all 12 SYDO trees (6 Reference, 6 Optimized),
# builds Reference sydo_160f/256f/512f and Optimized sydo_160f in a temporary
# directory without candidate Makefiles, and runs Valgrind Memcheck taint on:
#   - Path 1 (isolated): sydo_ref_rsd_compute_y with tainted x_positions under
#     public seed_pk (1,770 / 2,820 aes.c errors at 160f/256f vs 0 at 512f);
#   - Path 2 (tree/leaf/VOLE): sydo_ref_sign_from_seed with tainted sseed
#     (aes.c table-indexing errors at 160f/256f vs 0 at 512f and 0 in
#     Optimized AES-NI).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-28-10
CC=${CC:-gcc}
CXX=${CXX:-g++}

for t in "$CC" "$CXX" valgrind xargs grep awk; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done
printf '#include <valgrind/memcheck.h>\nint main(void){return 0;}\n' \
    | "$CC" -x c - -c -o /dev/null >/dev/null 2>&1 \
    || { echo "SKIP $ID: <valgrind/memcheck.h> not available"; exit 77; }
printf 'int main(void){return 0;}\n' | "$CC" -x c -std=c23 -mavx2 -maes -mpclmul -msse4.1 -c -o /dev/null - >/dev/null 2>&1 \
    || { echo "SKIP $ID: $CC does not support -std=c23 -mavx2 -maes -mpclmul"; exit 77; }
printf 'int main(){return 0;}\n' | "$CXX" -x c++ -std=c++23 -mavx2 -maes -mpclmul -msse4.1 -c -o /dev/null - >/dev/null 2>&1 \
    || { echo "SKIP $ID: $CXX does not support -std=c++23 -mavx2 -maes -mpclmul"; exit 77; }

fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }

REF_ROOT=sign-28/Implementations/Reference_Implementation
OPT_ROOT=sign-28/Implementations/Optimized_Implementation

# 1. Source verification across all 12 trees
for setname in sydo_160s sydo_160f sydo_256s sydo_256f sydo_512s sydo_512f; do
    rd="$REF_ROOT/$setname"
    od="$OPT_ROOT/$setname"
    [ -d "$rd" ] || fail "$rd not found"
    [ -d "$od" ] || fail "$od not found"
    grep -qF 'static const uint8_t aes_sbox[256] =' "$rd/src/aes.c" || fail "$rd/src/aes.c:43 changed"
    grep -qF 'static uint32_t aes_te[4][256];' "$rd/src/aes.c" || fail "$rd/src/aes.c:86 changed"
    grep -qF 'next[c] = aes_te[0][(uint8_t)w0] ^ aes_te[1][(uint8_t)(w1 >> 8)] ^' "$rd/src/aes.c" || fail "$rd/src/aes.c:236 changed"
    grep -qF 'if (!compute_y(y_storage, params, seed_pk, x_positions))' "$rd/src/sydo.c" || fail "$rd/src/sydo.c compute_y changed"
    grep -qF 'sydo_ref_derive_public_key(params, pk_check, params->public_key_size, sk, sk_len)' "$rd/src/sydo.c" || fail "$rd/src/sydo.c:708 changed"
    grep -qF 'sydo_ref_tree_prg_expand_2(' "$rd/src/bavc_impl.inc" || fail "$rd/src/bavc_impl.inc changed"
    grep -qF 'rijndael192_encrypt_2_blocks_from_key(' "$rd/src/primitives.c" || fail "$rd/src/primitives.c changed"
    grep -qF 'rijndael192_init_round_keys(&round_keys[i], padded_key);' "$rd/src/vole_impl.inc" || fail "$rd/src/vole_impl.inc changed"
    grep -qF '_mm_aesenc_si128(' "$od/src/avx2/aes_impl.cpp" || fail "$od/src/avx2/aes_impl.cpp lacks AES-NI"
    if grep -qF 'aes_te[' "$od/src/avx2/aes_impl.cpp"; then
        fail "$od unexpectedly uses aes_te"
    fi
done
echo "  source: all 6 Reference trees use aes_sbox/aes_te in src/aes.c (160/256 paths) and BLAKE2s-512 (512); all 6 Optimized trees use AES-NI"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

# 2. Write Reference Valgrind Memcheck taint driver
cat > "$tmp/ref_taint.c" <<'EOF'
#include "src/sydo.h"
#include "src/rsd.h"
#include "src/internal.h"
#include <valgrind/memcheck.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *pname = argv[2];
    const sydo_ref_paramset_t *params = sydo_ref_get_paramset_by_name(pname);
    if (!params) return 2;

    if (strcmp(mode, "path1") == 0) {
        size_t lbytes = sydo_ref_secpar_bytes(params);
        size_t pos_bytes = sydo_ref_rsd_position_bytes(params);
        size_t y_bytes = sydo_ref_rsd_y_storage_bytes(params);
        unsigned char *seed_pk = (unsigned char *)calloc(1, lbytes);
        unsigned char *seed_sk = (unsigned char *)calloc(1, lbytes);
        unsigned char *x_pos = (unsigned char *)calloc(1, pos_bytes);
        unsigned char *y = (unsigned char *)calloc(1, y_bytes);
        for (size_t i = 0; i < lbytes; i++) {
            seed_pk[i] = (unsigned char)(0x10 + i);
            seed_sk[i] = (unsigned char)(0x80 + i);
        }
        if (!sydo_ref_rsd_sample_positions(x_pos, params, seed_sk)) return 1;
        /* Mark secret witness positions undefined while seed_pk remains public/defined */
        VALGRIND_MAKE_MEM_UNDEFINED(x_pos, pos_bytes);
        if (!sydo_ref_rsd_compute_y(y, params, seed_pk, x_pos)) return 1;
        VALGRIND_MAKE_MEM_DEFINED(y, y_bytes);
        printf("PATH1 %s ok y0=%02x\n", pname, y[0]);
        free(seed_pk); free(seed_sk); free(x_pos); free(y);
        return 0;
    }

    if (strcmp(mode, "genkey") == 0) {
        if (argc < 4) return 2;
        const char *sk_path = argv[3];
        unsigned char *pk = (unsigned char *)calloc(1, params->public_key_size);
        unsigned char *sk = (unsigned char *)calloc(1, params->secret_key_size);
        unsigned char *kseed = (unsigned char *)calloc(1, params->keygen_seed_size);
        for (size_t i = 0; i < params->keygen_seed_size; i++) kseed[i] = (unsigned char)(0x21 + i);
        if (sydo_ref_keygen_from_seed(params, pk, params->public_key_size,
                                      sk, params->secret_key_size,
                                      kseed, params->keygen_seed_size) != 0) return 1;
        FILE *f = fopen(sk_path, "wb");
        if (!f || fwrite(sk, 1, params->secret_key_size, f) != params->secret_key_size) return 2;
        fclose(f);
        free(pk); free(sk); free(kseed);
        return 0;
    }

    if (strcmp(mode, "path2") == 0) {
        if (argc < 4) return 2;
        const char *sk_path = argv[3];
        size_t lbytes = sydo_ref_secpar_bytes(params);
        unsigned char *sk = (unsigned char *)calloc(1, params->secret_key_size);
        unsigned char *sig = (unsigned char *)calloc(1, params->signature_size);
        unsigned char *sseed = (unsigned char *)calloc(1, lbytes);
        unsigned char msg[] = "sign-28-10 path2 taint message";
        for (size_t i = 0; i < lbytes; i++) sseed[i] = (unsigned char)(0x55 + i);

        FILE *f = fopen(sk_path, "rb");
        if (!f || fread(sk, 1, params->secret_key_size, f) != params->secret_key_size) return 2;
        fclose(f);
        /* Taint signing randomness sseed -> commit_seed -> BAVC tree, leaf hash, VOLE tapes */
        VALGRIND_MAKE_MEM_UNDEFINED(sseed, lbytes);
        int r = sydo_ref_sign_from_seed(params, sig, params->signature_size,
                                        msg, sizeof(msg) - 1,
                                        sk, params->secret_key_size,
                                        sseed, lbytes);
        VALGRIND_MAKE_MEM_DEFINED(&r, sizeof(r));
        VALGRIND_MAKE_MEM_DEFINED(sig, params->signature_size);
        printf("PATH2 %s r=%d sig0=%02x\n", pname, r, sig[0]);
        free(sk); free(sig); free(sseed);
        return r == 0 ? 0 : 1;
    }

    return 2;
}
EOF

# 3. Write Optimized sydo_160f AES-NI control driver
cat > "$tmp/opt_taint.c" <<'EOF'
#include "src/sydo_c_api.h"
#include <valgrind/memcheck.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    unsigned long long pkl = sydo_pk_capacity_c();
    unsigned long long skl = sydo_sk_capacity_c();
    unsigned long long snl = sydo_sn_capacity_c();
    unsigned long long ksl = sydo_keygen_random_seed_bytes_c();
    unsigned long long ssl = sydo_sign_random_seed_bytes_c();
    unsigned char *pk = (unsigned char *)calloc(1, pkl);
    unsigned char *sk = (unsigned char *)calloc(1, skl);
    unsigned char *sn = (unsigned char *)calloc(1, snl);
    unsigned char *kseed = (unsigned char *)calloc(1, ksl);
    unsigned char *sseed = (unsigned char *)calloc(1, ssl);
    unsigned char msg[] = "sign-28-10 opt aesni control";
    for (unsigned long long i = 0; i < ksl; i++) kseed[i] = (unsigned char)(0x21 + i);
    for (unsigned long long i = 0; i < ssl; i++) sseed[i] = (unsigned char)(0x55 + i);

    if (sydo_keygen_c(pk, &pkl, sk, &skl, kseed, ksl) != 0) return 1;
    VALGRIND_MAKE_MEM_UNDEFINED(sseed, ssl);
    int r = sydo_sign_c(sk, skl, msg, sizeof(msg) - 1, sn, &snl, sseed, ssl);
    VALGRIND_MAKE_MEM_DEFINED(&r, sizeof(r));
    VALGRIND_MAKE_MEM_DEFINED(sn, snl);
    printf("OPT_CTRL sydo_160f r=%d sn0=%02x\n", r, sn[0]);
    free(pk); free(sk); free(sn); free(kseed); free(sseed);
    return r == 0 ? 0 : 1;
}
EOF

# 4. Build Reference taint binary (-O3 -g) first and launch its Valgrind jobs immediately,
#    then compile Optimized AES-NI control (-mavx2 -maes -mpclmul -msse4.1) in parallel.
mkdir -p "$tmp/ref_obj" "$tmp/opt_obj"
RD="$REF_ROOT/sydo_160f"
R_FLAGS="-O3 -g -DNDEBUG -std=c11 -w -I$RD -I$RD/src -I$RD/lib -I$RD/lib/blake2/ref -DHAVE_SYS_RANDOM_H -DHAVE_GETRANDOM -DSYDO_REF_NGCC"
R_SRCS="src/aes.c src/bavc.c src/compat.c src/fields.c src/randomness.c src/sydo.c src/field.c src/hash.c src/macs.c src/primitives.c src/quicksilver.c src/rsd.c src/vole_check.c src/universal_hashing.c src/utils.c src/vole.c lib/auxfunc.c lib/drng.c lib/blake2/ref/blake2b-ref.c"
R_OBJS=""
: > "$tmp/ref_cmds"
for f in $R_SRCS; do
    o="$tmp/ref_obj/$(echo "$f" | tr '/' '_').o"
    echo "$CC $R_FLAGS -c $RD/$f -o $o" >> "$tmp/ref_cmds"
    R_OBJS="$R_OBJS $o"
done
echo "$CC $R_FLAGS -c $tmp/ref_taint.c -o $tmp/ref_obj/driver.o" >> "$tmp/ref_cmds"
JOBS=${NGCC_JOBS:-$(nproc 2>/dev/null || echo 4)}
xargs -d '\n' -n1 -P"$JOBS" sh -c < "$tmp/ref_cmds" >"$tmp/build.log" 2>&1 || { cat "$tmp/build.log"; fail "Ref build failed"; }
"$CC" -O3 -g -o "$tmp/ref_taint" "$tmp/ref_obj/driver.o" $R_OBJS >>"$tmp/build.log" 2>&1 || { cat "$tmp/build.log"; fail "Ref link failed"; }

for p in 160f 256f 512f; do
    "$tmp/ref_taint" genkey "sydo_$p" "$tmp/sk_$p.bin" || fail "genkey sydo_$p failed"
done

( valgrind --tool=memcheck --leak-check=no --error-limit=no --log-file="$tmp/vg_p1_sydo_160f.log" "$tmp/ref_taint" path1 sydo_160f >/dev/null 2>&1; echo $? > "$tmp/rc_p1_160f" ) &
( valgrind --tool=memcheck --leak-check=no --error-limit=no --log-file="$tmp/vg_p1_sydo_256f.log" "$tmp/ref_taint" path1 sydo_256f >/dev/null 2>&1; echo $? > "$tmp/rc_p1_256f" ) &
( valgrind --tool=memcheck --leak-check=no --error-limit=no --log-file="$tmp/vg_p1_sydo_512f.log" "$tmp/ref_taint" path1 sydo_512f >/dev/null 2>&1; echo $? > "$tmp/rc_p1_512f" ) &
( valgrind --tool=memcheck --leak-check=no --log-file="$tmp/vg_p2_sydo_160f.log" "$tmp/ref_taint" path2 sydo_160f "$tmp/sk_160f.bin" >/dev/null 2>&1; echo $? > "$tmp/rc_p2_160f" ) &
( valgrind --tool=memcheck --leak-check=no --log-file="$tmp/vg_p2_sydo_256f.log" "$tmp/ref_taint" path2 sydo_256f "$tmp/sk_256f.bin" >/dev/null 2>&1; echo $? > "$tmp/rc_p2_256f" ) &
( valgrind --tool=memcheck --leak-check=no --log-file="$tmp/vg_p2_sydo_512f.log" "$tmp/ref_taint" path2 sydo_512f "$tmp/sk_512f.bin" >/dev/null 2>&1; echo $? > "$tmp/rc_p2_512f" ) &

OD="$OPT_ROOT/sydo_160f"
O_INC="-I$OD -I$OD/src -I$OD/lib -I$OD/lib/blake2/sse -DSYDO_API_PARAM_TYPE=sydo_160_f"
O_ISA="-mavx2 -maes -mpclmul -msse4.1"
O_CFLAGS="-O3 -g -DNDEBUG -std=c23 $O_ISA -w"
O_CXXFLAGS="-O3 -g -DNDEBUG -std=c++23 $O_ISA -w"
O_OBJS=""
: > "$tmp/opt_cmds"
for f in src/randomness.c lib/auxfunc.c lib/drng.c lib/blake2/sse/blake2b.c lib/blake2/sse/blake2xb.c; do
    o="$tmp/opt_obj/$(echo "$f" | tr '/' '_').o"
    echo "$CC $O_CFLAGS $O_INC -c $OD/$f -o $o" >> "$tmp/opt_cmds"
    O_OBJS="$O_OBJS $o"
done
for f in src/avx2/aes_impl.cpp src/keygen.cpp src/polynomials_constants.cpp src/profile.cpp \
         src/sd_owf_proof.cpp src/sign.cpp src/small_vole.cpp src/sydo.cpp \
         src/sydo_c_api.cpp src/vector_com.cpp src/verify.cpp src/vole_commit.cpp; do
    o="$tmp/opt_obj/$(echo "$f" | tr '/' '_').o"
    echo "$CXX $O_CXXFLAGS $O_INC -c $OD/$f -o $o" >> "$tmp/opt_cmds"
    O_OBJS="$O_OBJS $o"
done
echo "$CC $O_CFLAGS $O_INC -c $tmp/opt_taint.c -o $tmp/opt_obj/driver.o" >> "$tmp/opt_cmds"
xargs -d '\n' -n1 -P"$JOBS" sh -c < "$tmp/opt_cmds" >>"$tmp/build.log" 2>&1 || { cat "$tmp/build.log"; fail "Opt build failed"; }
"$CXX" -O3 -g $O_ISA -o "$tmp/opt_taint" "$tmp/opt_obj/driver.o" $O_OBJS >>"$tmp/build.log" 2>&1 || { cat "$tmp/build.log"; fail "Opt link failed"; }

( valgrind --tool=memcheck --leak-check=no --log-file="$tmp/vg_opt_160f.log" "$tmp/opt_taint" >/dev/null 2>&1; echo $? > "$tmp/rc_opt_160f" ) &
wait

vg_total_errs() {
    awk '/ERROR SUMMARY:/ { print $4; exit }' "$1"
}
vg_aes_ctxs() {
    grep -c 'aes\.c:' "$1" 2>/dev/null || true
}
vg_aes_impl_ctxs() {
    grep -c 'aes_impl\.cpp:' "$1" 2>/dev/null || true
}

for p in 160f 256f 512f; do
    [ "$(cat "$tmp/rc_p1_$p" 2>/dev/null)" = 0 ] || fail "path1 sydo_$p failed"
    log="$tmp/vg_p1_sydo_$p.log"
    tot=$(vg_total_errs "$log")
    aes_lines=$(vg_aes_ctxs "$log")
    echo "  Path 1 isolated (sydo_$p): total_memcheck_errors=$tot aes.c_frames=$aes_lines"
    case "$p" in
        160f) [ "$tot" = 1770 ] && [ "$aes_lines" -gt 0 ] || fail "path1 160f expected 1770 errors in aes.c (got $tot, frames=$aes_lines)" ;;
        256f) [ "$tot" = 2820 ] && [ "$aes_lines" -gt 0 ] || fail "path1 256f expected 2820 errors in aes.c (got $tot, frames=$aes_lines)" ;;
        512f) [ "$tot" = 0 ] && [ "$aes_lines" = 0 ] || fail "path1 512f control expected 0 errors (got $tot)" ;;
    esac
done

for p in 160f 256f 512f; do
    [ "$(cat "$tmp/rc_p2_$p" 2>/dev/null)" = 0 ] || fail "path2 sydo_$p failed"
    log="$tmp/vg_p2_sydo_$p.log"
    tot=$(vg_total_errs "$log")
    aes_lines=$(vg_aes_ctxs "$log")
    echo "  Path 2 sseed-tainted sign (sydo_$p): total_memcheck_errors=$tot aes.c_frames=$aes_lines"
    case "$p" in
        160f|256f) [ "$aes_lines" -gt 0 ] || fail "path2 $p expected aes.c taint frames (got $aes_lines)" ;;
        512f) [ "$aes_lines" = 0 ] || fail "path2 512f control expected 0 aes.c frames (got $aes_lines)" ;;
    esac
done

[ "$(cat "$tmp/rc_opt_160f" 2>/dev/null)" = 0 ] || { cat "$tmp/vg_opt_160f.log"; fail "opt_taint failed"; }
log="$tmp/vg_opt_160f.log"
opt_aes=$(vg_aes_impl_ctxs "$log")
opt_aes_c=$(vg_aes_ctxs "$log")
echo "  Optimized AES-NI control (sydo_160f): aes_impl.cpp_frames=$opt_aes aes.c_frames=$opt_aes_c"
[ "$opt_aes" = 0 ] && [ "$opt_aes_c" = 0 ] || fail "Optimized AES-NI control had unexpected AES taint frames"

echo "ATTACK $ID SYDO Reference AES/Rijndael table lookups CONFIRMED: Valgrind Memcheck taint hits aes.c tables on secret witness positions (1,770 / 2,820 errors at 160/256 vs 0 at 512) and secret signing tree/leaf/VOLE seeds (160/256 vs 0 at 512 and 0 in Optimized AES-NI)"
exit 0
