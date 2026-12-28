#!/bin/sh
# sign-28-6 extension (GitHub #523): Witness-position expansion and combinadic
# keygen encoding branch on the long-term secret across all 6 Optimized and all
# 6 Reference SYDO trees, while correcting the earlier sign-28-6 claim about
# Optimized signing-time compute_witness (keys.inc:701-716 is compiled out via
# if constexpr hamming_ball at keys.inc:693-699 for all 6 submitted sets).
#
# Checks (Valgrind Memcheck taint + objdump only; does not invoke callgrind):
#   1. Source audit across all 12 SYDO trees (6 Opt + 6 Ref).
#   2. Shipped -O3 -march=native -mtune=native -flto objdump on Opt sydo_160f
#      (GCC and host Clang when available): 0 instructions emitted for the dead
#      hamming_sphere loop keys.inc:701-724 in sydo_sign, and live conditional
#      branches in sydo_keygen at keys.inc:186, :195, :211, :331 (plus :86
#      under Clang).
#   3. Isolated Valgrind Memcheck taint (Opt sydo_160_f, GCC & Clang -O3):
#      - compute_witness (tainted raw witness) = 0 errors (memcpy only);
#      - compute_witness_from_x_positions: clean = 0 vs tainted x_positions > 0
#        hitting keys.inc:195,211 under both compilers.
#   4. End-to-end Valgrind Memcheck taint (ONLY seed_sk tainted, seed_pk public):
#      - Opt sydo_160f & sydo_512f sydo_keygen (GCC -O3; plus Opt sydo_160f
#        Clang -O3 when available): clean = 0 vs tainted > 0 hitting keys.inc
#        (including sydo_512f, clean in sign-28-10);
#      - Ref sydo_160f sydo_ref_keygen_from_seed (GCC -O2 & -O3): clean = 0
#        vs tainted > 0 hitting sydo.c combinadics and sample_x_positions.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-28-6
CC=${CC:-gcc}
CXX=${CXX:-g++}

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

for t in "$CC" "$CXX" valgrind objdump python3 xargs grep awk; do
    command -v "$t" >/dev/null 2>&1 || { printf 'SKIP %s: %s not found\n' "$ID" "$t"; exit 77; }
done
printf '#include <valgrind/memcheck.h>\nint main(void){return 0;}\n' \
    | "$CC" -x c - -c -o /dev/null >/dev/null 2>&1 \
    || { printf 'SKIP %s: <valgrind/memcheck.h> unavailable\n' "$ID"; exit 77; }
printf 'int main(void){return 0;}\n' | "$CC" -x c -std=c23 -mavx2 -maes -mpclmul -msse4.1 -c -o /dev/null - >/dev/null 2>&1 \
    || { printf 'SKIP %s: %s lacks -std=c23/-mavx2/-maes\n' "$ID" "$CC"; exit 77; }
printf 'int main(){return 0;}\n' | "$CXX" -x c++ -std=c++23 -mavx2 -maes -mpclmul -msse4.1 -c -o /dev/null - >/dev/null 2>&1 \
    || { printf 'SKIP %s: %s lacks -std=c++23/-mavx2/-maes\n' "$ID" "$CXX"; exit 77; }

OPT_ROOT="$ROOT/sign-28/Implementations/Optimized_Implementation"
REF_ROOT="$ROOT/sign-28/Implementations/Reference_Implementation"

# 1. Source audit across all 12 SYDO trees
python3 -B - "$OPT_ROOT" "$REF_ROOT" <<'PY' || bad "source audit failed"
import hashlib, pathlib, sys

opt_root = pathlib.Path(sys.argv[1])
ref_root = pathlib.Path(sys.argv[2])
sets = ("sydo_160s", "sydo_160f", "sydo_256s", "sydo_256f", "sydo_512s", "sydo_512f")

hashes = {k: set() for k in ("keys.inc", "keygen.cpp", "sign.cpp", "parameters.hpp", "sydo.c")}

for s in sets:
    od = opt_root / s / "src"
    rd = ref_root / s / "src"
    for fn in ("keys.inc", "keygen.cpp", "sign.cpp", "parameters.hpp"):
        raw = (od / fn).read_bytes()
        hashes[fn].add(hashlib.sha256(raw).hexdigest())
    ref_raw = (rd / "sydo.c").read_bytes()
    hashes["sydo.c"].add(hashlib.sha256(ref_raw).hexdigest())

    keys = (od / "keys.inc").read_text(encoding="utf-8").splitlines()
    kg = (od / "keygen.cpp").read_text(encoding="utf-8").splitlines()
    sg = (od / "sign.cpp").read_text(encoding="utf-8").splitlines()
    pm = (od / "parameters.hpp").read_text(encoding="utf-8")
    rs = (rd / "sydo.c").read_text(encoding="utf-8").splitlines()

    # Scope correction: all submitted parameter sets use hamming_ball -> memcpy early return
    for sp in ("secpar::s160", "secpar::s256", "secpar::s512"):
        assert f"security_parameters<{sp}>" in pm, f"{s}: missing {sp}"
    assert pm.count("elementary_encoding_v = elementary_encoding::hamming_ball;") >= 5
    assert "if constexpr (P::elementary_encoding_v == elementary_encoding::hamming_ball)" in keys[692]
    assert "memcpy(witness_extended_out, witness_raw, SYDO_WITNESS_BYTES<P>);" in keys[696]
    assert "return;" in keys[697]
    assert "sydo_detail::compute_witness<P>(u_extended, sk.witness.data());" in sg[141]

    # Live keygen branches in Optimized keys.inc
    assert "if (bit)" in keys[85]
    assert "if (left == 0)" in keys[187]
    assert "if (take)" in keys[194]
    assert "if (rank < count)" in keys[210]
    assert "if (static_cast<uint64_t>(v) >= t_max)" in keys[330]
    assert "sydo_sample_x_positions_from_seed" in kg[29]
    assert "compute_witness_from_x_positions" in kg[33]

    # Live keygen branches in Reference sydo.c
    assert "if (left == 0)" in rs[161]
    assert "if (rank >= skip_count)" in rs[168]
    assert "if (rank < count)" in rs[181]
    assert "if ((uint64_t)v >= t_max)" in rs[284]
    assert "sample_x_positions(x_positions, params, seed_sk)" in rs[552]
    assert "compute_witness_from_x_positions(witness, params, x_positions)" in rs[555]

for fn, hs in hashes.items():
    assert len(hs) == 1, f"{fn} not byte-identical across 6 trees: {hs}"

print(
    f"source: 6/6 Opt (keys.inc {next(iter(hashes['keys.inc']))[:8]}, "
    f"keygen.cpp {next(iter(hashes['keygen.cpp']))[:8]}) and 6/6 Ref "
    f"(sydo.c {next(iter(hashes['sydo.c']))[:8]}) verified; "
    "all 6 Opt sets use hamming_ball (keys.inc:701-724 dead)"
)
PY

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign28-keygen-branch.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

# Locate a native host clang/clang++ pair (skipping cross-compilers in PATH,
# and discovering GCC's libstdc++ install dir if clang++ selects a newer
# libgcc-only directory such as GCC 16 on Ubuntu).
CLANG_CC=""
CLANG_CXX=""
CLANG_CXX_EXTRA=""
GCC_LIBDIR=""
if command -v "$CXX" >/dev/null 2>&1; then
    libstd=$("$CXX" -print-file-name=libstdc++.so 2>/dev/null || true)
    if [ -n "$libstd" ] && [ "$libstd" != "libstdc++.so" ]; then
        GCC_LIBDIR=$(dirname -- "$libstd")
    fi
fi
for pair in "${CLANG:-}:${CLANGXX:-}" "/usr/bin/clang:/usr/bin/clang++" "clang:clang++"; do
    c_try=${pair%:*}
    x_try=${pair#*:}
    [ -n "$c_try" ] && [ -n "$x_try" ] || continue
    command -v "$c_try" >/dev/null 2>&1 || continue
    command -v "$x_try" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' | "$c_try" -x c -std=c23 -mavx2 -maes -mpclmul -msse4.1 - -o "$tmp/c_probe" >/dev/null 2>&1 \
        && "$tmp/c_probe" >/dev/null 2>&1 || continue
    for xextra in "" ${GCC_LIBDIR:+"--gcc-install-dir=$GCC_LIBDIR"}; do
        if printf '#include <array>\nint main(){std::array<int,2> a{};return a[0];}\n' \
            | "$x_try" $xextra -x c++ -std=c++23 -mavx2 -maes -mpclmul -msse4.1 - -o "$tmp/x_probe" >/dev/null 2>&1 \
            && "$tmp/x_probe" >/dev/null 2>&1; then
            CLANG_CC="$c_try"
            CLANG_CXX="$x_try"
            CLANG_CXX_EXTRA="$xextra"
            break 2
        fi
    done
done
rm -f "$tmp/c_probe" "$tmp/x_probe"

JOBS=${NGCC_JOBS:-$(nproc 2>/dev/null || echo 4)}

# Write drivers
cat > "$tmp/opt_kg_taint.cpp" <<'EOF'
#include "src/sydo.hpp"
#include "src/keys.inc"
#include <valgrind/memcheck.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using P = sydo::SYDO_API_PARAM_TYPE;

int main(int argc, char **argv) {
    int mode = (argc >= 2 && std::strcmp(argv[1], "taint") == 0) ? 1 : 0;
    const std::size_t pkl = sydo::SYDO_PACKED_PUBLIC_KEY_BYTES<P>;
    const std::size_t skl = sydo::SYDO_PACKED_SECRET_KEY_BYTES<P>;
    const std::size_t ksl = sydo::SYDO_KEYGEN_RANDOM_SEED_BYTES<P>;
    const std::size_t ssl = sydo::SYDO_SEED_SK_BYTES<P>;
    unsigned char *pk = (unsigned char *)std::calloc(1, pkl);
    unsigned char *sk = (unsigned char *)std::calloc(1, skl);
    unsigned char *kseed = (unsigned char *)std::calloc(1, ksl);
    if (!pk || !sk || !kseed) return 2;
    for (std::size_t i = 0; i < ksl; i++) kseed[i] = (unsigned char)(0x31 + i * 7);
    if (mode) {
        /* Taint ONLY seed_sk (first half = secpar_bytes), keeping seed_pk public/defined */
        VALGRIND_MAKE_MEM_UNDEFINED(kseed, ssl);
    }
    bool ok = sydo::sydo_keygen<P>(pk, sk, kseed, ksl);
    VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof(ok));
    VALGRIND_MAKE_MEM_DEFINED(pk, pkl);
    VALGRIND_MAKE_MEM_DEFINED(sk, skl);
    std::printf("OPT_KG mode=%d ok=%d pk0=%02x\n", mode, ok ? 1 : 0, pk[0]);
    std::free(pk); std::free(sk); std::free(kseed);
    return ok ? 0 : 1;
}
EOF

cat > "$tmp/opt_lto_stub.c" <<'EOF'
#include "src/sydo_c_api.h"
#include <stdlib.h>
#include <string.h>

typedef int (*kg_fn_t)(unsigned char *, unsigned long long *, unsigned char *,
                       unsigned long long *, const unsigned char *, unsigned long long);
typedef int (*sn_fn_t)(unsigned char *, unsigned long long, unsigned char *,
                       unsigned long long, unsigned char *, unsigned long long *,
                       const unsigned char *, unsigned long long);

volatile kg_fn_t g_kg_fn = sydo_keygen_c;
volatile sn_fn_t g_sn_fn = sydo_sign_c;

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
    unsigned char msg[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    int r1 = g_kg_fn(pk, &pkl, sk, &skl, kseed, ksl);
    int r2 = g_sn_fn(sk, skl, msg, sizeof(msg), sn, &snl, sseed, ssl);
    int ret = (r1 | r2 | (sn[0] & 0));
    free(pk); free(sk); free(sn); free(kseed); free(sseed);
    return ret;
}
EOF

cat > "$tmp/opt_iso.cpp" <<'EOF'
#include "src/sydo.hpp"
#include "src/keys.inc"
#include <valgrind/memcheck.h>
#include <array>
#include <cstdio>
#include <cstring>

using P = sydo::sydo_160_f;

__attribute__((noinline))
static bool run_from_xpos(std::array<uint8_t, sydo::SYDO_WITNESS_BYTES<P>> *w, const uint8_t *xpos) {
    return sydo::sydo_detail::compute_witness_from_x_positions<P>(w, xpos);
}

__attribute__((noinline))
static void run_compute_witness(uint8_t *ext, const uint8_t *raw) {
    sydo::sydo_detail::compute_witness<P>(ext, raw);
}

int main(int argc, char **argv) {
    const char *mode = (argc >= 2) ? argv[1] : "clean";
    std::array<uint8_t, sydo::sydo_detail::rsd_pos_stream_bytes<P>> xpos{};
    std::array<uint8_t, sydo::SYDO_WITNESS_BYTES<P>> w{};
    std::array<uint8_t, sydo::SYDO_WITNESS_EXTENDED_BYTES<P>> ext{};

    /* Populate valid x_positions < elementary_vector_len (279) */
    for (std::size_t i = 0; i < P::rsd_w; ++i) {
        uint32_t pos = static_cast<uint32_t>((i * 37u + 13u) % P::elementary_vector_len);
        sydo::sydo_detail::store_bits_lsb_first(xpos.data(), i * sydo::sydo_detail::rsd_pos_bits<P>,
                                                sydo::sydo_detail::rsd_pos_bits<P>, pos);
    }

    if (std::strcmp(mode, "sign_cw") == 0) {
        if (!run_from_xpos(&w, xpos.data())) return 2;
        VALGRIND_MAKE_MEM_UNDEFINED(w.data(), w.size());
        run_compute_witness(ext.data(), w.data());
        VALGRIND_MAKE_MEM_DEFINED(ext.data(), ext.size());
        std::printf("ISO sign_cw ext0=%02x\n", ext[0]);
        return 0;
    }

    if (std::strcmp(mode, "taint_xpos") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(xpos.data(), xpos.size());
    }
    bool ok = run_from_xpos(&w, xpos.data());
    VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof(ok));
    VALGRIND_MAKE_MEM_DEFINED(w.data(), w.size());
    std::printf("ISO %s ok=%d w0=%02x\n", mode, ok ? 1 : 0, w[0]);
    return ok ? 0 : 1;
}
EOF

cat > "$tmp/ref_kg_taint.c" <<'EOF'
#include "src/sydo.h"
#include "src/internal.h"
#include <valgrind/memcheck.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const sydo_ref_paramset_t *params = sydo_ref_get_paramset_by_name(argv[1]);
    int taint = (strcmp(argv[2], "taint") == 0);
    if (!params) return 2;
    size_t lbytes = sydo_ref_secpar_bytes(params);
    unsigned char *pk = (unsigned char *)calloc(1, params->public_key_size);
    unsigned char *sk = (unsigned char *)calloc(1, params->secret_key_size);
    unsigned char *seed = (unsigned char *)calloc(1, params->keygen_seed_size);
    if (!pk || !sk || !seed) return 2;
    for (size_t i = 0; i < params->keygen_seed_size; i++) seed[i] = (unsigned char)(0x31 + i * 7);
    if (taint) {
        /* Taint ONLY seed_sk, leaving seed_pk public/defined */
        VALGRIND_MAKE_MEM_UNDEFINED(seed, lbytes);
    }
    int r = sydo_ref_keygen_from_seed(params, pk, params->public_key_size,
                                      sk, params->secret_key_size,
                                      seed, params->keygen_seed_size);
    VALGRIND_MAKE_MEM_DEFINED(&r, sizeof(r));
    VALGRIND_MAKE_MEM_DEFINED(pk, params->public_key_size);
    VALGRIND_MAKE_MEM_DEFINED(sk, params->secret_key_size);
    printf("REF_KG %s taint=%d r=%d pk0=%02x\n", argv[1], taint, r, pk[0]);
    free(pk); free(sk); free(seed);
    return r == 0 ? 0 : 1;
}
EOF

# Build helper for Opt sydo_keygen (minimal 6 files) or full LTO keygen+sign
build_opt_bin() {
    tag="$1"
    cc_bin="$2"
    cxx_bin="$3"
    cxx_extra="$4"
    setdir="$5"
    ptype="$6"
    driver="$7"
    extra_flags="$8"
    need_sign="$9"
    od="$OPT_ROOT/$setdir"
    objdir="$tmp/obj_$tag"
    mkdir -p "$objdir"
    inc="-I$od -I$od/src -I$od/lib -I$od/lib/blake2/sse -DSYDO_API_PARAM_TYPE=$ptype"
    if [ "$need_sign" = "1" ]; then
        c_srcs="src/randomness.c lib/auxfunc.c lib/drng.c lib/blake2/sse/blake2b.c lib/blake2/sse/blake2xb.c"
        cpp_srcs="src/avx2/aes_impl.cpp src/keygen.cpp src/polynomials_constants.cpp src/profile.cpp src/sd_owf_proof.cpp src/sign.cpp src/small_vole.cpp src/sydo.cpp src/sydo_c_api.cpp src/vector_com.cpp src/verify.cpp src/vole_commit.cpp"
    else
        c_srcs="lib/auxfunc.c lib/blake2/sse/blake2b.c lib/blake2/sse/blake2xb.c"
        cpp_srcs="src/avx2/aes_impl.cpp src/keygen.cpp"
    fi
    objs=""
    : > "$tmp/cmds_$tag"
    for f in $c_srcs; do
        o="$objdir/$(printf '%s' "$f" | tr '/' '_').o"
        printf '%s -O3 -g -DNDEBUG -std=c23 %s -w %s -c %s/%s -o %s\n' \
            "$cc_bin" "$extra_flags" "$inc" "$od" "$f" "$o" >> "$tmp/cmds_$tag"
        objs="$objs $o"
    done
    for f in $cpp_srcs; do
        o="$objdir/$(printf '%s' "$f" | tr '/' '_').o"
        printf '%s %s -O3 -g -DNDEBUG -std=c++23 %s -w %s -c %s/%s -o %s\n' \
            "$cxx_bin" "$cxx_extra" "$extra_flags" "$inc" "$od" "$f" "$o" >> "$tmp/cmds_$tag"
        objs="$objs $o"
    done
    case "$driver" in
        *.cpp)
            printf '%s %s -O3 -g -DNDEBUG -std=c++23 %s -w %s -c %s -o %s/driver.o\n' \
                "$cxx_bin" "$cxx_extra" "$extra_flags" "$inc" "$driver" "$objdir" >> "$tmp/cmds_$tag"
            ;;
        *)
            printf '%s -O3 -g -DNDEBUG -std=c23 %s -w %s -c %s -o %s/driver.o\n' \
                "$cc_bin" "$extra_flags" "$inc" "$driver" "$objdir" >> "$tmp/cmds_$tag"
            ;;
    esac
    xargs -d '\n' -n1 -P"$JOBS" sh -c < "$tmp/cmds_$tag" >"$tmp/build_$tag.log" 2>&1 \
        || { cat "$tmp/build_$tag.log"; bad "build $tag failed"; }
    "$cxx_bin" $cxx_extra -O3 -g $extra_flags -o "$tmp/bin_$tag" "$objdir/driver.o" $objs >>"$tmp/build_$tag.log" 2>&1 \
        || { cat "$tmp/build_$tag.log"; bad "link $tag failed"; }
}

# 2. Shipped -O3 -march=native -mtune=native -flto objdump + Valgrind builds (in parallel)
VG_ISA="-mavx2 -maes -mpclmul -msse4.1 -mno-avx512f -mno-vaes"
OD160="$OPT_ROOT/sydo_160f"
INC160="-I$OD160 -I$OD160/src -I$OD160/lib -I$OD160/lib/blake2/sse"

build_ref_bin() {
    tag="$1"
    opt="$2"
    rd="$REF_ROOT/sydo_160f"
    objdir="$tmp/obj_$tag"
    mkdir -p "$objdir"
    rflags="$opt -g -DNDEBUG -std=c11 -w -I$rd -I$rd/src -I$rd/lib -I$rd/lib/blake2/ref -DHAVE_SYS_RANDOM_H -DHAVE_GETRANDOM -DSYDO_REF_NGCC"
    rsrcs="src/aes.c src/bavc.c src/compat.c src/fields.c src/randomness.c src/sydo.c src/field.c src/hash.c src/macs.c src/primitives.c src/quicksilver.c src/rsd.c src/vole_check.c src/universal_hashing.c src/utils.c src/vole.c lib/auxfunc.c lib/drng.c lib/blake2/ref/blake2b-ref.c"
    objs=""
    : > "$tmp/cmds_$tag"
    for f in $rsrcs; do
        o="$objdir/$(printf '%s' "$f" | tr '/' '_').o"
        printf '%s %s -c %s/%s -o %s\n' "$CC" "$rflags" "$rd" "$f" "$o" >> "$tmp/cmds_$tag"
        objs="$objs $o"
    done
    printf '%s %s -c %s -o %s/driver.o\n' "$CC" "$rflags" "$tmp/ref_kg_taint.c" "$objdir" >> "$tmp/cmds_$tag"
    xargs -d '\n' -n1 -P"$JOBS" sh -c < "$tmp/cmds_$tag" >"$tmp/build_$tag.log" 2>&1 \
        || { cat "$tmp/build_$tag.log"; return 1; }
    "$CC" "$opt" -g -o "$tmp/bin_$tag" "$objdir/driver.o" $objs >>"$tmp/build_$tag.log" 2>&1 \
        || { cat "$tmp/build_$tag.log"; return 1; }
}

( build_opt_bin lto_gcc "$CC" "$CXX" "" sydo_160f sydo_160_f "$tmp/opt_lto_stub.c" "-march=native -mtune=native -flto" 1 && objdump -d -l "$tmp/bin_lto_gcc" > "$tmp/dis_gcc.txt" 2>/dev/null; printf '%s\n' "$?" > "$tmp/brc_lto_gcc" ) &
if [ -n "$CLANG_CXX" ]; then
    ( build_opt_bin lto_clang "$CLANG_CC" "$CLANG_CXX" "$CLANG_CXX_EXTRA" sydo_160f sydo_160_f "$tmp/opt_lto_stub.c" "-march=native -mtune=native -flto" 1 && objdump -d -l "$tmp/bin_lto_clang" > "$tmp/dis_clang.txt" 2>/dev/null; printf '%s\n' "$?" > "$tmp/brc_lto_clang" ) &
fi
( "$CXX" -O3 -g -DNDEBUG -std=c++23 $VG_ISA -w $INC160 "$tmp/opt_iso.cpp" -o "$tmp/iso_gcc"; printf '%s\n' "$?" > "$tmp/brc_iso_gcc" ) &
if [ -n "$CLANG_CXX" ]; then
    ( "$CLANG_CXX" $CLANG_CXX_EXTRA -O3 -g -DNDEBUG -std=c++23 $VG_ISA -w $INC160 "$tmp/opt_iso.cpp" -o "$tmp/iso_clang"; printf '%s\n' "$?" > "$tmp/brc_iso_clang" ) &
fi
( build_opt_bin vg_gcc_160f "$CC" "$CXX" "" sydo_160f sydo_160_f "$tmp/opt_kg_taint.cpp" "$VG_ISA" 0; printf '%s\n' "$?" > "$tmp/brc_vg_gcc_160f" ) &
( build_opt_bin vg_gcc_512f "$CC" "$CXX" "" sydo_512f sydo_512_f "$tmp/opt_kg_taint.cpp" "$VG_ISA" 0; printf '%s\n' "$?" > "$tmp/brc_vg_gcc_512f" ) &
if [ -n "$CLANG_CXX" ]; then
    ( build_opt_bin vg_clang_160f "$CLANG_CC" "$CLANG_CXX" "$CLANG_CXX_EXTRA" sydo_160f sydo_160_f "$tmp/opt_kg_taint.cpp" "$VG_ISA" 0; printf '%s\n' "$?" > "$tmp/brc_vg_clang_160f" ) &
fi
( build_ref_bin ref_o2 -O2; printf '%s\n' "$?" > "$tmp/brc_ref_o2" ) &
( build_ref_bin ref_o3 -O3; printf '%s\n' "$?" > "$tmp/brc_ref_o3" ) &
wait

for b in lto_gcc iso_gcc vg_gcc_160f vg_gcc_512f ref_o2 ref_o3 ${CLANG_CXX:+lto_clang iso_clang vg_clang_160f}; do
    [ "$(cat "$tmp/brc_$b" 2>/dev/null)" = "0" ] || bad "build $b failed"
done

python3 -B - "$tmp/dis_gcc.txt" "${CLANG_CXX:+$tmp/dis_clang.txt}" <<'PY' || bad "objdump branch audit failed"
import pathlib, re, sys

def analyze(path, label, require_clang_86=False):
    text = pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
    cur_func = ""
    cur_file = ""
    cur_line = 0
    kg_jcc = {}
    sign_701_716 = 0
    insn_re = re.compile(r"^\s*[0-9a-f]+:\s+[0-9a-f ]+\t(.*)$")
    jcc_re = re.compile(r"^(?:ja|jae|jb|jbe|je|jne|jg|jge|jl|jle|jz|jnz|jc|jnc)\b")
    func_re = re.compile(r"^[0-9a-f]+ <([^>]+)>:")
    loc_re = re.compile(r"^(.*/keys\.inc):(\d+)")

    for line in text.splitlines():
        m = func_re.match(line)
        if m:
            cur_func = m.group(1)
            cur_file = ""
            cur_line = 0
            continue
        ml = loc_re.match(line)
        if ml:
            cur_file = "keys.inc"
            cur_line = int(ml.group(2))
            continue
        if line.startswith("/") and ":" in line:
            cur_file = ""
            cur_line = 0
            continue
        im = insn_re.match(line)
        if cur_file == "keys.inc" and im:
            mnemonic = im.group(1).strip()
            if 701 <= cur_line <= 724:
                sign_701_716 += 1
            if any(k in cur_func for k in ("sydo_keygen", "sydo_sample_x_positions_from_seed", "write_elementary_encoding_bits", "write_hamming_ball_bits", "write_full_subset_bits", "compute_witness_from_x_positions")) and jcc_re.match(mnemonic):
                kg_jcc[cur_line] = kg_jcc.get(cur_line, 0) + 1

    assert sign_701_716 == 0, f"{label}: expected 0 instructions at keys.inc:701-724 in sydo_sign, got {sign_701_716}"
    assert kg_jcc.get(195, 0) > 0 or kg_jcc.get(186, 0) > 0, f"{label}: missing combinadic branch at keys.inc:186/195: {kg_jcc}"
    assert kg_jcc.get(211, 0) > 0, f"{label}: missing ball-weight branch at keys.inc:211: {kg_jcc}"
    assert kg_jcc.get(331, 0) > 0, f"{label}: missing rejection branch at keys.inc:331: {kg_jcc}"
    if require_clang_86:
        assert kg_jcc.get(86, 0) > 0, f"{label}: expected set_bit_lsb_first branch at keys.inc:86: {kg_jcc}"
    lines_str = ",".join(f":{k}({v})" for k, v in sorted(kg_jcc.items()) if k in (86, 186, 195, 211, 331))
    print(f"objdump ({label} -O3 -flto): sydo_sign keys.inc:701-724=0 insns; sydo_keygen jcc at {lines_str}")

analyze(sys.argv[1], "GCC")
if len(sys.argv) > 2 and sys.argv[2]:
    analyze(sys.argv[2], "Clang", require_clang_86=True)
PY

# 3. Run Valgrind Memcheck taint jobs in parallel
run_vg() {
    name="$1"
    shift
    ( valgrind --tool=memcheck --leak-check=no --error-limit=no --log-file="$tmp/vg_$name.log" "$@" >/dev/null 2>&1; printf '%s\n' "$?" > "$tmp/rc_$name" ) &
}

run_vg iso_gcc_clean    "$tmp/iso_gcc" clean
run_vg iso_gcc_signcw   "$tmp/iso_gcc" sign_cw
run_vg iso_gcc_taint    "$tmp/iso_gcc" taint_xpos
run_vg opt_gcc_160_cln  "$tmp/bin_vg_gcc_160f" clean
run_vg opt_gcc_160_tnt  "$tmp/bin_vg_gcc_160f" taint
run_vg opt_gcc_512_cln  "$tmp/bin_vg_gcc_512f" clean
run_vg opt_gcc_512_tnt  "$tmp/bin_vg_gcc_512f" taint
run_vg ref_o2_cln       "$tmp/bin_ref_o2" sydo_160f clean
run_vg ref_o2_tnt       "$tmp/bin_ref_o2" sydo_160f taint
run_vg ref_o3_cln       "$tmp/bin_ref_o3" sydo_160f clean
run_vg ref_o3_tnt       "$tmp/bin_ref_o3" sydo_160f taint

if [ -n "$CLANG_CXX" ]; then
    run_vg iso_clg_clean   "$tmp/iso_clang" clean
    run_vg iso_clg_signcw  "$tmp/iso_clang" sign_cw
    run_vg iso_clg_taint   "$tmp/iso_clang" taint_xpos
    run_vg opt_clg_160_cln "$tmp/bin_vg_clang_160f" clean
    run_vg opt_clg_160_tnt "$tmp/bin_vg_clang_160f" taint
fi

wait

# Parse and assert all Valgrind results
python3 -B - "$tmp" "${CLANG_CXX:+1}" <<'PY' || bad "Valgrind taint assertions failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])
has_clang = len(sys.argv) > 2 and sys.argv[2] == "1"

def parse(name):
    rc = int((tmp / f"rc_{name}").read_text().strip())
    assert rc == 0, f"{name} exited with rc={rc}"
    text = (tmp / f"vg_{name}.log").read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+([0-9,]+)\s+errors\s+from\s+([0-9,]+)\s+contexts", text)
    assert m, f"{name}: missing ERROR SUMMARY"
    errs = int(m.group(1).replace(",", ""))
    ctxs = int(m.group(2).replace(",", ""))
    keys_lines = sorted({int(x) for x in re.findall(r"keys\.inc:(\d+)", text)})
    sydo_lines = sorted({int(x) for x in re.findall(r"sydo\.c:(\d+)", text)})
    return errs, ctxs, keys_lines, sydo_lines

# Isolated Opt compute_witness (signing-time dead path) vs compute_witness_from_x_positions (keygen live path)
e_cln, _, _, _ = parse("iso_gcc_clean")
e_scw, _, _, _ = parse("iso_gcc_signcw")
e_tnt, c_tnt, kl_tnt, _ = parse("iso_gcc_taint")
assert e_cln == 0 and e_scw == 0, f"GCC isolated controls failed: clean={e_cln} sign_cw={e_scw}"
assert e_tnt > 0 and 195 in kl_tnt and 211 in kl_tnt, f"GCC isolated combinadic missing: {e_tnt} {kl_tnt}"
print(f"valgrind isolated Opt 160f (GCC -O3): clean={e_cln}, sign compute_witness(tainted)={e_scw}, keygen compute_witness_from_x_positions(tainted)={e_tnt} ({c_tnt} ctx, keys.inc:{kl_tnt})")

if has_clang:
    ec_cln, _, _, _ = parse("iso_clg_clean")
    ec_scw, _, _, _ = parse("iso_clg_signcw")
    ec_tnt, cc_tnt, klc_tnt, _ = parse("iso_clg_taint")
    assert ec_cln == 0 and ec_scw == 0, f"Clang isolated controls failed: clean={ec_cln} sign_cw={ec_scw}"
    assert ec_tnt > 0 and 195 in klc_tnt and 211 in klc_tnt, f"Clang isolated combinadic missing: {ec_tnt} {klc_tnt}"
    print(f"valgrind isolated Opt 160f (Clang -O3): clean={ec_cln}, sign compute_witness(tainted)={ec_scw}, keygen compute_witness_from_x_positions(tainted)={ec_tnt} ({cc_tnt} ctx, keys.inc:{klc_tnt})")

# End-to-end Opt sydo_keygen (160f & 512f)
for tag, label in (("opt_gcc_160", "Opt 160f GCC -O3"), ("opt_gcc_512", "Opt 512f GCC -O3")):
    ec, _, _, _ = parse(f"{tag}_cln")
    et, ct, kl, _ = parse(f"{tag}_tnt")
    assert ec == 0, f"{label} clean={ec}"
    assert et > 0 and (195 in kl or 211 in kl) and 331 in kl, f"{label} tainted={et} keys.inc={kl}"
    print(f"valgrind {label} sydo_keygen: clean={ec}, tainted_seed_sk={et} ({ct} ctx, keys.inc:{kl})")

if has_clang:
    ec, _, _, _ = parse("opt_clg_160_cln")
    et, ct, kl, _ = parse("opt_clg_160_tnt")
    assert ec == 0, f"Opt 160f Clang clean={ec}"
    assert et > 0 and 86 in kl and 331 in kl, f"Opt 160f Clang tainted={et} keys.inc={kl}"
    print(f"valgrind Opt 160f Clang -O3 sydo_keygen: clean={ec}, tainted_seed_sk={et} ({ct} ctx, keys.inc:{kl})")

# End-to-end Ref sydo_ref_keygen_from_seed (160f GCC -O2 and -O3)
ec2, _, _, _ = parse("ref_o2_cln")
et2, ct2, _, sl2 = parse("ref_o2_tnt")
assert ec2 == 0, f"Ref 160f -O2 clean={ec2}"
assert et2 > 0 and any(155 <= l <= 186 for l in sl2), f"Ref 160f -O2 missing combinadic frames: {et2} {sl2}"
print(f"valgrind Ref 160f GCC -O2 sydo_ref_keygen_from_seed: clean={ec2}, tainted_seed_sk={et2} ({ct2} ctx, sydo.c:{sl2})")

ec3, _, _, _ = parse("ref_o3_cln")
et3, ct3, _, sl3 = parse("ref_o3_tnt")
assert ec3 == 0, f"Ref 160f -O3 clean={ec3}"
assert et3 > 0 and len(sl3) > 0, f"Ref 160f -O3 tainted={et3} {sl3}"
print(f"valgrind Ref 160f GCC -O3 sydo_ref_keygen_from_seed: clean={ec3}, tainted_seed_sk={et3} ({ct3} ctx, sydo.c:{sl3})")
PY

if [ -n "$CLANG_CXX" ]; then
    printf 'CONFIRMED %s (extended #523): 12/12 trees source-audited, Opt 160f GCC/Clang -O3 -flto objdump (keys.inc:701-724=0 insns in sydo_sign; keygen jcc confirmed), and Valgrind Memcheck taint verified on isolated Opt 160f (GCC/Clang -O3), Opt 160f/512f keygen (GCC -O3; 160f Clang -O3), and Ref 160f keygen (GCC -O2/-O3); callgrind not invoked\n' "$ID"
else
    printf 'CONFIRMED %s (extended #523): 12/12 trees source-audited, Opt 160f GCC -O3 -flto objdump (keys.inc:701-724=0 insns in sydo_sign; keygen jcc confirmed), and Valgrind Memcheck taint verified on isolated Opt 160f (GCC -O3), Opt 160f/512f keygen (GCC -O3), and Ref 160f keygen (GCC -O2/-O3); callgrind not invoked\n' "$ID"
fi
