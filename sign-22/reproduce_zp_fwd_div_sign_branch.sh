#!/bin/sh
# sign-22-18 (GitHub #623): zp_fwd (src/sign.c:152-159) emits variable-latency
# hardware idiv/div instructions at shipped -O2 and -O3 under both GCC and Clang
# (plus Clang 32/64-bit fast-path branches `shr $0x20; je`) on secret signing
# operands, and src/sign.c:352 (`while (t >= p) t -= p;`) branches per NTT slot
# in C source across all 16/16 Reference and Optimized Rhyme-SM3/SHAKE trees;
# compiled coverage is four level-128 trees x two compilers x two opt levels.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="sign-22-18"

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }
skip() { printf 'SKIP %s: %s\n' "$ID" "$1"; exit 77; }

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || skip "$tool unavailable"
done
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 ||
    skip "valgrind/memcheck.h unavailable"

CLANG=""
for c in /usr/bin/clang clang; do
    if command -v "$c" >/dev/null 2>&1 && "$c" --version 2>/dev/null | grep -q 'Target: x86_64'; then
        CLANG=$c
        break
    fi
done
[ -n "$CLANG" ] || skip "host x86_64 clang unavailable"

IMPL_REAL="$ROOT/sign-22/Implementations and Test_Vectors/Implementations"
[ -d "$IMPL_REAL/Reference_Implementation/Rhyme-SM3/Rhyme-SM3-128" ] || skip "sign-22 trees missing"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign22_zp_fwd.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
ln -s "$IMPL_REAL" "$tmp/impl"
IMPL="$tmp/impl"

# 1. Source & Makefile audit across all 16 Rhyme trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || bad "source audit failed"
import hashlib, pathlib, sys

impl = pathlib.Path(sys.argv[1])
trees = sorted(impl.glob("*/*/*"))
assert len(trees) == 16, len(trees)

sm3_shas, shk_shas = set(), set()
mk_checked = 0
for t in trees:
    raw = (t / "src" / "sign.c").read_bytes()
    h = hashlib.sha256(raw).hexdigest()[:16]
    if t.parent.name == "Rhyme-SM3":
        sm3_shas.add(h)
    else:
        shk_shas.add(h)
    lines = raw.decode("utf-8", errors="replace").splitlines()
    assert "uint32_t p = zpntt_prime();" in lines[152], (t, lines[152])
    assert "int64_t v = a->coeffs[i] % (int64_t)p;" in lines[154], (t, lines[154])
    assert "if (v < 0) v += p;" in lines[155], (t, lines[155])
    assert "while (t >= p) t -= p;" in lines[351], (t, lines[351])
    assert "zp_fwd(vhat, &v);" in lines[388], (t, lines[388])

    zp = (t / "src" / "zpntt.c").read_text(encoding="utf-8", errors="replace")
    assert "uint32_t zpntt_prime(void)" in zp, t
    if (t / "Makefile").is_file():
        mk = (t / "Makefile").read_text(encoding="utf-8", errors="replace")
        assert "-flto" not in mk, (t, "unexpected -flto")
        mk_checked += 1

assert len(sm3_shas) == 1 and len(shk_shas) == 1, (sm3_shas, shk_shas)
mk_note = f"0/{mk_checked} Makefiles enable -flto" if mk_checked else "Makefiles absent in harness layout"
print(
    f"source: 16/16 trees share identical zp_fwd (sign.c:152-159) and while(t>=p) (sign.c:352) "
    f"(SM3 {next(iter(sm3_shas))}, SHAKE {next(iter(shk_shas))}; {mk_note})"
)
PY

# 2. Sixteen disassembly builds: four level-128 {SM3,SHAKE} x {Ref,Opt} trees
#    x {GCC,Clang} x {-O2,-O3}; the other twelve level trees are source-audited only
for pair in \
    "sm3_ref Reference_Implementation/Rhyme-SM3/Rhyme-SM3-128 none" \
    "sm3_opt Optimized_Implementation/Rhyme-SM3/Rhyme-SM3-128 avx2" \
    "shk_ref Reference_Implementation/Rhyme-SHAKE/Rhyme-SHAKE-128 none" \
    "shk_opt Optimized_Implementation/Rhyme-SHAKE/Rhyme-SHAKE-128 avx2"
do
    set -- $pair
    tag=$1; d="$IMPL/$2"; mode=$3
    extra=""
    [ "$mode" = "avx2" ] && extra="-mavx2"
    for opt in O2 O3; do
        gcc -$opt $extra -g -std=c99 -w -I"$d" -I"$d/include" -I"$d/src/keygen" \
            -DRHYME_NO_AES -DRHYME_MODE=128 -c "$d/src/sign.c" -o "$tmp/${tag}_gcc_${opt}.o" &
        "$CLANG" -$opt $extra -g -std=c99 -w -I"$d" -I"$d/include" -I"$d/src/keygen" \
            -DRHYME_NO_AES -DRHYME_MODE=128 -c "$d/src/sign.c" -o "$tmp/${tag}_cl_${opt}.o" &
    done
done
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp" <<'PY' || bad "disassembly matrix failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
for tag in ("sm3_ref", "sm3_opt", "shk_ref", "shk_opt"):
    parts = []
    for cc in ("gcc", "cl"):
        for opt in ("O2", "O3"):
            dis = subprocess.check_output(
                ["objdump", "-d", "-l", "--no-show-raw-insn", str(tmp / f"{tag}_{cc}_{opt}.o")],
                text=True,
            )
            divs = len(re.findall(r"\b(?:idiv|div)[lq]?\b", dis))
            # Check sign.c:352 conditional jump
            l352_jcc = 0
            cur_352 = False
            for line in dis.splitlines():
                if "sign.c:" in line:
                    cur_352 = bool(re.search(r"sign\.c:352\b", line))
                elif cur_352 and re.search(r"\bj(?:ae|b|nb|nae|ge|l|e|ne)\b", line):
                    l352_jcc += 1
            if cc == "gcc":
                assert divs >= 4 and l352_jcc >= 1, (tag, cc, opt, divs, l352_jcc)
            else:
                assert divs >= 16 and l352_jcc >= 1, (tag, cc, opt, divs, l352_jcc)
                assert re.search(r"shr\s+\$0x20,", dis), (tag, cc, opt, "missing 32/64 fast-path shift")
            parts.append(f"{cc}_{opt}=div:{divs},L352_jcc:{l352_jcc}")
    print(f"disasm({tag} sign.o): " + " ".join(parts))
PY

# 3. Dynamic Valgrind Memcheck + local constant-time patch control on Rhyme-SM3-128
REF128="$IMPL/Reference_Implementation/Rhyme-SM3/Rhyme-SM3-128"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$REF128/src/sign.c" "$tmp/sign_ct.c" <<'PY' || bad "patching sign.c failed"
import pathlib, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")

old_fwd = """static void zp_fwd(uint32_t out[N], const poly *a) {
    uint32_t p = zpntt_prime();
    for (int i = 0; i < N; i++) {
        int64_t v = a->coeffs[i] % (int64_t)p;
        if (v < 0) v += p;
        out[i] = (uint32_t)v;
    }
    zpntt_fwd(out);
}"""

# Since |a->coeffs[i]| << P = 2147473409 (kg_prime(0), 31-bit prime), compile-time constant
# ZPNTT_P_CONST = 2147473409u lowers without hardware idiv/div
new_fwd = """#define ZPNTT_P_CONST 2147473409u
static void zp_fwd(uint32_t out[N], const poly *a) {
    for (int i = 0; i < N; i++) {
        int64_t x = (int64_t)a->coeffs[i];
        /* Compile-time constant remainder lowers to fixed-latency magic multiply (0 idiv/div) */
        int64_t v = x - (x / (int64_t)ZPNTT_P_CONST) * (int64_t)ZPNTT_P_CONST;
        uint64_t neg_mask = (uint64_t)(v >> 63);
        __asm__ volatile("" : "+r"(neg_mask));
        out[i] = (uint32_t)((uint64_t)v + (neg_mask & (uint64_t)ZPNTT_P_CONST));
    }
    zpntt_fwd(out);
}"""

old_lift = """static void zp_add_lift(poly *c, uint32_t h[N]) {
    uint32_t p = zpntt_prime();
    zpntt_inv_tomont(h);
    for (int i = 0; i < N; i++) {
        int64_t v = h[i];
        if (v > p / 2) v -= p;
        c->coeffs[i] += (int32_t)v;
    }
}"""

new_lift = """static void zp_add_lift(poly *c, uint32_t h[N]) {
    zpntt_inv_tomont(h);
    for (int i = 0; i < N; i++) {
        uint64_t u = h[i];
        uint64_t gt = ((uint64_t)(ZPNTT_P_CONST / 2u) - u) >> 63;
        uint64_t m = 0ULL - gt;
        __asm__ volatile("" : "+r"(m));
        int64_t v = (int64_t)(u - (m & (uint64_t)ZPNTT_P_CONST));
        c->coeffs[i] += (int32_t)v;
    }
}"""

old_loop = "                    while (t >= p) t -= p;"
new_loop = """                    for (int _k = 0; _k < D_SOLVE - 1; _k++) {
                        uint64_t ge = 0ULL - (1ULL ^ ((t - (uint64_t)ZPNTT_P_CONST) >> 63));
                        __asm__ volatile("" : "+r"(ge));
                        t -= ge & (uint64_t)ZPNTT_P_CONST;
                    }"""

assert old_fwd in txt and old_lift in txt and old_loop in txt
txt = txt.replace(old_fwd, new_fwd, 1).replace(old_lift, new_lift, 1).replace(old_loop, new_loop, 1)
pathlib.Path(sys.argv[2]).write_text(txt, encoding="utf-8")
PY

cat > "$tmp/drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"
#include "zpntt.h"
#include "encoding.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *cmd = argv[1];
    const char *kfile = argv[2];
    const char *sfile = argc > 3 ? argv[3] : NULL;
    unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sn[CRYPTO_BYTES];
    unsigned long long pklen = sizeof(pk), sklen = sizeof(sk), snlen = sizeof(sn);
    unsigned char msg1[24] = "warmup lazy init msg1", msg2[24] = "sign-22-18 zp_fwd test";

    if (strcmp(cmd, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x15 + i);
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        if (sig_keygen(pk, &pklen, sk, &sklen) != 0) return 3;
        FILE *f = fopen(kfile, "wb");
        if (!f || fwrite(pk, 1, sizeof(pk), f) != sizeof(pk) ||
            fwrite(sk, 1, sizeof(sk), f) != sizeof(sk)) return 4;
        fclose(f);
        return 0;
    }

    FILE *kf = fopen(kfile, "rb");
    if (!kf || fread(pk, 1, sizeof(pk), kf) != sizeof(pk) ||
        fread(sk, 1, sizeof(sk), kf) != sizeof(sk)) return 5;
    fclose(kf);

    unsigned char sseed[48];
    for (int i = 0; i < 48; i++) sseed[i] = (unsigned char)(0x55 + i);
    init_random_number(&drng_algorithm, sseed, sizeof(sseed));
    /* Warm lazy zpntt_init() untainted without paying for a second full sig_sign */
    zpntt_init();

    snlen = sizeof(sn);
    if (strcmp(cmd, "taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + CRYPTO_PUBLICKEYBYTES,
                                    (size_t)sklen - CRYPTO_PUBLICKEYBYTES);
    }
    int rc = sig_sign(sk, sklen, msg2, sizeof(msg2), sn, &snlen);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(&snlen, sizeof(snlen));
    VALGRIND_MAKE_MEM_DEFINED(sn, sizeof(sn));
    int vrc = sig_verify(pk, pklen, sn, snlen, msg2, sizeof(msg2));
    if (sfile) {
        FILE *sf = fopen(sfile, "wb");
        if (!sf || fwrite(sn, 1, (size_t)snlen, sf) != (size_t)snlen) return 7;
        fclose(sf);
    }
    printf("cmd=%s rc=%d vrc=%d snlen=%llu\n", cmd, rc, vrc, snlen);
    return (rc == 0 && vrc == 0) ? 0 : 8;
}
EOF

OTHER_SRCS="src/poly.c src/ntt.c src/ntt_tables.c src/sampler.c src/encoding.c src/packing.c src/zpntt.c src/symmetric-shake.c sm3.c sm3_xof.c rhyme_xof.c src/keygen/kg_main.c src/keygen/kg_solver.c src/keygen/kg_zint.c src/keygen/kg_ntt.c src/keygen/kg_primes.c randombytes.c auxfunc.c drng.c SIG_AlgorithmInstance.c"

build_bin() {
    cc=$1; opt=$2; sign_c=$3; out=$4
    (
        cd "$REF128"
        # shellcheck disable=SC2086
        "$cc" -$opt -g -std=c99 -w -Wno-implicit-function-declaration \
            -I. -Iinclude -Isrc/keygen \
            -DRHYME_NO_AES -DRHYME_MODE=128 -DOUTPUT_BLANK_TEST_VECTORS=0 \
            '-DALGORITHM_INSTANCE="Rhyme-SM3-128"' \
            "$tmp/drv.c" "$sign_c" $OTHER_SRCS -lm -o "$out"
    )
}

gcc -O3 -std=c99 -w -I"$REF128" -I"$REF128/include" -I"$REF128/src/keygen" \
    -DRHYME_NO_AES -DRHYME_MODE=128 -c "$tmp/sign_ct.c" -o "$tmp/sign_ct_gcc.o" &
"$CLANG" -O3 -std=c99 -w -I"$REF128" -I"$REF128/include" -I"$REF128/src/keygen" \
    -DRHYME_NO_AES -DRHYME_MODE=128 -c "$tmp/sign_ct.c" -o "$tmp/sign_ct_cl.o" &
build_bin gcc O2 "$REF128/src/sign.c" "$tmp/b_gcc_O2" &
build_bin gcc O3 "$REF128/src/sign.c" "$tmp/b_gcc_O3" &
build_bin "$CLANG" O2 "$REF128/src/sign.c" "$tmp/b_cl_O2" &
build_bin "$CLANG" O3 "$REF128/src/sign.c" "$tmp/b_cl_O3" &
build_bin gcc O3 "$tmp/sign_ct.c" "$tmp/b_gcc_ct" &
build_bin "$CLANG" O3 "$tmp/sign_ct.c" "$tmp/b_cl_ct" &
wait

for o in sign_ct_gcc.o sign_ct_cl.o; do
    d_cnt=$(objdump -d --no-show-raw-insn "$tmp/$o" | grep -Ec '\b(idiv|div)[lq]?\b' || true)
    [ "$d_cnt" -eq 0 ] || bad "$o still contains $d_cnt idiv/div instructions"
done

"$tmp/b_gcc_O3" gen "$tmp/key.bin"

run_vg() {
    tag=$1; bin=$2; mode=$3; sf=${4:-}
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$bin" "$mode" "$tmp/key.bin" $sf \
        >"$tmp/out_$tag" 2>"$tmp/vg_$tag"
}

run_vg clean "$tmp/b_gcc_O3" clean "$tmp/sig_orig.bin" &
run_vg gcc_O2 "$tmp/b_gcc_O2" taint &
run_vg gcc_O3 "$tmp/b_gcc_O3" taint &
run_vg cl_O2 "$tmp/b_cl_O2" taint &
run_vg cl_O3 "$tmp/b_cl_O3" taint &
run_vg gcc_ct "$tmp/b_gcc_ct" taint "$tmp/sig_ct_gcc.bin" &
run_vg cl_ct "$tmp/b_cl_ct" taint "$tmp/sig_ct_cl.bin" &
wait

awk '/ERROR SUMMARY:/ { gsub(/,/, "", $4); exit ($4 == 0 ? 0 : 1) }' "$tmp/vg_clean" || bad "clean != 0"
cmp -s "$tmp/sig_orig.bin" "$tmp/sig_ct_gcc.bin" || bad "GCC CT patch changed signature"
cmp -s "$tmp/sig_orig.bin" "$tmp/sig_ct_cl.bin" || bad "Clang CT patch changed signature"

for tag in gcc_O2 gcc_O3 cl_O2 cl_O3; do
    grep -Fq 'rc=0 vrc=0' "$tmp/out_$tag" || bad "$tag failed"
    grep -Eq 'sign\.c:352' "$tmp/vg_$tag" || bad "$tag missing sign.c:352 Valgrind hit"
done
for tag in cl_O2 cl_O3; do
    grep -Eq 'sign\.c:15[45]' "$tmp/vg_$tag" || bad "$tag missing Clang zp_fwd fast-path branch hit"
done
for tag in gcc_ct cl_ct; do
    grep -Fq 'rc=0 vrc=0' "$tmp/out_$tag" || bad "$tag failed"
    if grep -Eq 'at 0x[0-9A-Fa-f]+: .* \(sign_ct\.c:(15[0-9]|16[0-9]|17[0-9]|18[0-9]|35[0-9]|36[0-9])\)' "$tmp/vg_$tag"; then
        bad "$tag still had top-frame Valgrind hits in patched zp_fwd/zp_add_lift/L352"
    fi
done

cl_zp_o3=$(grep -Ec 'sign\.c:15[45]' "$tmp/vg_cl_O3" || true)
echo "memcheck sig_sign Rhyme-SM3-128: clean=0 | sign.c:352 hit across gcc/clang -O2/-O3 | clang -O3 zp_fwd(sign.c:154-155) branch frames=$cl_zp_o3 | CT patch: 0 idiv/div & 0 patched-site hits (byte-identical signatures)"
echo "CONFIRMED $ID: source audit covers 16/16 Rhyme trees; zp_fwd hardware idiv/div (plus Clang fast-path branches) and sign.c:352 secret loop confirmed in 16 builds of four level-128 representatives, with Valgrind on Rhyme-SM3-128"
exit 0
