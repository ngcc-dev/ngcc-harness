#!/bin/sh
# sign-22-17 (GitHub #609): Sample_Z (src/sampler.c) performs secret-indexed
# lookups into 3,168-7,448 B exp_lut tables (50-117 aggregate 64B line-equivalents) and early-breaks
# its V[t] scan (exposing secret v = z1 - y1 and unmasking y1 on accepted
# signatures) across all 16/16 Reference and Optimized Rhyme-SM3/SHAKE trees.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="sign-22-17"

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }
skip() { printf 'SKIP %s: %s\n' "$ID" "$1"; exit 77; }

for tool in gcc nm objdump python3 valgrind; do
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

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign22_sample_z.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
ln -s "$IMPL_REAL" "$tmp/impl"
IMPL="$tmp/impl"

# 1. Source, exp_lut byte-size, and exp_neg_q62 128-bit division audit across all 16 trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || bad "source audit failed"
import hashlib, pathlib, re, sys

impl = pathlib.Path(sys.argv[1])
trees = sorted(impl.glob("*/*/*"))
assert len(trees) == 16, len(trees)

sm3_shas, shake_shas = set(), set()
exp_ymax = {
    ("Rhyme-SM3", "128"): (395, 3168, 50),
    ("Rhyme-SHAKE", "128"): (401, 3216, 51),
    ("Rhyme-SM3", "256"): (595, 4768, 75),
    ("Rhyme-SHAKE", "256"): (612, 4904, 77),
    ("Rhyme-SM3", "384"): (613, 4912, 77),
    ("Rhyme-SHAKE", "384"): (619, 4960, 78),
    ("Rhyme-SM3", "512"): (917, 7344, 115),
    ("Rhyme-SHAKE", "512"): (930, 7448, 117),
}
exp_vl = {
    ("Rhyme-SM3", "128"): (13, 14),
    ("Rhyme-SHAKE", "128"): (13, 14),
    ("Rhyme-SM3", "256"): (13, 14),
    ("Rhyme-SHAKE", "256"): (15, 14),
    ("Rhyme-SM3", "384"): (15, 14),
    ("Rhyme-SHAKE", "384"): (15, 14),
    ("Rhyme-SM3", "512"): (15, 14),
    ("Rhyme-SHAKE", "512"): (15, 14),
}

for t in trees:
    fam = t.parent.name
    lvl = t.name.rsplit("-", 1)[1]
    raw = (t / "src" / "sampler.c").read_bytes()
    h = hashlib.sha256(raw).hexdigest()[:16]
    if fam == "Rhyme-SM3":
        sm3_shas.add(h)
    else:
        shake_shas.add(h)
    txt = raw.decode("utf-8", errors="replace")
    assert "static uint64_t exp_lut[RHYME_YMAX + 1];" in txt, t
    assert "uint64_t rho_y = exp_lut[ay];" in txt, t
    assert "uint64_t rho_z = exp_lut[azc];" in txt, t
    assert "if (T < cum) {" in txt and "break;" in txt, t
    assert "unsigned __int128 t = ((unsigned __int128)num << 62) / S;" in txt, t
    assert "uint64_t m = (uint64_t)(t / LN2_Q62);" in txt, t

    pt = (t / "include" / "params_tables.h").read_text(encoding="utf-8", errors="replace")
    # Find RHYME_YMAX inside the #if RHYME_MODE == <lvl> block
    m_blk = re.search(rf"#\s*if(?:def|\s+RHYME_MODE\s*==\s*{lvl})\b(.*?)(?=#\s*(?:elif|endif))", pt, re.S)
    blk = m_blk.group(1) if m_blk else pt
    ymax = int(re.search(r"#define\s+RHYME_YMAX\s+(\d+)", blk).group(1))
    n = int(re.search(r"#define\s+RHYME_N\s+(\d+)", blk).group(1))
    vl0 = int(re.search(r"#define\s+RHYME_VLEN_0\s+(\d+)", blk).group(1))
    vl1 = int(re.search(r"#define\s+RHYME_VLEN_1\s+(\d+)", blk).group(1))
    ey, eb, ecl = exp_ymax[(fam, lvl)]
    assert n == {"128": 256, "256": 512, "384": 512, "512": 1024}[lvl], (t, n)
    assert (vl0, vl1) == exp_vl[(fam, lvl)], (t, vl0, vl1)
    assert ymax == ey and (ymax + 1) * 8 == eb and (eb + 63) // 64 == ecl, (t, ymax, ey)

assert sm3_shas == {"e341e1ff99092645"}, sm3_shas
assert shake_shas == {"3a169c0fb374d7c1"}, shake_shas
print(
    "source: 16/16 trees verified (SM3 sampler.c e341e1ff99092645 :318-369; SHAKE 3a169c0fb374d7c1 :342-393); "
    "N and RHYME_VLEN_0/1 match all eight parameter sets; exp_lut spans 3,168..7,448 B "
    "(50..117 aggregate 64-byte-line equivalents); exp_neg_q62 uses 128-bit divisions"
)
PY

# 2. Check compiled exp_lut .bss symbol size (3,168 B on SM3-128; 7,448 B on SHAKE-512) and disasm
REF_SM3_128="$IMPL/Reference_Implementation/Rhyme-SM3/Rhyme-SM3-128"
REF_SHK_512="$IMPL/Reference_Implementation/Rhyme-SHAKE/Rhyme-SHAKE-512"

gcc -O2 -std=c99 -w -I"$REF_SM3_128" -I"$REF_SM3_128/include" -DRHYME_NO_AES -DRHYME_MODE=128 \
    -c "$REF_SM3_128/src/sampler.c" -o "$tmp/samp_sm3_128.o" &
gcc -O2 -std=c99 -w -I"$REF_SHK_512" -I"$REF_SHK_512/include" -DRHYME_NO_AES -DRHYME_MODE=512 \
    -c "$REF_SHK_512/src/sampler.c" -o "$tmp/samp_shk_512.o" &
wait

sz128=$(nm -S --radix=d "$tmp/samp_sm3_128.o" | awk '/exp_lut(\.[0-9]+)?$/ {print $2 + 0; exit}')
sz512=$(nm -S --radix=d "$tmp/samp_shk_512.o" | awk '/exp_lut(\.[0-9]+)?$/ {print $2 + 0; exit}')
[ "$sz128" = "3168" ] && [ "$sz512" = "7448" ] || bad "nm exp_lut sizes mismatch: 128=$sz128 512=$sz512"
udiv_hits=$(nm "$tmp/samp_sm3_128.o" | grep -c '__udivti3' || true)
[ "$udiv_hits" -ge 1 ] || bad "expected __udivti3 in sampler.o from exp_neg_q62"
echo "nm/disasm: exp_lut .bss = ${sz128} B (Rhyme-SM3-128) .. ${sz512} B (Rhyme-SHAKE-512); __udivti3 present in sampler.o"

# 3. Dynamic Valgrind Memcheck driver (isolated Sample_Z + full sig_sign)
cat > "$tmp/drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"
#include "poly.h"
#include "sampler.h"
#include "symmetric.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *cmd = argv[1];
    const char *kfile = argc > 2 ? argv[2] : NULL;
    int do_taint = (strstr(cmd, "taint") != NULL);

    if (strncmp(cmd, "sz_", 3) == 0) {
        poly z1, v, c, y1;
        uint8_t seed[CRHBYTES];
        stream256_state rng;
        memset(&c, 0, sizeof(c));
        for (int i = 0; i < N; i++) {
            c.coeffs[i] = (i % 5 == 0) ? 1 : 0;
            y1.coeffs[i] = ((i * 17) % 121) - 60;
        }
        for (int i = 0; i < CRHBYTES; i++) seed[i] = (uint8_t)(0x33 + i);
        /* Warm lazy exp_lut initialization untainted */
        stream256_init(&rng, seed, 1);
        (void)Sample_Z(&z1, &v, &c, &y1, &rng);

        stream256_init(&rng, seed, 2);
        if (do_taint) VALGRIND_MAKE_MEM_UNDEFINED(&y1, sizeof(y1));
        int ok = Sample_Z(&z1, &v, &c, &y1, &rng);
        VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof(ok));
        VALGRIND_MAKE_MEM_DEFINED(&z1, sizeof(z1));
        VALGRIND_MAKE_MEM_DEFINED(&v, sizeof(v));
        printf("%s ok=%d z0=%d\n", cmd, ok, z1.coeffs[0]);
        return 0;
    }

    unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sn[CRYPTO_BYTES];
    unsigned long long pklen = sizeof(pk), sklen = sizeof(sk), snlen = sizeof(sn);
    unsigned char msg1[24] = "warm lazy tables msg1", msg2[24] = "sign-22-17 Sample_Z msg";

    if (strcmp(cmd, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x12 + i);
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
    for (int i = 0; i < 48; i++) sseed[i] = (unsigned char)(0x64 + i);
    init_random_number(&drng_algorithm, sseed, sizeof(sseed));
    if (sig_sign(sk, sklen, msg1, sizeof(msg1), sn, &snlen) != 0) return 6;

    snlen = sizeof(sn);
    if (do_taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + CRYPTO_PUBLICKEYBYTES,
                                    (size_t)sklen - CRYPTO_PUBLICKEYBYTES);
    }
    int rc = sig_sign(sk, sklen, msg2, sizeof(msg2), sn, &snlen);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(&snlen, sizeof(snlen));
    VALGRIND_MAKE_MEM_DEFINED(sn, sizeof(sn));
    int vrc = sig_verify(pk, pklen, sn, snlen, msg2, sizeof(msg2));
    printf("%s rc=%d vrc=%d\n", cmd, rc, vrc);
    return (rc == 0 && vrc == 0) ? 0 : 7;
}
EOF

CORE_SRCS="src/poly.c src/ntt.c src/ntt_tables.c src/sampler.c src/encoding.c src/packing.c src/sign.c src/zpntt.c src/symmetric-shake.c sm3.c sm3_xof.c rhyme_xof.c src/keygen/kg_main.c src/keygen/kg_solver.c src/keygen/kg_zint.c src/keygen/kg_ntt.c src/keygen/kg_primes.c randombytes.c auxfunc.c drng.c SIG_AlgorithmInstance.c"

build_rhyme() {
    cc=$1; opt=$2; out=$3
    (
        cd "$REF_SM3_128"
        # shellcheck disable=SC2086
        "$cc" -$opt -g -std=c99 -w -Wno-implicit-function-declaration \
            -I. -Iinclude -Isrc/keygen \
            -DRHYME_NO_AES -DRHYME_MODE=128 -DOUTPUT_BLANK_TEST_VECTORS=0 \
            '-DALGORITHM_INSTANCE="Rhyme-SM3-128"' \
            "$tmp/drv.c" $CORE_SRCS -lm -o "$out"
    )
}

build_rhyme gcc O2 "$tmp/r_gcc_O2" &
build_rhyme gcc O3 "$tmp/r_gcc_O3" &
build_rhyme "$CLANG" O2 "$tmp/r_cl_O2" &
build_rhyme "$CLANG" O3 "$tmp/r_cl_O3" &
wait

"$tmp/r_gcc_O3" gen "$tmp/key.bin"

run_vg() {
    tag=$1; bin=$2; cmd=$3; kf=${4:-}
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$bin" "$cmd" $kf \
        >"$tmp/out_$tag" 2>"$tmp/vg_$tag"
}

for cc in gcc cl; do
    for opt in O2 O3; do
        run_vg "sz_clean_${cc}_${opt}" "$tmp/r_${cc}_${opt}" sz_clean &
        run_vg "sz_taint_${cc}_${opt}" "$tmp/r_${cc}_${opt}" sz_taint &
    done
done
run_vg api_clean "$tmp/r_gcc_O3" api_clean "$tmp/key.bin" &
run_vg api_gcc_O3 "$tmp/r_gcc_O3" api_taint "$tmp/key.bin" &
run_vg api_cl_O3 "$tmp/r_cl_O3" api_taint "$tmp/key.bin" &
wait

vg_errs() {
    awk '/ERROR SUMMARY:/ { gsub(/,/, "", $4); print $4; exit }' "$1"
}

for cc in gcc cl; do
    for opt in O2 O3; do
        ec=$(vg_errs "$tmp/vg_sz_clean_${cc}_${opt}")
        et=$(vg_errs "$tmp/vg_sz_taint_${cc}_${opt}")
        [ "$ec" -eq 0 ] && [ "$et" -eq 1894 ] || bad "Sample_Z ${cc}_${opt} clean=$ec taint=$et (exp 1894)"
        grep -Fq 'Sample_Z' "$tmp/vg_sz_taint_${cc}_${opt}" || bad "Sample_Z frame missing"
        grep -Fq 'Use of uninitialised value of size 8' "$tmp/vg_sz_taint_${cc}_${opt}" ||
            bad "exp_lut table index error missing"
    done
done
echo "memcheck isolated Sample_Z Rhyme-SM3-128: clean=0 taint=1894 across gcc_-O2, gcc_-O3, clang_-O2, clang_-O3"

[ "$(vg_errs "$tmp/vg_api_clean")" -eq 0 ] || bad "api_clean != 0"
for tag in api_gcc_O3 api_cl_O3; do
    grep -Fq 'rc=0 vrc=0' "$tmp/out_$tag" || bad "$tag sig_sign/sig_verify failed"
    grep -Fq 'Sample_Z' "$tmp/vg_$tag" || bad "$tag missing Sample_Z frame"
done
echo "memcheck full sig_sign Rhyme-SM3-128: clean=0 gcc_O3=$(vg_errs "$tmp/vg_api_gcc_O3") clang_O3=$(vg_errs "$tmp/vg_api_cl_O3") (both hit Sample_Z, rc=0 vrc=0)"
echo "CONFIRMED $ID: source audit covers 16/16 Rhyme trees; representative compiled/Valgrind runs confirm Sample_Z secret-indexes 3,168-7,448 B exp_lut (50-117 aggregate 64-byte-line equivalents) and early-breaks V[t]"
exit 0
