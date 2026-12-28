#!/bin/sh
# kex-03-30 (CreTAKE): Embedded ZEN (Common/primitives/kem/ZEN_{128,256,512}/,
# all 12 Reference + 12 Optimized ZEN-backed CreTAKE instances) pke_dec stores
# decoded bits at secret-selected t2[idx] (128/256/512 Valgrind Memcheck hits)
# and keygen indexes qinv (Ref ntt.c scalar; Opt poly.c AVX2 vpgatherdd), with
# K2K/S2K/S2S invoking pke_keygen_derand twice per handshake and K2K/K2S/S2K
# invoking pke_dec under static keys. Source audit + objdump cover all 6 trees
# (GCC + optional x86_64 Clang); Valgrind Memcheck covers Ref (+ AVX2 Opt when
# host CPU supports AVX2) under GCC (+ optional x86_64 Clang for unit PKE).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kex-03-30"
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $ID: objdump unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
command -v valgrind >/dev/null 2>&1 || { echo "SKIP $ID: valgrind unavailable"; exit 77; }
printf '#include <valgrind/memcheck.h>\n' | gcc -E - >/dev/null 2>&1 || {
    echo "SKIP $ID: valgrind/memcheck.h unavailable"; exit 77;
}

HAVE_AVX2=0
if [ -r /proc/cpuinfo ] && grep -qiw avx2 /proc/cpuinfo; then
    HAVE_AVX2=1
fi

CLANG_BIN=""
for c in "${CLANG:-}" /usr/bin/clang clang-21 /usr/bin/clang-21 clang-22 clang; do
    if [ -n "$c" ] && command -v "$c" >/dev/null 2>&1; then
        if "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
            CLANG_BIN="$c"
            break
        fi
    fi
done

IMPL="$ROOT/kex-03/Implementations"
REF="$IMPL/Reference_Implementation"
OPT="$IMPL/Optimized_Implementation"
[ -d "$REF/Common/primitives/kem/ZEN_128" ] || { echo "SKIP $ID: embedded ZEN_128 not found"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kex03_zen_pke_qinv.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. Static source audit across all 24 ZEN-backed CreTAKE instances & all 6 embedded ZEN trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$ROOT" <<'PY' || bad "source audit failed"
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
impl = root / "kex-03" / "Implementations"

for tree in ("Reference_Implementation", "Optimized_Implementation"):
    zen_insts = sorted(
        p.parent for p in (impl / tree).glob("CreTAKE*/CreTAKE-*/primitive_interfaces.h")
        if "Common/primitives/kem/ZEN_" in p.read_text(encoding="utf-8", errors="replace")
    )
    assert len(zen_insts) == 12, f"{tree}: expected 12 ZEN instances, got {len(zen_insts)}"
    for inst in zen_insts:
        kc = (inst / "KEX_AlgorithmInstance.c").read_text(encoding="utf-8", errors="replace")
        if "-K2K-" in inst.name:
            assert len(re.findall(r"\btwokem_keygen2_withseed\s*\(", kc)) == 2, inst.name
            tw = (inst / "twokem.c").read_text(encoding="utf-8", errors="replace")
            assert "pke_keygen_derand(" in tw and "pke_dec(" in tw, inst.name
            assert "kem_dec(" in kc, inst.name
        elif "-S2K-" in inst.name:
            assert len(re.findall(r"\bpke_keygen_derand\s*\(", kc)) == 2, inst.name
            assert "kem_dec(" in kc and "pke_dec(" in kc, inst.name
        elif "-S2S-" in inst.name:
            assert len(re.findall(r"\bpke_keygen_derand\s*\(", kc)) == 2, inst.name
            assert "pke_dec(" in kc, inst.name
        elif "-K2S-" in inst.name:
            assert "pke_keygen(" in kc and "kem_dec(" in kc and "pke_dec(" in kc, inst.name

# Verify all 6 embedded ZEN trees
ref_pke_lines = {128: (185, 186), 256: (185, 186), 512: (184, 185)}
ref_qinv_lines = {128: (341, "qinv[det]"), 256: (441, "qinv[e]"), 512: (440, "qinv[e]")}
opt_gather_lines = {128: [165, 169], 256: [834, 837, 1029, 1032], 512: [522, 525]}

for lvl in (128, 256, 512):
    rp = (impl / f"Reference_Implementation/Common/primitives/kem/ZEN_{lvl}/pke.c").read_text().splitlines()
    l1, l2 = ref_pke_lines[lvl]
    assert "idx = (i & (-mask))" in rp[l1 - 1] and "t2[idx] = t1[i] & 1;" in rp[l2 - 1], ("ref pke", lvl)

    rn = (impl / f"Reference_Implementation/Common/primitives/kem/ZEN_{lvl}/ntt.c").read_text().splitlines()
    ql, qtok = ref_qinv_lines[lvl]
    assert qtok in rn[ql - 1], ("ref ntt", lvl, rn[ql - 1])

    op = (impl / f"Optimized_Implementation/Common/primitives/kem/ZEN_{lvl}/pke.c").read_text().splitlines()
    assert "idx = (i & (-mask))" in op[248] and "t2[idx] = t1[i] & 1;" in op[249], ("opt pke", lvl)

    opoly = (impl / f"Optimized_Implementation/Common/primitives/kem/ZEN_{lvl}/poly.c").read_text().splitlines()
    for gl in opt_gather_lines[lvl]:
        assert "_mm256_i32gather_epi32(qinv" in opoly[gl - 1], ("opt poly", lvl, gl, opoly[gl - 1])

# Optional parity check against standalone kem-41 if present
kem41_note = ""
if (root / "kem-41/Implementations/Reference_Implementation/ZEN_128/pke.c").is_file():
    for lvl in (128, 256, 512):
        kr = (root / f"kem-41/Implementations/Reference_Implementation/ZEN_{lvl}/pke.c").read_text()
        er = (impl / f"Reference_Implementation/Common/primitives/kem/ZEN_{lvl}/pke.c").read_text()
        assert kr == er, ("ref parity", lvl)
        ko = (root / f"kem-41/Implementations/Optimized_Implementation/x86AVX2/ZEN_{lvl}/pke.c").read_bytes()
        eo = (impl / f"Optimized_Implementation/Common/primitives/kem/ZEN_{lvl}/pke.c").read_bytes()
        assert ko == eo, ("opt parity", lvl)
    kem41_note = "; code-identical to standalone kem-41"

print(
    "source: 12/12 Reference + 12/12 Optimized ZEN-backed CreTAKE instances link the 6 embedded "
    "ZEN_{128,256,512} trees (pke_dec t2[idx], Ref ntt.c qinv[], Opt poly.c _mm256_i32gather_epi32); "
    f"K2K/S2K/S2S call pke_keygen_derand twice per handshake{kem41_note}"
)
PY

# 2. Compile Opt poly.o for disassembly, plus unit PKE harnesses (all 6 trees, GCC + Clang)
#    and full public-API CreTAKE-K2K-ZEN128 harnesses (Ref + Opt, GCC)
for lvl in 128 256 512; do
    OD="$OPT/Common/primitives/kem/ZEN_${lvl}"
    gcc -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -w -I"$OD" -c "$OD/poly.c" -o "$tmp/opt_poly_${lvl}_gcc.o" &
    if [ -n "$CLANG_BIN" ]; then
        "$CLANG_BIN" -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -w -I"$OD" -c "$OD/poly.c" -o "$tmp/opt_poly_${lvl}_clang.o" &
    fi
done

# 3. Unit Valgrind Memcheck harness for all 6 embedded ZEN trees (pke_dec + pke_keygen_derand, GCC + Clang)
cat > "$tmp/zen_unit.c" <<'EOF'
#define _POSIX_C_SOURCE 200112L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "pke.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static unsigned char *alloc32(size_t n) {
    void *p = NULL;
    size_t sz = (n + 95u) & ~(size_t)31u;
    if (posix_memalign(&p, 32, sz) != 0) exit(99);
    memset(p, 0, sz);
    return (unsigned char *)p;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "dec_clean";
    unsigned char *seed = alloc32(SEED_LEN_BYTES);
    unsigned char *eseed = alloc32(SEED_LEN_BYTES);
    unsigned char *pk = alloc32(ZEN_INDCPA_PUBLICKEY_LEN_BYTES + 64);
    unsigned char *sk = alloc32(ZEN_INDCPA_SECREKEY_LEN_BYTES + 64);
    unsigned char *ct = alloc32(ZEN_INDCPA_CIPHERTEXT_LEN_BYTES + 64);
    unsigned char *m  = alloc32(ZEN_INDCPA_MSG_LEN_BYTES + 64);
    unsigned char *m2 = alloc32(ZEN_INDCPA_MSG_LEN_BYTES + 64);

    for (size_t i = 0; i < SEED_LEN_BYTES; i++) {
        seed[i]  = (unsigned char)(0x11u + i);
        eseed[i] = (unsigned char)(0x61u + i);
    }
    for (size_t i = 0; i < ZEN_INDCPA_MSG_LEN_BYTES; i++) {
        m[i] = (unsigned char)(0xA0u + i);
    }

    if (strcmp(mode, "kg_clean") == 0 || strcmp(mode, "kg_taint") == 0) {
        if (strcmp(mode, "kg_taint") == 0) {
            VALGRIND_MAKE_MEM_UNDEFINED(seed, SEED_LEN_BYTES);
        }
        pke_keygen_derand(pk, sk, seed);
        VALGRIND_MAKE_MEM_DEFINED(pk, ZEN_INDCPA_PUBLICKEY_LEN_BYTES);
        VALGRIND_MAKE_MEM_DEFINED(sk, ZEN_INDCPA_SECREKEY_LEN_BYTES);
        printf("mode=%s pk0=%02x sk0=%02x\n", mode, pk[0], sk[0]);
    } else if (strcmp(mode, "dec_clean") == 0 || strcmp(mode, "dec_taint") == 0) {
        pke_keygen_derand(pk, sk, seed);
        pke_enc(pk, m, eseed, ct);
        if (strcmp(mode, "dec_taint") == 0) {
            VALGRIND_MAKE_MEM_UNDEFINED(sk, ZEN_INDCPA_SECREKEY_LEN_BYTES);
        }
        pke_dec(sk, ct, m2);
        VALGRIND_MAKE_MEM_DEFINED(m2, ZEN_INDCPA_MSG_LEN_BYTES);
        int match = (memcmp(m, m2, ZEN_INDCPA_MSG_LEN_BYTES) == 0);
        printf("mode=%s MATCH=%d\n", mode, match);
        if (!match) return 4;
    } else {
        return 2;
    }

    free(seed); free(eseed); free(pk); free(sk); free(ct); free(m); free(m2);
    return 0;
}
EOF

build_zen_unit() {
    tree_tag="$1"; dir="$2"; lvl="$3"; cc_bin="$4"; ctag="$5"
    if [ "$tree_tag" = "ref" ]; then
        "$cc_bin" -std=c99 -O2 -g -w -I"$dir" \
            "$tmp/zen_unit.c" "$dir/auxfunc.c" "$dir/drng.c" "$dir/sample.c" \
            "$dir/ntt.c" "$dir/poly.c" "$dir/symmetric.c" "$dir/pke.c" \
            -o "$tmp/unit_ref_${lvl}_${ctag}"
    else
        "$cc_bin" -O3 -g -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -w -I"$dir" \
            "$tmp/zen_unit.c" "$dir/auxfunc.c" "$dir/drng.c" "$dir/sample.c" \
            "$dir/ntt.S" "$dir/poly.c" "$dir/symmetric.c" "$dir/pke.c" \
            -o "$tmp/unit_opt_${lvl}_${ctag}"
    fi
}

for lvl in 128 256 512; do
    build_zen_unit ref "$REF/Common/primitives/kem/ZEN_${lvl}" "$lvl" gcc gcc &
    if [ -n "$CLANG_BIN" ]; then
        build_zen_unit ref "$REF/Common/primitives/kem/ZEN_${lvl}" "$lvl" "$CLANG_BIN" clang &
    fi
    if [ "$HAVE_AVX2" -eq 1 ]; then
        build_zen_unit opt "$OPT/Common/primitives/kem/ZEN_${lvl}" "$lvl" gcc gcc &
        if [ -n "$CLANG_BIN" ]; then
            build_zen_unit opt "$OPT/Common/primitives/kem/ZEN_${lvl}" "$lvl" "$CLANG_BIN" clang &
        fi
    fi
done

# 4. Full public-API CreTAKE-K2K-ZEN128 driver (Ref + Opt, GCC):
#    - ctrl: untainted full handshake (eq=1, 0 Valgrind errors, 2 pke_keygen_derand calls)
#    - pass2_skb: taint static responder skb in unauthenticated kex_generate_pass2_msg_b -> 128 hits in pke_dec
#    - pass1_ska: taint static initiator ska in kex_generate_pass1_msg_a -> qinv / vpgatherdd hits
cat > "$tmp/k2k_drv.c" <<'EOF'
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
static int g_kg_armed = 0;
static int g_kg_calls = 0;

extern void __real_pke_keygen_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
void __wrap_pke_keygen_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed) {
    if (g_kg_armed) g_kg_calls++;
    __real_pke_keygen_derand(pk, sk, seed);
}

static unsigned char *alloc32(size_t n) {
    void *p = NULL;
    size_t sz = (n + 95u) & ~(size_t)31u;
    if (posix_memalign(&p, 32, sz) != 0) exit(99);
    memset(p, 0, sz);
    return (unsigned char *)p;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "ctrl";
    unsigned char seed[64];
    memset(seed, 0x2A, sizeof(seed));
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned long long PKA = kex_get_pk_len_bytes_initiator();
    unsigned long long SKA = kex_get_sk_len_bytes_initiator();
    unsigned long long PKB = kex_get_pk_len_bytes_responder();
    unsigned long long SKB = kex_get_sk_len_bytes_responder();
    unsigned long long STA = kex_get_sta_len_bytes();
    unsigned long long STB = kex_get_stb_len_bytes();
    unsigned long long TOT = kex_get_total_msg_len_bytes();
    unsigned long long SS  = kex_get_ss_len_bytes();

    unsigned char *pka = alloc32((size_t)(PKA + 64)), *ska = alloc32((size_t)(SKA + 64));
    unsigned char *pkb = alloc32((size_t)(PKB + 64)), *skb = alloc32((size_t)(SKB + 64));
    unsigned char *sta = alloc32((size_t)(STA + 64)), *stb = alloc32((size_t)(STB + 64));
    unsigned char *m1  = alloc32((size_t)(TOT + 64)), *m2  = alloc32((size_t)(TOT + 64));
    unsigned char *ssa = alloc32((size_t)(SS  + 64)), *ssb = alloc32((size_t)(SS  + 64));
    unsigned long long l_pka = 0, l_ska = 0, l_pkb = 0, l_skb = 0;
    unsigned long long l_sta = 0, l_stb = 0, l_m1 = 0, l_m2 = 0, l_ssa = 0, l_ssb = 0;

    if (kex_init_a(pka, &l_pka, ska, &l_ska, sta, &l_sta) != 0) return 2;
    if (kex_init_b(pkb, &l_pkb, skb, &l_skb, stb, &l_stb) != 0) return 3;

    g_kg_armed = 1;
    if (strcmp(mode, "pass1_ska") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(ska, (size_t)l_ska);
        if (kex_generate_pass1_msg_a(ska, l_ska, pkb, l_pkb, sta, &l_sta, m1, &l_m1) != 0) return 4;
        VALGRIND_MAKE_MEM_DEFINED(m1, (size_t)l_m1);
        printf("mode=pass1_ska kg_calls=%d m1_len=%llu\n", g_kg_calls, l_m1);
        return 0;
    }

    if (kex_generate_pass1_msg_a(ska, l_ska, pkb, l_pkb, sta, &l_sta, m1, &l_m1) != 0) return 4;

    if (strcmp(mode, "pass2_skb") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(skb, (size_t)l_skb);
        if (kex_generate_pass2_msg_b(skb, l_skb, pka, l_pka, m1, l_m1, stb, &l_stb, m2, &l_m2) != 1) return 5;
        VALGRIND_MAKE_MEM_DEFINED(m2, (size_t)l_m2);
        VALGRIND_MAKE_MEM_DEFINED(stb, (size_t)l_stb);
        printf("mode=pass2_skb m2_len=%llu\n", l_m2);
        return 0;
    }

    if (kex_generate_pass2_msg_b(skb, l_skb, pka, l_pka, m1, l_m1, stb, &l_stb, m2, &l_m2) != 1) return 5;
    if (kex_derive_ss_a(ska, l_ska, pkb, l_pkb, m2, l_m2, sta, l_sta, ssa, &l_ssa) != 0) return 6;
    if (kex_derive_ss_b(skb, l_skb, pka, l_pka, m1, l_m1, stb, l_stb, ssb, &l_ssb) != 0) return 7;
    g_kg_armed = 0;

    int eq = (l_ssa == l_ssb && memcmp(ssa, ssb, (size_t)l_ssa) == 0);
    printf("mode=ctrl eq=%d kg_calls=%d\n", eq, g_kg_calls);
    return eq ? 0 : 8;
}
EOF

build_k2k() {
    tree_tag="$1"; kd="$2"; kem="$3"
    od="$tmp/obj_k2k_${tree_tag}"
    mkdir -p "$od"
    if [ "$tree_tag" = "ref" ]; then
        F="-std=c99 -O2 -g -w"
        for f in sample.c ntt.c poly.c symmetric.c pke.c KEM_AlgorithmInstance.c; do
            gcc $F -I"$kem" -c "$kem/$f" -o "$od/k_${f%.c}.o"
        done
    else
        F="-O3 -g -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -w"
        for f in sample.c poly.c symmetric.c pke.c KEM_AlgorithmInstance.c; do
            gcc $F -I"$kem" -c "$kem/$f" -o "$od/k_${f%.c}.o"
        done
        gcc $F -I"$kem" -x assembler-with-cpp -c "$kem/ntt.S" -o "$od/k_ntt.o"
    fi
    ar rcs "$od/libkem.a" "$od"/k_*.o
    for f in KEX_AlgorithmInstance.c twokem.c auxfunc.c drng.c secure_bzero.c; do
        gcc $F -I"$kd" -I"$kem" -c "$kd/$f" -o "$od/p_${f%.c}.o"
    done
    gcc $F -I"$kd" -I"$kem" -c "$tmp/k2k_drv.c" -o "$od/drv.o"
    gcc -g "$od"/p_*.o "$od/drv.o" "$od/libkem.a" -Wl,--wrap=pke_keygen_derand -o "$tmp/k2k_${tree_tag}"
}

build_k2k ref "$REF/CreTAKE128/CreTAKE-K2K-ZEN128" "$REF/Common/primitives/kem/ZEN_128" &
if [ "$HAVE_AVX2" -eq 1 ]; then
    build_k2k opt "$OPT/CreTAKE128/CreTAKE-K2K-ZEN128" "$OPT/Common/primitives/kem/ZEN_128" &
fi
wait

for lvl in 128 256 512; do
    [ -x "$tmp/unit_ref_${lvl}_gcc" ] || bad "failed to build unit_ref_${lvl}_gcc"
    [ -f "$tmp/opt_poly_${lvl}_gcc.o" ] || bad "failed to build opt_poly_${lvl}_gcc.o"
    if [ -n "$CLANG_BIN" ]; then
        [ -x "$tmp/unit_ref_${lvl}_clang" ] || bad "failed to build unit_ref_${lvl}_clang"
        [ -f "$tmp/opt_poly_${lvl}_clang.o" ] || bad "failed to build opt_poly_${lvl}_clang.o"
    fi
    if [ "$HAVE_AVX2" -eq 1 ]; then
        [ -x "$tmp/unit_opt_${lvl}_gcc" ] || bad "failed to build unit_opt_${lvl}_gcc"
        if [ -n "$CLANG_BIN" ]; then
            [ -x "$tmp/unit_opt_${lvl}_clang" ] || bad "failed to build unit_opt_${lvl}_clang"
        fi
    fi
done
[ -x "$tmp/k2k_ref" ] || bad "failed to build k2k_ref"
if [ "$HAVE_AVX2" -eq 1 ]; then
    [ -x "$tmp/k2k_opt" ] || bad "failed to build k2k_opt"
fi

# Disassembly verification across all 6 embedded ZEN trees (Ref base_inv qinv load, Opt poly.o vpgatherdd)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp" "$CLANG_BIN" <<'PY' || bad "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])
comps = ["gcc", "clang"] if has_clang else ["gcc"]
exp_gathers = {128: 2, 256: 4, 512: 2}

for lvl in (128, 256, 512):
    r_parts, o_parts = [], []
    for c in comps:
        rd = subprocess.check_output(
            ["objdump", "-d", "--no-show-raw-insn", str(tmp / f"unit_ref_{lvl}_{c}")], text=True
        )
        m = re.search(r"<base_inv>:\n(.*?)(?:\n\n|\Z)", rd, re.S)
        assert m, (lvl, c, "missing base_inv")
        q_refs = len(re.findall(r"<qinv>", m.group(1)))
        assert q_refs == 1, (lvl, c, q_refs)
        r_parts.append(f"{c}={q_refs}")

        od = subprocess.check_output(
            ["objdump", "-d", "--no-show-raw-insn", str(tmp / f"opt_poly_{lvl}_{c}.o")], text=True
        )
        g_cnt = len(re.findall(r"\bvpgatherdd\b", od))
        assert g_cnt == exp_gathers[lvl], (lvl, c, g_cnt, exp_gathers[lvl])
        o_parts.append(f"{c}={g_cnt}")
    print(f"disasm(ZEN_{lvl}): Ref base_inv qinv_load({' '.join(r_parts)}) | Opt poly.o vpgatherdd({' '.join(o_parts)})")
PY

# Run all Valgrind Memcheck checks in parallel
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp" "$CLANG_BIN" "$HAVE_AVX2" <<'PY' || bad "Valgrind Memcheck verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])
have_avx2 = int(sys.argv[3]) == 1

def run_vg(exe: pathlib.Path, mode: str):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-exitcode=0", "--error-limit=no", "--leak-check=no",
         str(exe), mode],
        capture_output=True, text=True
    )
    assert p.returncode == 0, (exe.name, mode, p.returncode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors\s+from\s+(\d+)\s+contexts", p.stderr)
    assert m, (exe.name, mode, p.stderr[-400:])
    return int(m.group(1)), int(m.group(2)), p.stdout.strip(), p.stderr

trees = ["ref", "opt"] if have_avx2 else ["ref"]
comps = ["gcc", "clang"] if has_clang else ["gcc"]

futs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for tr in trees:
        for lvl in (128, 256, 512):
            for c in comps:
                exe = tmp / f"unit_{tr}_{lvl}_{c}"
                for m in ("dec_clean", "dec_taint", "kg_clean", "kg_taint"):
                    futs[("u", tr, lvl, c, m)] = ex.submit(run_vg, exe, m)
    for tr in trees:
        exe = tmp / f"k2k_{tr}"
        for m in ("ctrl", "pass2_skb", "pass1_ska"):
            futs[("k2k", tr, m)] = ex.submit(run_vg, exe, m)

ref_dec_gcc = {128: "pke.c:186", 256: "pke.c:186", 512: "pke.c:185"}
ref_dec_clg = {128: "pke.c:185", 256: "pke.c:185", 512: "pke.c:184"}

for tr in trees:
    for lvl in (128, 256, 512):
        parts = []
        for c in comps:
            dc_e, _, dc_o, _ = futs[("u", tr, lvl, c, "dec_clean")].result()
            dt_e, _, dt_o, dt_vg = futs[("u", tr, lvl, c, "dec_taint")].result()
            kc_e, _, _, _ = futs[("u", tr, lvl, c, "kg_clean")].result()
            kt_e, _, _, kt_vg = futs[("u", tr, lvl, c, "kg_taint")].result()

            assert dc_e == 0 and "MATCH=1" in dc_o, (tr, lvl, c, dc_e, dc_o)
            assert dt_e == lvl and "MATCH=1" in dt_o, (tr, lvl, c, dt_e, dt_o)
            if tr == "ref":
                exp_site = ref_dec_gcc[lvl] if c == "gcc" else ref_dec_clg[lvl]
                assert exp_site in dt_vg, (tr, lvl, c, exp_site)
                assert "base_inv" in kt_vg and "ntt.c:" in kt_vg, (tr, lvl, c, "missing base_inv")
            else:
                exp_site = "pke.c:250" if c == "gcc" else "pke.c:249"
                assert exp_site in dt_vg, (tr, lvl, c, exp_site)
                assert ("poly_baseinv_ntt" in kt_vg or "_mm256_i32gather_epi32" in kt_vg), (tr, lvl, c)

            if c == "gcc":
                assert "Use of uninitialised value of size 8" in dt_vg, (tr, lvl, c)
            else:
                assert "Conditional jump or move depends on uninitialised value(s)" in dt_vg, (tr, lvl, c)

            assert kc_e == 0, (tr, lvl, c, kc_e)
            assert kt_e >= 100, (tr, lvl, c, kt_e)
            parts.append(f"{c}[dec {dc_e}/{dt_e}, kg {kc_e}/{kt_e}]")
        print(f"memcheck({tr.upper()} ZEN_{lvl}): " + " | ".join(parts))

for tr in trees:
    c_e, _, c_o, _ = futs[("k2k", tr, "ctrl")].result()
    p2_e, _, _, p2_vg = futs[("k2k", tr, "pass2_skb")].result()
    p1_e, _, _, p1_vg = futs[("k2k", tr, "pass1_ska")].result()

    assert c_e == 0 and "eq=1" in c_o and "kg_calls=2" in c_o, (tr, c_e, c_o)
    assert p2_e == 128, (tr, p2_e)
    exp_p2 = "pke.c:186" if tr == "ref" else "pke.c:250"
    assert exp_p2 in p2_vg and "kex_generate_pass2_msg_b" in p2_vg, (tr, exp_p2)
    assert p1_e >= 100 and "kex_generate_pass1_msg_a" in p1_vg, (tr, p1_e)
    if tr == "ref":
        assert "base_inv" in p1_vg, (tr, "missing base_inv in K2K pass1")
    else:
        assert ("poly_baseinv_ntt" in p1_vg or "_mm256_i32gather_epi32" in p1_vg), (tr, "missing gather in K2K pass1")

    print(
        f"memcheck(CreTAKE-K2K-ZEN128 {tr.upper()}): ctrl={c_e}({c_o}) | "
        f"pass2_skb={p2_e}({exp_p2}) | pass1_ska={p1_e}(qinv)"
    )
PY

if [ -n "$CLANG_BIN" ]; then
    COMP_STR="GCC + Clang"
else
    COMP_STR="GCC only (x86_64 clang unavailable)"
fi
if [ "$HAVE_AVX2" -eq 1 ]; then
    TREE_STR="Ref + AVX2 Opt"
else
    TREE_STR="Ref only (host lacks AVX2; Opt checked by source + objdump)"
fi
echo "CONFIRMED $ID: source-audited 12 Ref + 12 Opt CreTAKE instances and 6 embedded ZEN_{128,256,512} trees; objdump verified Ref base_inv qinv loads (1/1/1) and Opt poly.o vpgatherdd (2/4/2) [$COMP_STR]; Valgrind Memcheck [$TREE_STR; $COMP_STR unit, GCC K2K-ZEN128] confirmed pke_dec t2[idx] (128/256/512 hits), keygen qinv/vpgatherdd (>=100 errors + site), K2K-ZEN128 pass2_skb=128, pass1_ska>=100 (qinv), kg_calls=2, and clean controls=0"
exit 0
