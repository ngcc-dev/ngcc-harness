#!/bin/sh
# kem-23-10 (Mito, GitHub issue #587): reed_muller.c find_peaks (all 36/36 EN+ZH
# trees: :147,:149 branches and :162-163 secret-indexed (*transform)[pos[0..1]]
# loads) and reed_muller_decode's #ifndef MITO_1 erasure threshold branch
# (:242-244 across all 24/36 Mito-*-E-* trees) execute secret-dependent branches
# and memory accesses during kem_dec under both GCC and Clang, and admit a local
# ~25-line constant-time mask repair (0 Valgrind errors).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-23-10"

fail() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

CLANG=""
for c in /usr/bin/clang clang; do
    if command -v "$c" >/dev/null 2>&1 && "$c" --version 2>/dev/null | grep -q 'Target: x86_64'; then
        CLANG=$c
        break
    fi
done
if [ -z "$CLANG" ]; then
    echo "SKIP $ID: host x86_64 clang unavailable"
    exit 77
fi

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

EN_IMPL="$ROOT/kem-23/Implementations"
ZH_IMPL="$ROOT/kem-23/中文资料/Implementations"
[ -d "$EN_IMPL/Reference_Implementation" ] || { printf 'SKIP %s: Mito sources unavailable\n' "$ID"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem23_rm_peaks.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$EN_IMPL" "$TMP/en"
ln -s "$ROOT/api" "$TMP/api"

# 1. 36-tree source audit + ~25-line local constant-time masked patch generation
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$EN_IMPL" "$ZH_IMPL" "$TMP/rm_patched.c" <<'PYEOF' || fail "36-tree source audit failed"
import hashlib, pathlib, re, sys

en_impl = pathlib.Path(sys.argv[1])
zh_impl = pathlib.Path(sys.argv[2])
sets = (
    "Mito-1-128", "Mito-1-256", "Mito-1-512",
    "Mito-1-E-128", "Mito-1-E-256", "Mito-1-E-512",
    "Mito-2-E-128", "Mito-2-E-256", "Mito-2-E-512",
)

canon = (en_impl / "Reference_Implementation" / "Mito-1-E-256" / "reed_muller.c").read_bytes()
sha = hashlib.sha256(canon).hexdigest()[:16]
txt = canon.decode("utf-8")
assert "Constant time implementation of Reed-Muller code RM(1,7)" in txt
assert "if (absolute > pro)" in txt and "if (absolute > max)" in txt
assert "peak[0] = pos[0] | 128 * ((*transform)[pos[0]] > 0);" in txt
assert "if (d[1] - d[0] <= PARAM_ALPHA)" in txt and "pos_array[cnt++] = i;" in txt

en_all, en_e = 0, 0
for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for s in sets:
        d = en_impl / fam / s
        assert (d / "reed_muller.c").read_bytes() == canon
        ptxt = (d / "parameters.h").read_text(encoding="utf-8")
        if "-E-" in s:
            assert not re.search(r"^#define\s+MITO_1\b", ptxt, re.M)
            en_e += 1
        else:
            assert re.search(r"^#define\s+MITO_1\b", ptxt, re.M)
        en_all += 1
assert en_all == 18 and en_e == 12

if zh_impl.is_dir():
    zh_all, zh_e = 0, 0
    for fam in ("Reference_Implementation", "Optimized_Implementation"):
        for s in sets:
            d = zh_impl / fam / s
            assert (d / "reed_muller.c").read_bytes() == canon
            if "-E-" in s:
                zh_e += 1
            zh_all += 1
    assert zh_all == 18 and zh_e == 12
    print(f"source: verified byte-identical reed_muller.c (sha256={sha}..) across 36/36 EN+ZH trees (find_peaks 36/36; erasure branch 24/36 Mito-*-E-*)")
else:
    print(f"source: verified byte-identical reed_muller.c (sha256={sha}..) across 18/18 EN trees (find_peaks 18/18; erasure branch 12/18 Mito-*-E-*)")

# Local ~25-line constant-time masked replacement for find_peaks and erasure write
old_fp = """void find_peaks(int32_t* peak, rm_expanded_cdw* transform) {
    int32_t i, absolute, max = 0, pro = 0, pos[2] = { 0 };

    for (i = 0; i < 128; i++) {
        // get absolute value
        absolute = (*transform)[i];
        absolute -= 2 * ((absolute >> 31) & absolute);

        if (absolute > pro)
        {
            if (absolute > max) {
                pro = max;
                pos[1] = pos[0];
                max = absolute;
                pos[0] = i;
            }
            else {
                pro = absolute;
                pos[1] = i;
            }
        }
    }
    // set bit 7
    peak[0] = pos[0] | 128 * ((*transform)[pos[0]] > 0);
    peak[1] = pos[1] | 128 * ((*transform)[pos[1]] > 0);
}"""

new_fp = """static inline uint32_t ct_gt_i32(int32_t a, int32_t b) {
    uint32_t m = (uint32_t)(((int64_t)b - (int64_t)a) >> 63);
    __asm__ volatile("" : "+r"(m));
    return m;
}
void find_peaks(int32_t* peak, rm_expanded_cdw* transform) {
    int32_t max = 0, pro = 0;
    uint32_t p0 = 0, p1 = 0;
    uint32_t s0 = ct_gt_i32((*transform)[0], 0) & 128u, s1 = s0;
    for (uint32_t i = 0; i < 128; i++) {
        int32_t t = (*transform)[i];
        uint32_t pos_sign = ct_gt_i32(t, 0) & 128u;
        int32_t absolute = t - 2 * ((t >> 31) & t);
        uint32_t gt_pro = ct_gt_i32(absolute, pro);
        uint32_t gt_max = ct_gt_i32(absolute, max);
        uint32_t m_second = gt_pro & ~gt_max;
        pro = (int32_t)((gt_max & (uint32_t)max) | (m_second & (uint32_t)absolute) | (~gt_pro & (uint32_t)pro));
        p1 = (gt_max & p0) | (m_second & i) | (~gt_pro & p1);
        s1 = (gt_max & s0) | (m_second & pos_sign) | (~gt_pro & s1);
        max = (int32_t)((gt_max & (uint32_t)absolute) | (~gt_max & (uint32_t)max));
        p0 = (gt_max & i) | (~gt_max & p0);
        s0 = (gt_max & pos_sign) | (~gt_max & s0);
    }
    peak[0] = (int32_t)(p0 | s0);
    peak[1] = (int32_t)(p1 | s1);
}"""

old_er = """        if (d[1] - d[0] <= PARAM_ALPHA) {
            message_array[i] = peak[0];
            pos_array[cnt++] = i;
        }
        else {
            message_array[i] = peak[0];
        }"""

new_er = """        message_array[i] = (uint8_t)peak[0];
        uint32_t is_er = ~ct_gt_i32(d[1] - d[0], PARAM_ALPHA);
        for (int q = 0; q < VEC_N1_SIZE_BYTES; q++) {
            uint32_t eq = (uint32_t)(((int32_t)((uint32_t)(q ^ cnt) - 1u)) >> 31);
            __asm__ volatile("" : "+r"(eq));
            uint8_t wmask = (uint8_t)(is_er & eq);
            pos_array[q] = (uint8_t)((pos_array[q] & ~wmask) | ((uint8_t)i & wmask));
        }
        cnt += (int)(is_er & 1u);"""

assert old_fp in txt and old_er in txt
patched = txt.replace(old_fp, new_fp, 1).replace(old_er, new_er, 1)
pathlib.Path(sys.argv[3]).write_text(patched, encoding="utf-8")
PYEOF

# 2. Isolated reed_muller_decode Valgrind + ~25-line patch control + E2E kem_dec
cat > "$TMP/rm_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "parameters.h"
#include "reed_muller.h"

int main(int argc, char **argv) {
    int taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    static uint64_t msg[VEC_N1_SIZE_64 + 2];
    static uint64_t cdw[VEC_N1N2_SIZE_64 + 2];
    static uint64_t out[VEC_N1_SIZE_64 + 2];
    static uint64_t pos[VEC_N1_SIZE_64 + 2];
    memset(msg, 0, sizeof(msg));
    memset(cdw, 0, sizeof(cdw));
    memset(out, 0, sizeof(out));
    memset(pos, 0, sizeof(pos));

    uint8_t *mb = (uint8_t *)msg;
    for (int i = 0; i < VEC_N1_SIZE_BYTES; i++) mb[i] = (uint8_t)(i * 19 + 3);
    reed_muller_encode(cdw, msg);
    /* Inject light bit noise including near-tie blocks to exercise erasure threshold */
    cdw[0] ^= 0x0001000100010001ULL;
    cdw[3] ^= 0x0F0F0F0F0F0F0F0FULL;

    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(cdw, VEC_N1N2_SIZE_BYTES);
    }
    int cnt = reed_muller_decode(out, pos, cdw);
    VALGRIND_MAKE_MEM_DEFINED(&cnt, sizeof(cnt));
    VALGRIND_MAKE_MEM_DEFINED(out, sizeof(out));
    VALGRIND_MAKE_MEM_DEFINED(pos, sizeof(pos));

    uint64_t h = (uint64_t)cnt;
    uint8_t *ob = (uint8_t *)out;
    uint8_t *pb = (uint8_t *)pos;
    for (int i = 0; i < VEC_N1_SIZE_BYTES; i++) h = (h * 1315423911ULL) ^ ob[i];
    for (int i = 0; i < cnt && i < VEC_N1_SIZE_BYTES; i++) h = (h * 2654435761ULL) ^ pb[i];
    printf("HASH=%016llx cnt=%d\n", (unsigned long long)h, cnt);
    return 0;
}
EOF

cat > "$TMP/e2e_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "parameters.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx = argv[2];
    static uint8_t pk[PUBLIC_KEY_BYTES], sk[SECRET_KEY_BYTES];
    static uint8_t ct[CIPHERTEXT_BYTES], ss1[SHARED_SECRET_BYTES], ss2[SHARED_SECRET_BYTES];
    unsigned long long pkl = sizeof(pk), skl = sizeof(sk), ctl = sizeof(ct), ssl = sizeof(ss1);

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x77 + i * 5);
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 3;
        if (kem_enc(pk, pkl, ss1, &ssl, ct, &ctl) != 0) return 4;
        FILE *f = fopen(fx, "wb");
        if (!f || fwrite(sk, 1, sizeof(sk), f) != sizeof(sk) ||
            fwrite(ct, 1, sizeof(ct), f) != sizeof(ct) ||
            fwrite(ss1, 1, sizeof(ss1), f) != sizeof(ss1)) return 5;
        fclose(f);
        return 0;
    }

    FILE *f = fopen(fx, "rb");
    if (!f || fread(sk, 1, sizeof(sk), f) != sizeof(sk) ||
        fread(ct, 1, sizeof(ct), f) != sizeof(ct) ||
        fread(ss1, 1, sizeof(ss1), f) != sizeof(ss1)) return 6;
    fclose(f);

    if (strcmp(mode, "taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + PUBLIC_KEY_BYTES, SEED_BYTES);
    }
    ssl = sizeof(ss2);
    int rc = kem_dec(sk, skl, ct, ctl, ss2, &ssl);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss2, sizeof(ss2));
    return (rc == 0 && memcmp(ss1, ss2, sizeof(ss1)) == 0) ? 0 : 7;
}
EOF

pids=""
for s in Mito-1-256 Mito-1-E-256 Mito-2-E-256; do
    d="$TMP/en/Reference_Implementation/$s"
    gcc -std=gnu11 -fno-strict-aliasing -O2 -g -w -I"$d" -I"$TMP/api" "$TMP/rm_drv.c" "$d/reed_muller.c" -o "$TMP/rm_${s}_gO2" & pids="$pids $!"
    "$CLANG" -std=gnu11 -fno-strict-aliasing -O2 -g -w -I"$d" -I"$TMP/api" "$TMP/rm_drv.c" "$d/reed_muller.c" -o "$TMP/rm_${s}_cO2" & pids="$pids $!"
    gcc -std=gnu11 -fno-strict-aliasing -O2 -g -w -I"$d" -I"$TMP/api" "$TMP/rm_drv.c" "$TMP/rm_patched.c" -o "$TMP/rm_pat_${s}_gO2" & pids="$pids $!"
    "$CLANG" -std=gnu11 -fno-strict-aliasing -O3 -g -w -I"$d" -I"$TMP/api" "$TMP/rm_drv.c" "$TMP/rm_patched.c" -o "$TMP/rm_pat_${s}_cO3" & pids="$pids $!"
done

DE256="$TMP/en/Reference_Implementation/Mito-1-E-256"
gcc -std=gnu11 -O2 -g -w -D_GNU_SOURCE -I"$DE256" -I"$TMP/api" \
    "$TMP/e2e_drv.c" "$DE256/KEM_AlgorithmInstance.c" "$DE256/code.c" "$DE256/fft.c" \
    "$DE256/gf.c" "$DE256/gf2x.c" "$DE256/mito_kem.c" "$DE256/mito_pke.c" \
    "$DE256/parsing.c" "$DE256/reed_muller.c" "$DE256/reed_solomon.c" \
    "$DE256/symmetric.c" "$DE256/vector.c" "$TMP/api/auxfunc.c" "$TMP/api/drng.c" \
    -o "$TMP/e2e_e256_gO2" & pids="$pids $!"
"$CLANG" -std=gnu11 -O2 -g -w -D_GNU_SOURCE -I"$DE256" -I"$TMP/api" \
    "$TMP/e2e_drv.c" "$DE256/KEM_AlgorithmInstance.c" "$DE256/code.c" "$DE256/fft.c" \
    "$DE256/gf.c" "$DE256/gf2x.c" "$DE256/mito_kem.c" "$DE256/mito_pke.c" \
    "$DE256/parsing.c" "$DE256/reed_muller.c" "$DE256/reed_solomon.c" \
    "$DE256/symmetric.c" "$DE256/vector.c" "$TMP/api/auxfunc.c" "$TMP/api/drng.c" \
    -o "$TMP/e2e_e256_cO2" & pids="$pids $!"

for p in $pids; do wait "$p"; done

"$TMP/e2e_e256_gO2" gen "$TMP/fxe256.bin" || fail "Mito-1-E-256 fixture gen failed"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PYEOF' || fail "Valgrind verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def run_vg(args):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-limit=no", "--leak-check=no"] + args,
        capture_output=True, text=True,
    )
    assert p.returncode == 0, (args, p.returncode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors\s+from\s+(\d+)\s+contexts", p.stderr)
    assert m, p.stderr[-400:]
    return int(m.group(1)), int(m.group(2)), p.stdout.strip(), p.stderr

rep = ("Mito-1-256", "Mito-1-E-256", "Mito-2-E-256")
futs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for s in rep:
        futs[("clean", s)] = ex.submit(run_vg, [str(tmp / f"rm_{s}_gO2"), "clean"])
        futs[("gO2", s)] = ex.submit(run_vg, [str(tmp / f"rm_{s}_gO2"), "taint"])
        futs[("cO2", s)] = ex.submit(run_vg, [str(tmp / f"rm_{s}_cO2"), "taint"])
        futs[("pgO2", s)] = ex.submit(run_vg, [str(tmp / f"rm_pat_{s}_gO2"), "taint"])
        futs[("pcO3", s)] = ex.submit(run_vg, [str(tmp / f"rm_pat_{s}_cO3"), "taint"])
    futs[("e2e_clean",)] = ex.submit(run_vg, [str(tmp / "e2e_e256_gO2"), "clean", str(tmp / "fxe256.bin")])
    futs[("e2e_gO2",)] = ex.submit(run_vg, [str(tmp / "e2e_e256_gO2"), "taint", str(tmp / "fxe256.bin")])
    futs[("e2e_cO2",)] = ex.submit(run_vg, [str(tmp / "e2e_e256_cO2"), "taint", str(tmp / "fxe256.bin")])

for s in rep:
    ec, _, h0, _ = futs[("clean", s)].result()
    eg, cg, hg, lg = futs[("gO2", s)].result()
    ecl, ccl, hcl, lcl = futs[("cO2", s)].result()
    epg, _, hpg, _ = futs[("pgO2", s)].result()
    epc, _, hpc, _ = futs[("pcO3", s)].result()
    assert ec == 0 and epg == 0 and epc == 0, (s, ec, epg, epc)
    assert eg > 4000 and ecl > 4000, (s, eg, ecl)
    assert h0 == hg == hcl == hpg == hpc, (s, h0, hpg, hpc)
    assert "reed_muller.c:147" in lg and "reed_muller.c:149" in lg
    assert "reed_muller.c:147" in lcl and "reed_muller.c:162" in lcl
    if "-E-" in s:
        assert "reed_muller.c:242" in lg and "reed_muller.c:242" in lcl
    print(f"Valgrind RM {s:12s}: clean={ec} gcc-O2={eg}({cg}ctx) clang-O2={ecl}({ccl}ctx) -> patched gcc-O2={epg} clang-O3={epc} ({h0})")

e0, _, _, _ = futs[("e2e_clean",)].result()
eg, cg, _, lg = futs[("e2e_gO2",)].result()
ec, cc, _, lc = futs[("e2e_cO2",)].result()
assert e0 == 0 and eg > 10000 and ec > 10000
assert "reed_muller.c:147" in lg and "reed_muller.c:242" in lg
assert "reed_muller.c:162" in lc and "reed_muller.c:242" in lc
print(f"Valgrind E2E Mito-1-E-256 kem_dec: clean={e0} gcc-O2={eg}({cg}ctx, :147,:149,:242) clang-O2={ec}({cc}ctx, :147,:162,:242)")
PYEOF

printf 'CONFIRMED %s: 36-tree source audit passed; representative Mito-1-256/Mito-1-E-256/Mito-2-E-256 isolated runs and Mito-1-E-256 e2e runs confirm reed_muller.c branches/indexed loads under GCC and %s, and the tested ~25-line local masked controls yield 0 Valgrind errors (no all-nine-set runtime claim)\n' \
    "$ID" "$CLANG"
exit 0
