#!/bin/sh
# kem-23-8 (Mito, GitHub issue #585): Host x86-64 Clang (-O2 and -O3) compiles
# masked Reed-Solomon compute_z_poly and compute_error_values in reed_solomon.c
# into secret-dependent conditional branches across all 36/36 English (18) and
# byte-identical Chinese (18) Reference and Optimized trees during kem_dec
# (GCC 15.2 emits 0 branches). Separates 36-tree source/disassembly scope from
# representative runtime Valgrind/Callgrind verification.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-23-8"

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

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem23_clang_rs.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$EN_IMPL" "$TMP/en"
ln -s "$ROOT/api" "$TMP/api"

# 1. 36-tree (18 EN + 18 ZH when present) source audit
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$EN_IMPL" "$ZH_IMPL" "$TMP/rs_patched.c" <<'PYEOF' || fail "source audit failed"
import hashlib, pathlib, sys

en_impl = pathlib.Path(sys.argv[1])
zh_impl = pathlib.Path(sys.argv[2])
sets = (
    "Mito-1-128", "Mito-1-256", "Mito-1-512",
    "Mito-1-E-128", "Mito-1-E-256", "Mito-1-E-512",
    "Mito-2-E-128", "Mito-2-E-256", "Mito-2-E-512",
)

canon = (en_impl / "Reference_Implementation" / "Mito-1-256" / "reed_solomon.c").read_bytes()
sha = hashlib.sha256(canon).hexdigest()[:16]
txt = canon.decode("utf-8")
assert "Constant time implementation of Reed-Solomon codes" in txt
assert "mask = -((uint16_t)(i - degree - 1) >> 15);" in txt
assert "mask1 = (uint16_t)(-((int32_t)error[i]) >> 31);" in txt
assert "mask2 = ~((uint16_t)(-((int32_t)j ^ delta_counter) >> 31));" in txt

en_cnt = 0
for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for s in sets:
        p = en_impl / fam / s / "reed_solomon.c"
        assert p.is_file() and p.read_bytes() == canon, f"{p} missing or differs"
        en_cnt += 1
assert en_cnt == 18

zh_cnt = 0
if zh_impl.is_dir():
    for fam in ("Reference_Implementation", "Optimized_Implementation"):
        for s in sets:
            p = zh_impl / fam / s / "reed_solomon.c"
            assert p.is_file() and p.read_bytes() == canon, f"ZH {p} missing or differs"
            zh_cnt += 1
    assert zh_cnt == 18
    print(f"source: verified byte-identical reed_solomon.c (sha256={sha}..) across 36/36 EN+ZH trees")
else:
    print(f"source: verified byte-identical reed_solomon.c (sha256={sha}..) across 18/18 EN trees (ZH dir absent)")

patched = txt
for old, var in (
    ("mask = -((uint16_t)(i - degree - 1) >> 15);", "mask"),
    ("mask1 = (uint16_t)(-((int32_t)error[i]) >> 31);", "mask1"),
    ("mask1 = (uint16_t)(((int16_t)i - delta_real_value) >> 15);", "mask1"),
    ("mask2 = ~((uint16_t)(-((int32_t)j ^ delta_counter) >> 31));", "mask2"),
):
    assert old in patched
    patched = patched.replace(old, f'{old} __asm__ volatile("" : "+r"({var}));')
pathlib.Path(sys.argv[3]).write_text(patched, encoding="utf-8")
PYEOF

# 2. Disassembly check across all 9 distinct parameter sets under Clang -O2 & -O3
SETS="Mito-1-128 Mito-1-256 Mito-1-512 Mito-1-E-128 Mito-1-E-256 Mito-1-E-512 Mito-2-E-128 Mito-2-E-256 Mito-2-E-512"
pids=""
for s in $SETS; do
    d="$TMP/en/Reference_Implementation/$s"
    "$CLANG" -std=gnu11 -O2 -g -w -I"$d" -I"$TMP/api" -c "$d/reed_solomon.c" -o "$TMP/rs_${s}_cO2.o" & pids="$pids $!"
    "$CLANG" -std=gnu11 -O3 -g -w -I"$d" -I"$TMP/api" -c "$d/reed_solomon.c" -o "$TMP/rs_${s}_cO3.o" & pids="$pids $!"
done
for p in $pids; do wait "$p"; done

for s in $SETS; do
    for opt in cO2 cO3; do
        objdump -d --disassemble=reed_solomon_decode "$TMP/rs_${s}_${opt}.o" > "$TMP/dis_${s}_${opt}.txt"
        grep -Eq '\b(js|je|jne)\b' "$TMP/dis_${s}_${opt}.txt" || fail "$s $opt disassembly missing conditional branch"
        grep -Eq 'cmpb[[:space:]]+\$0x0|\bdec[[:space:]]+%ax\b' "$TMP/dis_${s}_${opt}.txt" || fail "$s $opt disassembly missing mask branch idiom"
    done
done
printf 'disasm(all 9 parameter sets, covering 36/36 byte-identical trees): %s -O2 and -O3 emit js/cmpb conditional branches in reed_solomon_decode\n' "$CLANG"

# 3. Representative isolated Valgrind + Callgrind + barrier control + E2E Mito-1-256 kem_dec
cat > "$TMP/rs_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "parameters.h"
#include "reed_solomon.h"

static uint64_t msg[(PARAM_K_BYTES + 7) / 8 + 2];
static uint64_t cdw[VEC_N1_SIZE_64 + 2];
static uint64_t out[(PARAM_K_BYTES + 7) / 8 + 2];

__attribute__((noinline))
static void run_rs(void) {
    reed_solomon_decode(out, cdw);
}

int main(int argc, char **argv) {
    int nerr = (argc > 1) ? atoi(argv[1]) : 3;
    int taint = (argc > 2 && strcmp(argv[2], "taint") == 0);
    memset(msg, 0, sizeof(msg));
    memset(cdw, 0, sizeof(cdw));
    memset(out, 0, sizeof(out));
    uint8_t *mb = (uint8_t *)msg;
    uint8_t *cb = (uint8_t *)cdw;
    for (int i = 0; i < PARAM_K_BYTES; i++) mb[i] = (uint8_t)(0x1D + 9 * i);
    reed_solomon_encode(cdw, msg);
    for (int e = 0; e < nerr && e * 3 < PARAM_N1; e++) {
        cb[e * 3] ^= (uint8_t)(0x55 + e);
    }
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(cb, PARAM_N1);
    }
    run_rs();
    VALGRIND_MAKE_MEM_DEFINED(out, sizeof(out));
    return (memcmp(mb, out, PARAM_K_BYTES) == 0) ? 0 : 1;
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
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x41 + i * 3);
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
for s in Mito-1-128 Mito-1-256 Mito-1-E-256 Mito-2-E-512; do
    d="$TMP/en/Reference_Implementation/$s"
    "$CLANG" -std=gnu11 -O2 -g -w -I"$d" -I"$TMP/api" "$TMP/rs_drv.c" "$d/reed_solomon.c" "$d/gf.c" "$d/fft.c" -o "$TMP/rs_${s}_cO2" & pids="$pids $!"
    "$CLANG" -std=gnu11 -O3 -g -w -I"$d" -I"$TMP/api" "$TMP/rs_drv.c" "$d/reed_solomon.c" "$d/gf.c" "$d/fft.c" -o "$TMP/rs_${s}_cO3" & pids="$pids $!"
    gcc -std=gnu11 -O2 -g -w -I"$d" -I"$TMP/api" "$TMP/rs_drv.c" "$d/reed_solomon.c" "$d/gf.c" "$d/fft.c" -o "$TMP/rs_${s}_gO2" & pids="$pids $!"
done

D256="$TMP/en/Reference_Implementation/Mito-1-256"
"$CLANG" -std=gnu11 -O2 -g -w -I"$D256" -I"$TMP/api" "$TMP/rs_drv.c" "$TMP/rs_patched.c" "$D256/gf.c" "$D256/fft.c" -o "$TMP/rs_pat256_cO2" & pids="$pids $!"
"$CLANG" -std=gnu11 -O3 -g -w -I"$D256" -I"$TMP/api" "$TMP/rs_drv.c" "$TMP/rs_patched.c" "$D256/gf.c" "$D256/fft.c" -o "$TMP/rs_pat256_cO3" & pids="$pids $!"

"$CLANG" -std=gnu11 -O2 -g -w -D_GNU_SOURCE -I"$D256" -I"$TMP/api" \
    "$TMP/e2e_drv.c" "$D256/KEM_AlgorithmInstance.c" "$D256/code.c" "$D256/fft.c" \
    "$D256/gf.c" "$D256/gf2x.c" "$D256/mito_kem.c" "$D256/mito_pke.c" \
    "$D256/parsing.c" "$D256/reed_muller.c" "$D256/reed_solomon.c" \
    "$D256/symmetric.c" "$D256/vector.c" "$TMP/api/auxfunc.c" "$TMP/api/drng.c" \
    -o "$TMP/e2e_256_cO2" & pids="$pids $!"

for p in $pids; do wait "$p"; done

"$TMP/e2e_256_cO2" gen "$TMP/fx256.bin" || fail "Mito-1-256 fixture generation failed"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PYEOF' || fail "Valgrind/Callgrind verification failed"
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
    return int(m.group(1)), int(m.group(2)), p.stderr

def run_cg(exe: pathlib.Path, nerr: int, tag: str) -> int:
    out_f = tmp / f"cg_{tag}_{nerr}.out"
    p = subprocess.run(
        ["valgrind", "--tool=callgrind", f"--callgrind-out-file={out_f}",
         "--toggle-collect=run_rs", str(exe), str(nerr), "clean"],
        capture_output=True, text=True,
    )
    assert p.returncode == 0, (exe, nerr, p.stderr[-400:])
    m = re.search(r"^summary:\s+(\d+)", out_f.read_text(encoding="utf-8"), re.M)
    assert m
    return int(m.group(1))

rep_sets = ("Mito-1-128", "Mito-1-256", "Mito-1-E-256", "Mito-2-E-512")
futs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for s in rep_sets:
        futs[("clean", s)] = ex.submit(run_vg, [str(tmp / f"rs_{s}_cO2"), "3", "clean"])
        futs[("cO2", s)] = ex.submit(run_vg, [str(tmp / f"rs_{s}_cO2"), "3", "taint"])
        futs[("cO3", s)] = ex.submit(run_vg, [str(tmp / f"rs_{s}_cO3"), "3", "taint"])
        futs[("gO2", s)] = ex.submit(run_vg, [str(tmp / f"rs_{s}_gO2"), "3", "taint"])
    futs[("pat_cO2",)] = ex.submit(run_vg, [str(tmp / "rs_pat256_cO2"), "3", "taint"])
    futs[("pat_cO3",)] = ex.submit(run_vg, [str(tmp / "rs_pat256_cO3"), "3", "taint"])
    futs[("cg_u0",)] = ex.submit(run_cg, tmp / "rs_Mito-1-256_cO2", 0, "u")
    futs[("cg_u3",)] = ex.submit(run_cg, tmp / "rs_Mito-1-256_cO2", 3, "u")
    futs[("cg_p0",)] = ex.submit(run_cg, tmp / "rs_pat256_cO2", 0, "p")
    futs[("cg_p3",)] = ex.submit(run_cg, tmp / "rs_pat256_cO2", 3, "p")
    futs[("e2e_clean",)] = ex.submit(run_vg, [str(tmp / "e2e_256_cO2"), "clean", str(tmp / "fx256.bin")])
    futs[("e2e_taint",)] = ex.submit(run_vg, [str(tmp / "e2e_256_cO2"), "taint", str(tmp / "fx256.bin")])

for s in rep_sets:
    ec, _, _ = futs[("clean", s)].result()
    e2, c2, l2 = futs[("cO2", s)].result()
    e3, c3, l3 = futs[("cO3", s)].result()
    eg, _, _ = futs[("gO2", s)].result()
    assert ec == 0 and eg == 0 and e2 >= 1 and e3 >= 1, (s, ec, e2, e3, eg)
    assert "reed_solomon.c:" in l2 and "reed_solomon.c:" in l3
    print(f"Valgrind RS {s:12s}: clean={ec} Clang-O2={e2}({c2}ctx) Clang-O3={e3}({c3}ctx) GCC-O2={eg}")

p2, _, _ = futs[("pat_cO2",)].result()
p3, _, _ = futs[("pat_cO3",)].result()
du = futs[("cg_u3",)].result() - futs[("cg_u0",)].result()
dp = futs[("cg_p3",)].result() - futs[("cg_p0",)].result()
assert p2 == 0 and p3 == 0 and du > 0 and dp == 0, (p2, p3, du, dp)
print(f"Mito-1-256 value-barrier control: Valgrind Clang-O2={p2} Clang-O3={p3}; Callgrind Ir delta (0 vs 3 errs) unpatched=+{du} -> patched={dp}")

e0, _, _ = futs[("e2e_clean",)].result()
e1, c1, elog = futs[("e2e_taint",)].result()
assert e0 == 0 and e1 > 0, (e0, e1)
assert "compute_z_poly" in elog and "compute_error_values" in elog
print(f"Valgrind E2E Mito-1-256 kem_dec (Clang -O2): clean={e0} taint={e1}({c1}ctx, hits compute_z_poly & compute_error_values)")
PYEOF

printf 'CONFIRMED %s: 36-tree source & 9-set disassembly verified; representative isolated + Mito-1-256 E2E kem_dec confirm %s (-O2/-O3) lowers compute_z_poly and compute_error_values into secret-dependent branches (GCC clean; 4-site value barrier -> 0 errors / 0 Ir delta)\n' \
    "$ID" "$CLANG"
exit 0
