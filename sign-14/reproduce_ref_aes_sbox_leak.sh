#!/usr/bin/env sh
# sign-14-13 (Lynxer): Reference enc.c in Lynxer-{160,256,384}{s,f} (6/8 Ref trees)
# indexes a 256-byte aes_sbox table in .rodata with secret key and cipher-state bytes
# (sub_bytes:77, sub_words:122-125) and branches on secret keys via memcmp at enc.c:566.
# Reference Lynxer-512{s,f} (SHACAL-2) and Optimized trees (AES-NI) are clean controls.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID="sign-14-13"
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $ID: objdump unavailable"; exit 77; }
command -v nm >/dev/null 2>&1 || { echo "SKIP $ID: nm unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

REF="$ROOT/sign-14/Implementations/Reference_Implementation"
OPT="$ROOT/sign-14/Implementations/Optimized_Implementation"
[ -d "$REF/Lynxer-160f" ] || { echo "SKIP $ID: $REF/Lynxer-160f not found"; exit 77; }

CLANG_BIN=""
for c in "${CLANG:-}" /usr/bin/clang clang-21 /usr/bin/clang-21 clang-22; do
    if [ -n "$c" ] && command -v "$c" >/dev/null 2>&1; then
        if "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
            CLANG_BIN="$c"
            break
        fi
    fi
done

HAVE_VG=0
if command -v valgrind >/dev/null 2>&1 && [ -f /usr/include/valgrind/memcheck.h ]; then
    HAVE_VG=1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sign14_ref_aes_sbox.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

# 1. Source verification across all 8 Reference trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$REF" <<'PY' || bad "source verification failed"
import hashlib, pathlib, sys

ref = pathlib.Path(sys.argv[1])
trees = [f"Lynxer-{l}{p}" for l in (160, 256, 384, 512) for p in ("s", "f")]
hashes = set()
for t in trees:
    p = ref / t / "enc.c"
    if not p.is_file():
        raise SystemExit(f"missing {p}")
    hashes.add(hashlib.sha256(p.read_bytes()).hexdigest())
assert len(hashes) == 1, f"enc.c differs across Reference trees: {hashes}"

lines = (ref / "Lynxer-256f" / "enc.c").read_text(encoding="utf-8").splitlines()
assert "static const bf8_t aes_sbox[256]" in lines[45], lines[45]
assert "state[c][r] = aes_sbox[state[c][r]];" in lines[76], lines[76]
for idx in (122, 123, 124, 125):
    assert "aes_sbox[words[" in lines[idx], (idx + 1, lines[idx])
assert "if (csp == 512)" in lines[553] and "shacal2_encrypt" in lines[554], lines[553:556]
assert "memcmp(key_cache, key, keylen) != 0" in lines[565], lines[565]

print("source: all 8 Reference trees share byte-identical enc.c with aes_sbox[256] "
      "(:46-63), sub_bytes (:77), sub_words (:123-126), SHACAL-2 512 dispatch (:554-557), "
      "and secret-key memcmp cache check (:566)")
PY

# 2. Compiler & disassembly matrix on Reference enc.c
ENC_DIR="$REF/Lynxer-256f"
gcc -O2 -std=c99 -w -I"$ENC_DIR" -c "$ENC_DIR/enc.c" -o "$WORK/enc_gcc_O2.o"
gcc -O3 -std=c99 -w -I"$ENC_DIR" -c "$ENC_DIR/enc.c" -o "$WORK/enc_gcc_O3.o"
gcc -Os -std=c99 -w -I"$ENC_DIR" -c "$ENC_DIR/enc.c" -o "$WORK/enc_gcc_Os.o"
gcc -O3 -march=native -std=c99 -w -I"$ENC_DIR" -c "$ENC_DIR/enc.c" -o "$WORK/enc_gcc_ship.o"

if [ -n "$CLANG_BIN" ]; then
    "$CLANG_BIN" -O2 -std=c99 -w -I"$ENC_DIR" -c "$ENC_DIR/enc.c" -o "$WORK/enc_clang_O2.o"
    "$CLANG_BIN" -O3 -std=c99 -w -I"$ENC_DIR" -c "$ENC_DIR/enc.c" -o "$WORK/enc_clang_O3.o"
    "$CLANG_BIN" -Os -std=c99 -w -I"$ENC_DIR" -c "$ENC_DIR/enc.c" -o "$WORK/enc_clang_Os.o"
fi

# Optimized AES-NI control (when g++ and Opt tree are available)
OPT_OBJ=""
if command -v g++ >/dev/null 2>&1 && [ -f "$OPT/Lynxer-256f/avx2/aes_impl.cpp" ]; then
    if g++ -O3 -std=c++23 -march=x86-64 -mavx2 -maes -mpclmul -w \
        -I"$OPT/Lynxer-256f" -I"$OPT/Lynxer-256f/avx2" \
        -c "$OPT/Lynxer-256f/avx2/aes_impl.cpp" -o "$WORK/opt_aes_impl.o" 2>/dev/null; then
        OPT_OBJ="$WORK/opt_aes_impl.o"
    fi
fi

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$WORK" "$CLANG_BIN" "$OPT_OBJ" <<'PY' || bad "disassembly check failed"
import pathlib, re, subprocess, sys

work = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])
opt_obj = sys.argv[3]

objs = ["enc_gcc_O2.o", "enc_gcc_O3.o", "enc_gcc_Os.o", "enc_gcc_ship.o"]
if has_clang:
    objs += ["enc_clang_O2.o", "enc_clang_O3.o", "enc_clang_Os.o"]

idx_load_re = re.compile(r"\bmovz(?:x|bl|bq)\b.*\[[^]]*\+[^]]*\*1\]|\bmov\s+[a-z0-9]+,\s*BYTE PTR\s*\[[^]]*\+[^]]*\*1\]")

for name in objs:
    p = work / name
    syms = subprocess.check_output(["nm", "-S", str(p)], text=True)
    m = re.search(r"[0-9a-f]+\s+([0-9a-f]+)\s+[rR]\s+aes_sbox\b", syms)
    assert m and int(m.group(1), 16) == 256, f"{name}: missing 256-byte .rodata aes_sbox"
    dis = subprocess.check_output(["objdump", "-dr", "-M", "intel", str(p)], text=True)
    relocs = len(re.findall(r"aes_sbox|\.rodata", dis))
    idx_loads = sum(1 for ln in dis.splitlines() if idx_load_re.search(ln))
    assert relocs >= 1 and idx_loads >= 10, (name, relocs, idx_loads)
    print(f"disasm({name}): aes_sbox=256B(.rodata) relocs={relocs} indexed_byte_loads={idx_loads}")

if opt_obj:
    syms = subprocess.check_output(["nm", opt_obj], text=True)
    sbox_syms = [ln for ln in syms.splitlines() if "sbox" in ln.lower()]
    dis = subprocess.check_output(["objdump", "-d", "-M", "intel", opt_obj], text=True)
    aesni = len(re.findall(r"\b(?:vaesenc|aesenc|vaeskeygenassist|aeskeygenassist)\b", dis))
    assert len(sbox_syms) == 0 and aesni > 0, (len(sbox_syms), aesni)
    print(f"disasm(Opt Lynxer-256f aes_impl.o control): aesni_insns={aesni} sbox_syms={len(sbox_syms)}")
PY

# 3. Valgrind ctgrind checks (isolated ciphers + PRG + end-to-end Lynxer-160f sig_sign)
if [ "$HAVE_VG" -eq 1 ]; then
    cat > "$WORK/iso_driver.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "enc.h"
#include "prg.h"

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "prg256";
    uint8_t key[64], pt[32], ct[32], iv[16], out[64];
    for (int i = 0; i < 64; i++) key[i] = (uint8_t)(0x31 + i * 3);
    for (int i = 0; i < 32; i++) pt[i] = (uint8_t)(0x10 + i);
    for (int i = 0; i < 16; i++) iv[i] = (uint8_t)(0x55 + i);
    memset(ct, 0, sizeof(ct));
    memset(out, 0, sizeof(out));

    if (strcmp(mode, "aes192") == 0) {
        aes_round_keys_t rk;
        VALGRIND_MAKE_MEM_UNDEFINED(key, 24);
        aes192_init_round_keys(&rk, key);
        aes192_encrypt_block(&rk, pt, ct);
        VALGRIND_MAKE_MEM_DEFINED(ct, 16);
    } else if (strcmp(mode, "aes256") == 0) {
        aes_round_keys_t rk;
        VALGRIND_MAKE_MEM_UNDEFINED(key, 32);
        aes256_init_round_keys(&rk, key);
        aes256_encrypt_block(&rk, pt, ct);
        VALGRIND_MAKE_MEM_DEFINED(ct, 16);
    } else if (strcmp(mode, "rij256") == 0) {
        aes_round_keys_t rk;
        VALGRIND_MAKE_MEM_UNDEFINED(key, 32);
        rijndael256_init_round_keys(&rk, key);
        rijndael256_encrypt_block(&rk, pt, ct);
        VALGRIND_MAKE_MEM_DEFINED(ct, 32);
    } else if (strcmp(mode, "prg160") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(key, 20);
        prg(key, iv, 0, out, 160, 20);
        VALGRIND_MAKE_MEM_DEFINED(out, 20);
    } else if (strcmp(mode, "prg256") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(key, 32);
        prg(key, iv, 0, out, 256, 32);
        VALGRIND_MAKE_MEM_DEFINED(out, 32);
    } else if (strcmp(mode, "prg384") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(key, 48);
        prg(key, iv, 0, out, 384, 48);
        VALGRIND_MAKE_MEM_DEFINED(out, 48);
    } else if (strcmp(mode, "ctrl256") == 0) {
        prg(key, iv, 0, out, 256, 32);
    } else if (strcmp(mode, "ctrl512") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(key, 64);
        prg(key, iv, 0, out, 512, 64);
        VALGRIND_MAKE_MEM_DEFINED(out, 64);
    } else {
        return 2;
    }
    printf("ok %02x\n", out[0] ^ ct[0]);
    return 0;
}
EOF

    D160="$REF/Lynxer-160f"
    gcc -O2 -g -std=c99 -DXOF_PSEUDO -w -Wno-psabi -I"$D160" \
        "$WORK/iso_driver.c" "$D160/enc.c" "$D160/prg.c" "$D160/tccr.c" \
        "$D160/fields.c" "$D160/instances.c" "$D160/utils.c" \
        -o "$WORK/iso_gcc" 2>"$WORK/cc_iso_gcc.log" || { cat "$WORK/cc_iso_gcc.log" >&2; bad "iso_gcc build failed"; }

    if [ -n "$CLANG_BIN" ]; then
        "$CLANG_BIN" -O2 -g -std=c99 -DXOF_PSEUDO -w -I"$D160" \
            "$WORK/iso_driver.c" "$D160/enc.c" "$D160/prg.c" "$D160/tccr.c" \
            "$D160/fields.c" "$D160/instances.c" "$D160/utils.c" \
            -o "$WORK/iso_clang" 2>"$WORK/cc_iso_clang.log" || { cat "$WORK/cc_iso_clang.log" >&2; bad "iso_clang build failed"; }
    fi

    # End-to-end Lynxer-160f sig_sign driver (taints ONLY secret key half sk+20)
    cat > "$WORK/e2e_driver.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    int taint = argc > 1 ? atoi(argv[1]) : 1;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 1);
    init_random_number(&drng_algorithm, seed, 48);

    unsigned char pk[40], sk[40], sn[5801];
    unsigned long long pkl = sizeof(pk), skl = sizeof(sk), snl = sizeof(sn);
    unsigned char msg[16] = "lynxer-ct-check";
    if (sig_keygen(pk, &pkl, sk, &skl) != 0) return 10;

    if (taint) {
        /* Secret key layout: OWF input (public, 20 B) || OWF key (secret, 20 B) */
        VALGRIND_MAKE_MEM_UNDEFINED(sk + 20, 20);
    }
    int rc_s = sig_sign(sk, skl, msg, sizeof(msg), sn, &snl);
    VALGRIND_MAKE_MEM_DEFINED(sn, snl);
    VALGRIND_MAKE_MEM_DEFINED(&rc_s, sizeof(rc_s));
    int rc_v = sig_verify(pk, pkl, sn, snl, msg, sizeof(msg));
    if (rc_s != 0 || rc_v != 0) return 11;
    printf("e2e ok taint=%d\n", taint);
    return 0;
}
EOF

    gcc -O3 -g -std=c99 -DXOF_PSEUDO -w -Wno-psabi -I"$D160" \
        "$WORK/e2e_driver.c" \
        "$D160/bavc.c" "$D160/drng.c" "$D160/enc.c" "$D160/prg.c" \
        "$D160/fields.c" "$D160/instances.c" "$D160/lynx_matrices.c" \
        "$D160/quicksilver.c" "$D160/owf.c" "$D160/random_oracle.c" \
        "$D160/tccr.c" "$D160/universal_hashing.c" "$D160/utils.c" \
        "$D160/voleith_impl.c" "$D160/vole.c" "$D160/auxfunc.c" \
        "$D160/SIG_AlgorithmInstance.c" \
        -o "$WORK/e2e_160f" 2>"$WORK/cc_e2e.log" || { cat "$WORK/cc_e2e.log" >&2; bad "e2e_160f build failed"; }

    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$WORK" "$CLANG_BIN" <<'PY' || bad "Valgrind ctgrind verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

work = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])

def run_vg(cmd, err_limit=False):
    args = ["valgrind", "--tool=memcheck", "--leak-check=no", "--error-exitcode=42"]
    if not err_limit:
        args.append("--error-limit=no")
    p = subprocess.run(args + cmd, capture_output=True, text=True)
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors\s+from\s+(\d+)\s+contexts", p.stderr)
    assert m, p.stderr[-500:]
    return p.returncode, int(m.group(1)), int(m.group(2)), p.stderr

bins = [("gcc", work / "iso_gcc")] + ([("clang", work / "iso_clang")] if has_clang else [])
modes = ("aes192", "aes256", "rij256", "prg160", "prg256", "prg384", "ctrl256", "ctrl512")

futs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    futs[("e2e", "0")] = ex.submit(run_vg, [str(work / "e2e_160f"), "0"], True)
    futs[("e2e", "1")] = ex.submit(run_vg, [str(work / "e2e_160f"), "1"], True)
    for tag, exe in bins:
        for mode in modes:
            futs[(tag, mode)] = ex.submit(run_vg, [str(exe), mode], False)

for tag, _ in bins:
    res = {}
    for mode in modes:
        rc, errs, ctxs, stderr = futs[(tag, mode)].result()
        res[mode] = (rc, errs, ctxs)
        if mode in ("ctrl256", "ctrl512"):
            assert rc == 0 and errs == 0, (tag, mode, rc, errs)
        else:
            assert rc == 42 and errs >= 200, (tag, mode, rc, errs)
            assert "enc.c:77" in stderr, (tag, mode, "missing enc.c:77")
            if mode.startswith("prg"):
                assert "enc.c:566" in stderr, (tag, mode, "missing enc.c:566")
    print(f"valgrind_iso({tag}): aes192={res['aes192'][1]} aes256={res['aes256'][1]} "
          f"rij256={res['rij256'][1]} prg160={res['prg160'][1]} prg256={res['prg256'][1]} "
          f"prg384={res['prg384'][1]} ctrl_untainted={res['ctrl256'][1]} ctrl_512_shacal2={res['ctrl512'][1]}")

rc0, e0, _, _ = futs[("e2e", "0")].result()
rc1, e1, c1, s1 = futs[("e2e", "1")].result()
assert rc0 == 0 and e0 == 0, (rc0, e0)
assert rc1 == 42 and e1 >= 100000, (rc1, e1)
assert "enc.c:77" in s1 and "enc.c:566" in s1, "missing enc.c:77 or enc.c:566 in E2E trace"
print(f"valgrind_e2e(Lynxer-160f sig_sign): untainted={e0} tainted_sk_errors>={e1} (contexts={c1}, hits enc.c:77 & enc.c:566)")
PY
else
    echo "note: valgrind/memcheck.h not installed; skipped dynamic Valgrind step"
fi

echo "CONFIRMED $ID: Reference enc.c in Lynxer-{160,256,384}{s,f} indexes 256-byte aes_sbox in .rodata and branches on secret keys at enc.c:566 (Lynxer-512 SHACAL-2 and Optimized AES-NI controls clean)"
exit 0
