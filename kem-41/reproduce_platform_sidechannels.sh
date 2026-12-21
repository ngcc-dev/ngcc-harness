#!/bin/sh
# kem-41 (extends kem-41-3 and kem-41-9): audits all 24 submitted ZEN software
# trees for source-level secret-dependent addressing (decoder store t2[idx],
# Cortex-M4 ref/ wrap-syndrome f2 load indexing, and keygen qinv table lookups
# in C and assembly) and for Clang-emitted validity-dependent load addresses in
# kem_dec across all 18 non-x86/platform wrappers.
#
# 1. Source audit across all 24 trees (no writes inside NGCC_ROOT):
#    - 15/24 trees use t2[idx] = t1[i] & 1; (6 x86 + 9 platform: ARMv7,
#      Cortex-M3, FPGA software); 3/24 (Cortex-M4 ref/) index f2 by idx0/idx1
#      derived from wrap-syndrome bit t1[i]; 6/24 (ARMv8 pke.S, Cortex-M4 m4/)
#      store both slots at fixed offsets.
#    - 24/24 trees perform secret-indexed qinv table lookups in keygen
#      (6 x86: Ref ntt.c x3 + x86AVX2 poly.c gather x3; 18 platform: 9 C in
#      ARMv7/Cortex-M4 ref/FPGA sw + 9 ASM in Cortex-M3 mul.S x3, Cortex-M4
#      m4/fastbasemul.S x3, ARMv8 ntt.S x3).
#    - 24/24 KEM wrappers lack a value barrier on mask before ss[i] select;
#      FPGA software's shipped Makefile sets CC = clang -O3.
# 2. Cross-target Clang disassembly (positive calibration on Ref/x86AVX2,
#    all 18 platform wrappers at -O3 and -O2, GCC x86 control, and a
#    value-barrier control on every wrapper).
# 3. Live Valgrind memcheck taint check (if available) on the portable
#    platform trees: FPGA software x3 and Cortex-M4 ref/ x3.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id="kem-41-3/9-ext"
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
O="kem-41/Implementations/Optimized_Implementation"
R="kem-41/Implementations/Reference_Implementation"
[ -d "$R/ZEN_128" ] && [ -d "$O/FPGA/ZEN_128/software/ZEN_swift_128" ] || bad "kem-41 trees not found under $(pwd)"

# Find a Clang binary with x86-64, ARM, and AArch64 targets (avoid RISC-V-only clang)
CL=""
for c in "${CLANG:-}" /usr/bin/clang /usr/bin/clang-21 /usr/bin/clang-20 /usr/bin/clang-19 clang; do
    [ -n "$c" ] || continue
    command -v "$c" >/dev/null 2>&1 || continue
    if "$c" --target=aarch64-linux-gnu -x c -c -o /dev/null - </dev/null 2>/dev/null && \
       "$c" --target=thumbv7em-none-eabi -x c -c -o /dev/null - </dev/null 2>/dev/null && \
       "$c" --target=x86_64-linux-gnu -x c -c -o /dev/null - </dev/null 2>/dev/null; then
        CL=$c; break
    fi
done
[ -n "$CL" ] || { echo "SKIP $id: no multi-target clang found (set CLANG)"; exit 77; }

OD=""
for o in "${OBJDUMP:-}" /usr/bin/llvm-objdump /usr/bin/llvm-objdump-21 llvm-objdump; do
    [ -n "$o" ] || continue
    command -v "$o" >/dev/null 2>&1 || continue
    if "$o" --version 2>/dev/null | grep -q "aarch64"; then
        OD=$o; break
    fi
done
[ -n "$OD" ] || { echo "SKIP $id: no multi-target llvm-objdump found (set OBJDUMP)"; exit 77; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $id: python3 unavailable"; exit 77; }

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

echo "clang: $("$CL" --version | head -n 1)"
echo "gcc:   $(gcc --version | head -n 1)"

# --- 1 & 2. Source audit + cross-target Clang disassembly + barrier controls ---
PYTHONDONTWRITEBYTECODE=1 CLANG_BIN="$CL" OBJDUMP_BIN="$OD" SCRATCH="$scratch" python3 -B - <<'PY' || exit 1
import os, re, subprocess, sys

CL = os.environ["CLANG_BIN"]
OD = os.environ["OBJDUMP_BIN"]
W = os.environ["SCRATCH"]
BASE = os.path.abspath("kem-41/Implementations")
R = os.path.join(BASE, "Reference_Implementation")
O = os.path.join(BASE, "Optimized_Implementation")

def check_line(rel, lineno, substr):
    p = os.path.join(BASE, rel)
    with open(p, errors="replace") as f:
        lines = f.readlines()
    if lineno < 1 or lineno > len(lines) or substr not in lines[lineno - 1]:
        got = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else "<EOF>"
        raise SystemExit(f"NOT CONFIRMED: {rel}:{lineno} expected {substr!r}, got {got!r}")

# A. Decoder secret-indexed store t2[idx] = t1[i] & 1 (15 trees: 6 x86 + 9 platform)
t2_sites = [
    ("Reference_Implementation/ZEN_128/pke.c", 186),
    ("Reference_Implementation/ZEN_256/pke.c", 186),
    ("Reference_Implementation/ZEN_512/pke.c", 185),
    ("Optimized_Implementation/x86AVX2/ZEN_128/pke.c", 250),
    ("Optimized_Implementation/x86AVX2/ZEN_256/pke.c", 250),
    ("Optimized_Implementation/x86AVX2/ZEN_512/pke.c", 250),
    ("Optimized_Implementation/ARMv7/ZEN_128/pke.c", 186),
    ("Optimized_Implementation/ARMv7/ZEN_256/pke.c", 186),
    ("Optimized_Implementation/ARMv7/ZEN_512/pke.c", 185),
    ("Optimized_Implementation/ARM CortexM-3/ZEN_128/pke.c", 187),
    ("Optimized_Implementation/ARM CortexM-3/ZEN_256/pke.c", 187),
    ("Optimized_Implementation/ARM CortexM-3/ZEN_512/pke.c", 186),
    ("Optimized_Implementation/FPGA/ZEN_128/software/ZEN_swift_128/pke.c", 187),
    ("Optimized_Implementation/FPGA/ZEN_256/software/ZEN_swift_256/pke.c", 187),
    ("Optimized_Implementation/FPGA/ZEN_512/software/ZEN_swift_512/pke.c", 186),
]
for rel, ln in t2_sites:
    check_line(rel, ln, "t2[idx] = t1[i] & 1;")

# B. Cortex-M4 ref/ wrap-syndrome-indexed f2 load (3 trees)
m4ref_f2_sites = [
    ("Optimized_Implementation/ARM CortexM-4/ZEN_128/crypto_kem/ZEN-128/ref/pke.c", 195, 201),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_256/crypto_kem/ZEN-256/ref/pke.c", 196, 202),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_512/crypto_kem/ZEN-512/ref/pke.c", 194, 200),
]
for rel, m_ln, l_ln in m4ref_f2_sites:
    check_line(rel, m_ln, "mask1 = 0u - (unsigned int)(uint16_t)t1[i];")
    check_line(rel, l_ln, "f2[(j + ZEN_N2 - idx0) & (ZEN_N2 - 1)]")

# Scope exclusions: ARMv8 pke.S x3 and Cortex-M4 m4/pke.c x3 store both halves at fixed offsets
check_line("Optimized_Implementation/ARMv8/ZEN_128/pke.S", 559, "str\tq3, [x12]")
check_line("Optimized_Implementation/ARMv8/ZEN_128/pke.S", 561, "str\tq2, [x12, #256]")
check_line("Optimized_Implementation/ARMv8/ZEN_256/pke.S", 568, "str\tq3, [x12]")
check_line("Optimized_Implementation/ARMv8/ZEN_256/pke.S", 570, "str\tq2, [x12, #512]")
check_line("Optimized_Implementation/ARMv8/ZEN_512/pke.S", 583, "str\tq3, [x12]")
check_line("Optimized_Implementation/ARMv8/ZEN_512/pke.S", 585, "str\tq2, [x12, #1024]")
for rel, ln in [
    ("Optimized_Implementation/ARM CortexM-4/ZEN_128/crypto_kem/ZEN-128/m4/pke.c", 170),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_256/crypto_kem/ZEN-256/m4/pke.c", 169),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_512/crypto_kem/ZEN-512/m4/pke.c", 167),
]:
    check_line(rel, ln, "t1[i] ^= (int16_t)(delta & even_wins);")

# C. Keygen secret-indexed qinv table lookups: ALL 24 software trees (6 x86 + 9 platform C + 9 platform ASM)
qinv_sites = [
    # 6 x86 (Ref C + AVX2 gather)
    ("Reference_Implementation/ZEN_128/ntt.c", 341, "qinv[det]"),
    ("Reference_Implementation/ZEN_256/ntt.c", 441, "qinv[e]"),
    ("Reference_Implementation/ZEN_512/ntt.c", 440, "qinv[e]"),
    ("Optimized_Implementation/x86AVX2/ZEN_128/poly.c", 165, "_mm256_i32gather_epi32(qinv,"),
    ("Optimized_Implementation/x86AVX2/ZEN_256/poly.c", 834, "_mm256_i32gather_epi32(qinv,"),
    ("Optimized_Implementation/x86AVX2/ZEN_512/poly.c", 522, "_mm256_i32gather_epi32(qinv,"),
    # 9 platform C (ARMv7, Cortex-M4 ref/, FPGA sw)
    ("Optimized_Implementation/ARMv7/ZEN_128/ntt.c", 578, "qinv[det]"),
    ("Optimized_Implementation/ARMv7/ZEN_256/ntt.c", 619, "qinv[e]"),
    ("Optimized_Implementation/ARMv7/ZEN_512/ntt.c", 636, "qinv[e]"),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_128/crypto_kem/ZEN-128/ref/ntt.c", 342, "qinv[det]"),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_256/crypto_kem/ZEN-256/ref/ntt.c", 441, "qinv[e]"),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_512/crypto_kem/ZEN-512/ref/ntt.c", 440, "qinv[e]"),
    ("Optimized_Implementation/FPGA/ZEN_128/software/ZEN_swift_128/ntt.c", 341, "qinv[det]"),
    ("Optimized_Implementation/FPGA/ZEN_256/software/ZEN_swift_256/ntt.c", 441, "qinv[e]"),
    ("Optimized_Implementation/FPGA/ZEN_512/software/ZEN_swift_512/ntt.c", 440, "qinv[e]"),
    # 9 platform ASM (Cortex-M3 x3, Cortex-M4 m4/ x3, ARMv8 x3)
    ("Optimized_Implementation/ARM CortexM-3/ZEN_128/mul.S", 578, "ldrsh.w det, [addr_qinv, det]"),
    ("Optimized_Implementation/ARM CortexM-3/ZEN_256/mul.S", 808, "ldrsh.w tmp0, [tmp2, tmp0]"),
    ("Optimized_Implementation/ARM CortexM-3/ZEN_512/mul.S", 1460, "ldrsh.w t_0, [r0, t_0]"),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_128/crypto_kem/ZEN-128/m4/fastbasemul.S", 479, "ldr.w tmp, [tmp3]"),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_256/crypto_kem/ZEN-256/m4/fastbasemul.S", 666, "ldr.w qtab, [qtab]"),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_512/crypto_kem/ZEN-512/m4/fastbasemul.S", 612, "ldr.w r11, [r11]"),
    ("Optimized_Implementation/ARMv8/ZEN_128/ntt.S", 906, "ldr\th29, [x10, x11, lsl #1]"),
    ("Optimized_Implementation/ARMv8/ZEN_256/ntt.S", 1621, "ldrh\tw13, [x12, x13, lsl #1]"),
    ("Optimized_Implementation/ARMv8/ZEN_512/ntt.S", 5038, "ldrh\tw8, [x23, x8, lsl #1]"),
]
for rel, ln, sub in qinv_sites:
    check_line(rel, ln, sub)

# D. FPGA software shipped Makefiles default to CC = clang -O3 (when present; harness omits candidate Makefiles)
mf_checked = 0
for L in ("128", "256", "512"):
    mf = f"Optimized_Implementation/FPGA/ZEN_{L}/software/ZEN_swift_{L}/Makefile"
    if os.path.isfile(os.path.join(BASE, mf)):
        check_line(mf, 1, "CC = clang")
        check_line(mf, 2, "-O3")
        mf_checked += 1

# E. All 24 KEM wrappers have unbarriered select
wrappers = [
    ("Reference_Implementation/ZEN_128/KEM_AlgorithmInstance.c", 174),
    ("Reference_Implementation/ZEN_256/KEM_AlgorithmInstance.c", 173),
    ("Reference_Implementation/ZEN_512/KEM_AlgorithmInstance.c", 169),
    ("Optimized_Implementation/x86AVX2/ZEN_128/KEM_AlgorithmInstance.c", 165),
    ("Optimized_Implementation/x86AVX2/ZEN_256/KEM_AlgorithmInstance.c", 167),
    ("Optimized_Implementation/x86AVX2/ZEN_512/KEM_AlgorithmInstance.c", 166),
    ("Optimized_Implementation/ARMv7/ZEN_128/KEM_AlgorithmInstance.c", 174),
    ("Optimized_Implementation/ARMv7/ZEN_256/KEM_AlgorithmInstance.c", 173),
    ("Optimized_Implementation/ARMv7/ZEN_512/KEM_AlgorithmInstance.c", 169),
    ("Optimized_Implementation/ARMv8/ZEN_128/KEM_AlgorithmInstance.c", 153),
    ("Optimized_Implementation/ARMv8/ZEN_256/KEM_AlgorithmInstance.c", 153),
    ("Optimized_Implementation/ARMv8/ZEN_512/KEM_AlgorithmInstance.c", 153),
    ("Optimized_Implementation/ARM CortexM-3/ZEN_128/KEM_AlgorithmInstance.c", 143),
    ("Optimized_Implementation/ARM CortexM-3/ZEN_256/KEM_AlgorithmInstance.c", 143),
    ("Optimized_Implementation/ARM CortexM-3/ZEN_512/KEM_AlgorithmInstance.c", 143),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_128/crypto_kem/ZEN-128/ref/KEM_AlgorithmInstance.c", 158),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_256/crypto_kem/ZEN-256/ref/KEM_AlgorithmInstance.c", 158),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_512/crypto_kem/ZEN-512/ref/KEM_AlgorithmInstance.c", 159),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_128/crypto_kem/ZEN-128/m4/KEM_AlgorithmInstance.c", 158),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_256/crypto_kem/ZEN-256/m4/KEM_AlgorithmInstance.c", 158),
    ("Optimized_Implementation/ARM CortexM-4/ZEN_512/crypto_kem/ZEN-512/m4/KEM_AlgorithmInstance.c", 160),
    ("Optimized_Implementation/FPGA/ZEN_128/software/ZEN_swift_128/KEM_AlgorithmInstance.c", 143),
    ("Optimized_Implementation/FPGA/ZEN_256/software/ZEN_swift_256/KEM_AlgorithmInstance.c", 143),
    ("Optimized_Implementation/FPGA/ZEN_512/software/ZEN_swift_512/KEM_AlgorithmInstance.c", 143),
]
for rel, ln in wrappers:
    check_line(rel, ln, "ss[i] = (ssp[i] & (-mask)) | (kr[i] & (~(-mask)));")

print("source: 15/24 t2[idx] stores (9 platform), 3/24 Cortex-M4 ref/ wrap-syndrome f2 loads, 6/24 fixed-offset decoders (ARMv8, M4 m4/)")
print("source: 24/24 secret-indexed qinv lookups (6 x86 + 9 platform C + 9 platform ASM); 24/24 unbarriered KEM wrappers (FPGA Makefile defaults to CC=clang -O3)")

# Minimal freestanding headers for bare-metal cross-target compilation of KEM_AlgorithmInstance.c
inc = os.path.join(W, "inc")
os.makedirs(inc)
open(os.path.join(inc, "string.h"), "w").write(
    "typedef unsigned long size_t;\n#define NULL ((void*)0)\n"
    "void *memcpy(void*, const void*, size_t); void *memset(void*, int, size_t); int memcmp(const void*, const void*, size_t);\n"
)
open(os.path.join(inc, "stdio.h"), "w").write(
    "typedef struct _F FILE;\nextern FILE *stdout,*stderr,*stdin;\nint printf(const char*, ...); int fprintf(FILE*, const char*, ...);\n"
)
open(os.path.join(inc, "stdlib.h"), "w").write("#define NULL ((void*)0)\nvoid *malloc(unsigned long); void free(void*);\n")
open(os.path.join(inc, "time.h"), "w").write("typedef long time_t;\n")
BARE = ["-ffreestanding", "-isystem", inc]

def norm_reg(arch, r):
    r = r.strip().lower().lstrip("%")
    if arch == "aarch64":
        m = re.fullmatch(r"[wx](\d+)", r)
        return "r" + m.group(1) if m else r
    if arch == "x86":
        for pat, pre in ((r"r(\d+)[dwb]?", "r"), (r"[re]?([a-d])x", "r"), (r"[re]?(si|di|bp|sp)", "r")):
            m = re.fullmatch(pat, r)
            if m: return pre + m.group(1) + ("x" if pat.endswith("x") else "")
    return r

def epilogue_select_loads(src_dir, arch, comp, flags, barrier=False):
    src = os.path.join(src_dir, "KEM_AlgorithmInstance.c")
    if barrier:
        code = open(src).read()
        code, n = re.subn(r'(mask\s*=\s*\(\(mask\s*\|\s*\(0u\s*-\s*mask\)\)\s*>>\s*31\);)',
                          r'\1 __asm__ volatile("" : "+r"(mask));', code, count=1)
        assert n == 1
        src = os.path.join(W, "bar.c")
        open(src, "w").write(code)
    obj = os.path.join(W, "k.o")
    subprocess.run([comp, "-std=c99", "-w", f"-I{src_dir}"] + flags + ["-c", src, "-o", obj], check=True)
    out = subprocess.run([OD, "-d", "--disassemble-symbols=kem_dec", "--no-show-raw-insn", obj],
                         capture_output=True, text=True, check=True).stdout
    ins = []
    for l in out.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)", l)
        if m:
            ins.append((m.group(2).lower(), m.group(3).split("//")[0].split("@")[0].split("<")[0].strip()))
    last_call = max((i for i, (mn, _) in enumerate(ins) if mn in ("bl", "blx", "call", "callq")), default=-1)
    tail = ins[last_call + 1:]
    hits = []
    for i, (mn, ops) in enumerate(tail):
        dest = None
        if arch == "x86" and mn.startswith("cmov"):
            t = [x.strip() for x in ops.split(",")]
            if len(t) >= 2 and t[-1].startswith("%"): dest = norm_reg(arch, t[-1])
        elif arch == "aarch64" and re.fullmatch(r"csel|csinc|csinv|csneg", mn):
            dest = norm_reg(arch, ops.split(",")[0])
        elif arch == "arm" and re.fullmatch(r"(mov|add|sub)(eq|ne|cs|cc|hs|lo|mi|pl|ge|lt|gt|le)(\.w)?", mn):
            # Ignore immediate scalar mask materialization like `movne.w r9, #0x1`
            t = [x.strip() for x in ops.split(",")]
            if len(t) >= 2 and not t[1].startswith("#"):
                dest = norm_reg(arch, t[0])
        if not dest:
            continue
        for mn2, ops2 in tail[i + 1:i + 40]:
            if arch == "x86":
                mem = [norm_reg(arch, r) for m2 in re.finditer(r"\(([^)]*)\)", ops2) for r in re.findall(r"%\w+", m2.group(1))]
                if dest in mem and mn2.startswith(("mov", "vmov")):
                    hits.append(f"{mn} {ops} -> {mn2} {ops2}"); break
                t2 = [x.strip() for x in ops2.split(",")]
                if t2 and t2[-1].startswith("%") and norm_reg(arch, t2[-1]) == dest and not mn2.startswith(("cmp", "test")):
                    break
            elif arch == "aarch64":
                mem = [norm_reg(arch, r) for m2 in re.finditer(r"\[([^\]]*)\]", ops2) for r in re.findall(r"\b[wx]\d+\b|\bsp\b", m2.group(1))]
                if dest in mem and mn2.startswith(("ld", "ldp", "ldr")):
                    hits.append(f"{mn} {ops} -> {mn2} {ops2}"); break
                t2 = [x.strip() for x in ops2.split(",")]
                if t2 and norm_reg(arch, t2[0]) == dest and not mn2.startswith(("st", "cmp", "tst", "b")):
                    break
            else:
                mem = [norm_reg(arch, r) for m2 in re.finditer(r"\[([^\]]*)\]", ops2) for r in re.findall(r"\br\d+\b|\bsp\b|\blr\b", m2.group(1))]
                if dest in mem and mn2.startswith("ldr"):
                    hits.append(f"{mn} {ops} -> {mn2} {ops2}"); break
                t2 = [x.strip() for x in ops2.split(",")]
                if t2 and norm_reg(arch, t2[0]) == dest and not mn2.startswith(("str", "cmp", "tst", "b", "it")):
                    break
    return hits

# Calibration on Ref and x86AVX2
ref_cl = [len(epilogue_select_loads(f"{R}/ZEN_{L}", "x86", CL, ["-O2"])) for L in ("128", "256", "512")]
ref_gc = [len(epilogue_select_loads(f"{R}/ZEN_{L}", "x86", "gcc", ["-O2"])) for L in ("128", "256", "512")]
avx_cl = [len(epilogue_select_loads(f"{O}/x86AVX2/ZEN_{L}", "x86", CL, ["-O3", "-march=x86-64", "-mavx2", "-fomit-frame-pointer"])) for L in ("128", "256", "512")]
avx_gc = [len(epilogue_select_loads(f"{O}/x86AVX2/ZEN_{L}", "x86", "gcc", ["-O3", "-march=x86-64", "-mavx2", "-fomit-frame-pointer"])) for L in ("128", "256", "512")]
print(f"calibration: Ref clang -O2={ref_cl} gcc={ref_gc} | x86AVX2 clang -O3={avx_cl} gcc={avx_gc}")
assert ref_cl == [0, 2, 4] and ref_gc == [0, 0, 0] and avx_cl == [1, 1, 1] and avx_gc == [0, 0, 0]

# All 18 platform wrappers
platforms = [
    ("ARMv7",  "arm",     lambda L: f"{O}/ARMv7/ZEN_{L}",     lambda L, opt: ["--target=armv7a-linux-gnueabihf", "-marm", opt] + BARE),
    ("ARMv8",  "aarch64", lambda L: f"{O}/ARMv8/ZEN_{L}",     lambda L, opt: ["--target=aarch64-linux-gnu", opt] + BARE),
    ("M3",     "arm",     lambda L: f"{O}/ARM CortexM-3/ZEN_{L}", lambda L, opt: ["--target=thumbv7m-none-eabi", "-mcpu=cortex-m3", opt] + BARE),
    ("M4-ref", "arm",     lambda L: f"{O}/ARM CortexM-4/ZEN_{L}/crypto_kem/ZEN-{L}/ref", lambda L, opt: ["--target=thumbv7em-none-eabi", "-mcpu=cortex-m4", opt, f"-I{O}/ARM CortexM-4/ZEN_{L}/common"] + BARE),
    ("M4-m4",  "arm",     lambda L: f"{O}/ARM CortexM-4/ZEN_{L}/crypto_kem/ZEN-{L}/m4",  lambda L, opt: ["--target=thumbv7em-none-eabi", "-mcpu=cortex-m4", opt, f"-I{O}/ARM CortexM-4/ZEN_{L}/common"] + BARE),
    ("FPGA",   "x86",     lambda L: f"{O}/FPGA/ZEN_{L}/software/ZEN_swift_{L}", lambda L, opt: [opt, "-march=x86-64", "-mavx2", "-fomit-frame-pointer"]),
]
for name, arch, d_fn, f_fn in platforms:
    o3 = [epilogue_select_loads(d_fn(L), arch, CL, f_fn(L, "-O3"), False) for L in ("128", "256", "512")]
    b3 = [len(epilogue_select_loads(d_fn(L), arch, CL, f_fn(L, "-O3"), True)) for L in ("128", "256", "512")]
    o2 = [len(epilogue_select_loads(d_fn(L), arch, CL, f_fn(L, "-O2"), False)) for L in ("128", "256", "512")]
    b2 = [len(epilogue_select_loads(d_fn(L), arch, CL, f_fn(L, "-O2"), True)) for L in ("128", "256", "512")]
    o3_n = [len(x) for x in o3]
    print(f"codegen {name:7s}: clang -O3={o3_n} (barrier={b3}) | -O2={o2} (barrier={b2}) | {o3[0][0]}")
    assert all(x >= 1 for x in o3_n), f"{name} -O3 expected >=1 select-load per level"
    assert b3 == [0, 0, 0] and b2 == [0, 0, 0], f"{name} barrier control not clean"

fpga_gc = [len(epilogue_select_loads(f"{O}/FPGA/ZEN_{L}/software/ZEN_swift_{L}", "x86", "gcc", ["-O3", "-march=x86-64", "-mavx2", "-fomit-frame-pointer"])) for L in ("128", "256", "512")]
print(f"control FPGA gcc -O3={fpga_gc}")
assert fpga_gc == [0, 0, 0]
PY

# --- 3. Live Valgrind memcheck on portable platform trees (FPGA sw x3 + Cortex-M4 ref/ x3) ---
if command -v valgrind >/dev/null 2>&1 && echo '#include <valgrind/memcheck.h>' | gcc -E -x c - >/dev/null 2>&1; then
    cat >"$scratch/drv.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
void hal_send_str(const char *s) { (void)s; }

int main(void) {
    unsigned long long pklen = kem_get_pk_len_bytes();
    unsigned long long sklen = kem_get_sk_len_bytes();
    unsigned long long ctlen = kem_get_ct_len_bytes();
    unsigned long long sslen = kem_get_ss_len_bytes();
    unsigned char *pk = calloc(1, pklen), *sk = calloc(1, sklen);
    unsigned char *ct = calloc(1, ctlen), *ct_bad = calloc(1, ctlen);
    unsigned char *ss0 = calloc(1, sslen), *ss1 = calloc(1, sslen), *ss2 = calloc(1, sslen);
    unsigned char seed[64];
    for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(0x31 + i);
    init_random_number(&drng_algorithm, seed, sizeof(seed));
    unsigned long long pkl = pklen, skl = sklen, ctl = ctlen, ssl = sslen;
    kem_keygen_derand(pk, &pkl, sk, &skl, seed);
    kem_enc(pk, pkl, ss0, &ssl, ct, &ctl);
    memcpy(ct_bad, ct, ctlen);
    ct_bad[0] ^= 0x55;
    VALGRIND_MAKE_MEM_UNDEFINED(sk, sklen);
    unsigned long long l1 = sslen, l2 = sslen;
    int r1 = kem_dec(sk, skl, ct, ctl, ss1, &l1);
    int r2 = kem_dec(sk, skl, ct_bad, ctl, ss2, &l2);
    VALGRIND_MAKE_MEM_DEFINED(ss1, sslen);
    VALGRIND_MAKE_MEM_DEFINED(ss2, sslen);
    printf("r=(%d,%d) valid=%d tampered=%d\n", r1, r2,
           memcmp(ss0, ss1, sslen) == 0, memcmp(ss0, ss2, sslen) == 0);
    return (r1 == 0 && r2 == 0 && memcmp(ss0, ss1, sslen) == 0 && memcmp(ss0, ss2, sslen) != 0) ? 0 : 1;
}
EOF
    run_vg() { # binary select_line
        valgrind --error-limit=no --num-callers=2 "$1" >"$1.out" 2>"$1.vg" || bad "valgrind run failed on $1"
        awk '/Conditional jump or move|Use of uninitialised value/ { k = 1; next }
             k && /(at|by) 0x/ { s = $0; sub(/.*\(/, "", s); sub(/\).*/, "", s); sub(/.*\//, "", s); print s; k = 0 }' "$1.vg" >"$1.sites"
        echo "sel=$(grep -c "^KEM_AlgorithmInstance\.c:$2\$" "$1.sites") pke=$(grep -c '^pke\.c:' "$1.sites") $(cat "$1.out")"
    }
    for L in 128 256 512; do
        D="$O/FPGA/ZEN_$L/software/ZEN_swift_$L"
        "$CL" -I"$D" -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -g -w "$scratch/drv.c" \
            "$D/auxfunc.c" "$D/drng.c" "$D/sample.c" "$D/ntt.c" "$D/poly.c" "$D/symmetric.c" "$D/pke.c" "$D/KEM_AlgorithmInstance.c" \
            -o "$scratch/fpga_${L}_cl" || bad "fpga $L clang build failed"
        gcc -I"$D" -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -g -w "$scratch/drv.c" \
            "$D/auxfunc.c" "$D/drng.c" "$D/sample.c" "$D/ntt.c" "$D/poly.c" "$D/symmetric.c" "$D/pke.c" "$D/KEM_AlgorithmInstance.c" \
            -o "$scratch/fpga_${L}_gc" || bad "fpga $L gcc build failed"
        cp "$D/KEM_AlgorithmInstance.c" "$scratch/fpga_${L}_bar.c"
        sed -i 's/mask = ((mask | (0u - mask)) >> 31);/& __asm__ volatile("" : "+r"(mask));/' "$scratch/fpga_${L}_bar.c"
        "$CL" -I"$D" -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -g -w "$scratch/drv.c" \
            "$D/auxfunc.c" "$D/drng.c" "$D/sample.c" "$D/ntt.c" "$D/poly.c" "$D/symmetric.c" "$D/pke.c" "$scratch/fpga_${L}_bar.c" \
            -o "$scratch/fpga_${L}_br" || bad "fpga $L barrier build failed"
        rc=$(run_vg "$scratch/fpga_${L}_cl" 143)
        rg=$(run_vg "$scratch/fpga_${L}_gc" 143)
        rb=$(run_vg "$scratch/fpga_${L}_br" 143)
        echo "valgrind FPGA/ZEN_$L: clang=[$rc] | gcc=[$rg] | barrier=[$rb]"
        case $rc in sel=0*) bad "FPGA $L clang missed select" ;; *"pke=0 "*) bad "FPGA $L missed pke" ;; esac
        case $rg in sel=0*) ;; *) bad "FPGA $L gcc unexpected select" ;; esac
        case $rb in sel=0*) ;; *) bad "FPGA $L barrier unexpected select" ;; esac
    done
    for L in 128 256 512; do
        D="$O/ARM CortexM-4/ZEN_$L/crypto_kem/ZEN-$L/ref"
        C="$O/ARM CortexM-4/ZEN_$L/common"
        sl=158; [ "$L" = 512 ] && sl=159
        gcc -I"$D" -I"$C" -O3 -std=c99 -g -w "$scratch/drv.c" \
            "$C/auxfunc.c" "$C/drng.c" "$D/sample.c" "$D/ntt.c" "$D/poly.c" "$D/symmetric.c" "$D/pke.c" "$D/KEM_AlgorithmInstance.c" \
            -o "$scratch/m4ref_${L}_gc" || bad "m4ref $L gcc build failed"
        "$CL" -I"$D" -I"$C" -O3 -std=c99 -g -w "$scratch/drv.c" \
            "$C/auxfunc.c" "$C/drng.c" "$D/sample.c" "$D/ntt.c" "$D/poly.c" "$D/symmetric.c" "$D/pke.c" "$D/KEM_AlgorithmInstance.c" \
            -o "$scratch/m4ref_${L}_cl" || bad "m4ref $L clang build failed"
        cp "$D/KEM_AlgorithmInstance.c" "$scratch/m4ref_${L}_bar.c"
        sed -i 's/mask = ((mask | (0u - mask)) >> 31);/& __asm__ volatile("" : "+r"(mask));/' "$scratch/m4ref_${L}_bar.c"
        "$CL" -I"$D" -I"$C" -O3 -std=c99 -g -w "$scratch/drv.c" \
            "$C/auxfunc.c" "$C/drng.c" "$D/sample.c" "$D/ntt.c" "$D/poly.c" "$D/symmetric.c" "$D/pke.c" "$scratch/m4ref_${L}_bar.c" \
            -o "$scratch/m4ref_${L}_br" || bad "m4ref $L barrier build failed"
        rg=$(run_vg "$scratch/m4ref_${L}_gc" "$sl")
        rc=$(run_vg "$scratch/m4ref_${L}_cl" "$sl")
        rb=$(run_vg "$scratch/m4ref_${L}_br" "$sl")
        echo "valgrind M4-ref/ZEN_$L: clang=[$rc] | gcc=[$rg] | barrier=[$rb]"
        case $rg in sel=0*) ;; *) bad "m4ref $L gcc unexpected select" ;; esac
        case $rg in *"pke=0 "*) bad "m4ref $L gcc missed f2 load taint" ;; esac
        case $rc in sel=0*) bad "m4ref $L clang missed select" ;; *"pke=0 "*) bad "m4ref $L clang missed f2 load taint" ;; esac
        case $rb in sel=0*) ;; *) bad "m4ref $L barrier unexpected select" ;; esac
    done
else
    echo "valgrind: unavailable (skipped live taint check; source and disassembly checks passed)"
fi

echo "ATTACK $id CONFIRMED: kem-41-3 extends to 9 more t2[idx] trees, 3 Cortex-M4 ref/ wrap-syndrome f2-load trees, and 18 more qinv sites (9 C + 9 ASM, 24/24 trees total); kem-41-9 extends to all 18 platform wrappers under Clang (including FPGA software's default CC=clang)"
exit 0
