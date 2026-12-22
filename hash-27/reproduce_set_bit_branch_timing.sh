#!/bin/sh
# hash-27-4: Message-copy branch in set_bit_msb_first survives GCC -O3 and
# Clang, leaking every message bit in instruction count and local timing.
#
# Checks:
#   A. Source lines across all 3 Reference Vedak instances (512/768/1024),
#      AVX2/AVX-512 streaming controls (no set_bit_msb_first), and zero
#      shipped Makefiles in Vedak/.
#   B. Valgrind Memcheck taint on Reference Vedak-512 (4096-bit message):
#      cj=1 at set_bit_msb_first under gcc -O3 (and clang -O3/-O2 if a host
#      clang is installed), vs cj=0 under gcc -O2 and a branchless-patched
#      gcc -O3 control (which keeps S_BOX_8 from hash-27-1 intact and matches
#      digests bit-for-bit).
#   C. Valgrind Callgrind single-call CryptHash instruction counts on 4096-bit
#      messages of Hamming weight w in {0, 1024, 2048, 3072, 4096}: exact
#      -1 inst/bit slope under gcc -O3 (and clang -O3 if present) vs 0 slope
#      under gcc -O2, clang -O2 (2-vs-2 arm symmetry despite cj=1), and
#      branchless-patched controls.
#   D. Local timing summary (4096-byte messages, all-zero vs random and
#      p=0.125 vs p=0.875) printed for information, isolating the branch
#      timing from S_BOX_8 via the branchless-patched control.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-27-4
ref=hash-27/Vedak/Implementations/Reference_Implementation
opt=hash-27/Vedak/Implementations/Optimized_Implementation
add=hash-27/Vedak/Implementations/Additional_Implementation

for t in gcc valgrind awk sed grep; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }
done
echo '#include <valgrind/memcheck.h>' | gcc -E -x c - >/dev/null 2>&1 ||
    { echo "SKIP $id: valgrind/memcheck.h unavailable"; exit 77; }
[ -d "$ref/Vedak-512" ] || { echo "SKIP $id: $ref/Vedak-512 missing"; exit 77; }

bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

# --- A. Source verification across all 3 Reference instances + AVX2/AVX-512 controls ---
for b in 512 768 1024; do
    f="$ref/Vedak-$b/CryptHash_AlgorithmInstance.c"
    [ -f "$f" ] || bad "$f missing"
    l_fn=$(grep -nF 'static void set_bit_msb_first(u8* buf, size_t bit_index, int bit)' "$f" | cut -d: -f1)
    l_br=$(grep -nF 'if (bit) buf[bit_index >> 3] |= mask;' "$f" | cut -d: -f1)
    l_el=$(grep -nF 'else     buf[bit_index >> 3] &= (u8)~mask;' "$f" | cut -d: -f1)
    l_lp=$(grep -nF 'set_bit_msb_first(padded, i, get_bit_msb_first(msg, i));' "$f" | cut -d: -f1)
    [ -n "$l_fn" ] && [ -n "$l_br" ] && [ -n "$l_el" ] && [ -n "$l_lp" ] ||
        bad "Reference Vedak-$b source differs from archive"
    echo "A. Reference Vedak-$b: set_bit_msb_first at :$l_fn (branch :$l_br/:$l_el), copy loop at :$l_lp"
done

for tree_name in Optimized Additional; do
    for b in 512 768 1024; do
        f="hash-27/Vedak/Implementations/${tree_name}_Implementation/Vedak-$b/CryptHash_AlgorithmInstance.c"
        [ -f "$f" ] || bad "$f missing"
        if grep -qF 'set_bit_msb_first' "$f"; then
            bad "$tree_name Vedak-$b unexpectedly contains set_bit_msb_first"
        fi
        grep -qF 'pad10x1_bit_level' "$f" && grep -qF 'memcpy(' "$f" ||
            bad "$tree_name Vedak-$b missing streaming memcpy/pad10x1_bit_level control"
    done
done
n_mk=$(find hash-27/Vedak -iname '*make*' -o -iname '*.mk' | wc -l | tr -d ' ')
[ "$n_mk" -eq 0 ] || bad "expected 0 Makefiles in hash-27/Vedak, found $n_mk"
echo "A. Controls: Optimized (AVX2) and Additional (AVX-512) stream via memcpy/pad10x1_bit_level (no set_bit_msb_first); $n_mk Makefiles in Vedak/"

# --- Detect optional host Clang (skipping cross-compilers) ---
CLANG=
printf '#include <valgrind/memcheck.h>\nint main(void){return 0;}\n' > "$scratch/probe.c"
for c in clang-21 clang-20 clang-19 clang-18 clang; do
    p=$(command -v "$c" 2>/dev/null || true)
    if [ -n "$p" ] && "$p" -O2 "$scratch/probe.c" -o "$scratch/probe" 2>/dev/null && "$scratch/probe" 2>/dev/null; then
        CLANG=$p
        break
    fi
done
if [ -n "$CLANG" ]; then
    echo "Compiler: $(gcc --version | head -n 1); $($CLANG --version | head -n 1)"
else
    echo "Compiler: $(gcc --version | head -n 1); host clang not installed (skipping clang checks)"
fi

# --- Write driver and branchless-patched Vedak-512 (S_BOX_8 left intact!) ---
cat > "$scratch/drv.c" <<'EOF'
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#if defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
#define HAVE_RDTSCP 1
#else
#include <time.h>
#define HAVE_RDTSCP 0
#endif

int CryptHash(int digest_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest);

static uint64_t rng_s;
static uint64_t rnd(void) { rng_s ^= rng_s << 13; rng_s ^= rng_s >> 7; rng_s ^= rng_s << 17; return rng_s; }

static uint64_t now_ticks(void)
{
#if HAVE_RDTSCP
    unsigned aux;
    return __rdtscp(&aux);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static void fill_prob_1_8(unsigned char *m, int nb, int invert)
{
    int i;
    for (i = 0; i < nb; i++) {
        uint64_t a = rnd(), b = rnd(), c = rnd();
        unsigned char v = (unsigned char)(a & b & c); /* Pr(bit=1) = 1/8 */
        m[i] = invert ? (unsigned char)~v : v;
    }
}

static void run_pair(const char *label, int mode, int n)
{
    static unsigned char msg[4096], out[64];
    double n0 = 0, s0 = 0, q0 = 0, n1 = 0, s1 = 0, q1 = 0;
    double m0, m1, v0, v1, t;
    int i;
    rng_s = 0x243F6A8885A308D3ULL ^ ((uint64_t)mode * 0x9E3779B97F4A7C15ULL);
    for (i = 0; i < n; i++) {
        int cls = (int)(rnd() & 1);
        uint64_t t0, t1, dt;
        if (mode == 0) {
            if (cls == 0) memset(msg, 0, sizeof msg);
            else for (int k = 0; k < (int)sizeof msg; k++) msg[k] = (unsigned char)rnd();
        } else {
            fill_prob_1_8(msg, (int)sizeof msg, cls); /* cls=0: p=0.125; cls=1: p=0.875 */
        }
        t0 = now_ticks();
        CryptHash(512, msg, (unsigned long long)sizeof msg * 8ULL, out);
        t1 = now_ticks();
        dt = t1 - t0;
        if (cls == 0) { n0++; s0 += (double)dt; q0 += (double)dt * (double)dt; }
        else          { n1++; s1 += (double)dt; q1 += (double)dt * (double)dt; }
    }
    m0 = s0 / n0; m1 = s1 / n1;
    v0 = q0 / n0 - m0 * m0; if (v0 < 0) v0 = 0;
    v1 = q1 / n1 - m1 * m1; if (v1 < 0) v1 = 0;
    t = (v0 / n0 + v1 / n1) > 0 ? (m0 - m1) / sqrt(v0 / n0 + v1 / n1) : 0.0;
    printf("%s: diff %+.0f %s (Welch t %+.1f)", label, m0 - m1, HAVE_RDTSCP ? "cyc" : "ns", t);
}

int main(int argc, char **argv)
{
    static unsigned char msg[512], out[64];
    int i;
    if (argc >= 2 && !strcmp(argv[1], "taint")) {
        memset(msg, 0x5A, sizeof msg);
        VALGRIND_MAKE_MEM_UNDEFINED(msg, sizeof msg);
        CryptHash(512, msg, 4096ULL, out);
        VALGRIND_MAKE_MEM_DEFINED(out, sizeof out);
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "weight")) {
        int w = atoi(argv[2]);
        memset(msg, 0, sizeof msg);
        for (i = 0; i < w && i < 4096; i++)
            msg[i >> 3] |= (unsigned char)(1u << (7 - (i & 7)));
        CryptHash(512, msg, 4096ULL, out);
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "hash")) {
        for (i = 0; i < (int)sizeof msg; i++) msg[i] = (unsigned char)((i * 37 + 13) & 0xFF);
        CryptHash(512, msg, 4096ULL, out);
        for (i = 0; i < 64; i++) printf("%02x", out[i]);
        putchar('\n');
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "time")) {
        int n = atoi(argv[2]);
        run_pair("zero-vs-rand", 0, n);
        printf("; ");
        run_pair("p0.125-vs-p0.875", 1, n);
        printf(" (n=%d, 4096B)\n", n);
        return 0;
    }
    return 2;
}
EOF

vdir="$ref/Vedak-512"
vsrc="$vdir/CryptHash_AlgorithmInstance.c"
awk '
    /if \(bit\) buf\[bit_index >> 3\] \|= mask;/ {
        print "    buf[bit_index >> 3] = (u8)((buf[bit_index >> 3] & (u8)~mask) | ((u8)(-(bit & 1)) & mask));"
        replaced++
        next
    }
    /else     buf\[bit_index >> 3\] &= \(u8\)~mask;/ {
        dropped++
        next
    }
    { print }
    END { if (replaced != 1 || dropped != 1) exit 1 }
' "$vsrc" > "$scratch/vedak_fixed.c" || bad "failed to generate branchless Vedak-512 control"

build_v() {   # label compiler opt srcfile
    lbl=$1; cc=$2; optf=$3; sf=$4
    "$cc" "$optf" -g -w -I"$vdir" -c -o "$scratch/v_$lbl.o" "$sf" 2>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "build failed for $lbl"; }
    "$cc" "$optf" -g -w -o "$scratch/v_$lbl" "$scratch/drv.c" "$scratch/v_$lbl.o" -lm 2>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "link failed for $lbl"; }
}

build_v gcc_O3     gcc -O3 "$vsrc"
build_v gcc_O2     gcc -O2 "$vsrc"
build_v gcc_O3_fix gcc -O3 "$scratch/vedak_fixed.c"

ref_hash=$("$scratch/v_gcc_O3" hash)
for lbl in gcc_O2 gcc_O3_fix; do
    h=$("$scratch/v_$lbl" hash)
    [ "$h" = "$ref_hash" ] || bad "digest mismatch on $lbl"
done

if [ -n "$CLANG" ]; then
    build_v clang_O3     "$CLANG" -O3 "$vsrc"
    build_v clang_O2     "$CLANG" -O2 "$vsrc"
    build_v clang_O3_fix "$CLANG" -O3 "$scratch/vedak_fixed.c"
    for lbl in clang_O3 clang_O2 clang_O3_fix; do
        h=$("$scratch/v_$lbl" hash)
        [ "$h" = "$ref_hash" ] || bad "digest mismatch on $lbl"
    done
fi

# --- B. Valgrind Memcheck taint (isolating cj at set_bit_msb_first from S_BOX_8) ---
check_taint() {   # label want_cj
    lbl=$1; want_cj=$2
    valgrind -q "$scratch/v_$lbl" taint >/dev/null 2>"$scratch/err"
    cj=$(grep -c 'Conditional jump or move depends on uninitialised value' "$scratch/err" || true)
    sbox=$(grep -c 'Use of uninitialised value' "$scratch/err" || true)
    if [ "$want_cj" -eq 1 ]; then
        [ "$cj" -eq 1 ] && grep -q 'set_bit_msb_first' "$scratch/err" ||
            { cat "$scratch/err"; bad "$lbl: expected cj=1 at set_bit_msb_first (got cj=$cj)"; }
    else
        [ "$cj" -eq 0 ] && [ "$sbox" -ge 1 ] ||
            { cat "$scratch/err"; bad "$lbl: expected cj=0 with S_BOX_8 intact (got cj=$cj sbox=$sbox)"; }
    fi
    echo "B. taint $lbl: cj=$cj (S_BOX_8 mem-index reports=$sbox)"
}

check_taint gcc_O3     1
check_taint gcc_O2     0
check_taint gcc_O3_fix 0
if [ -n "$CLANG" ]; then
    check_taint clang_O3     1
    check_taint clang_O2     1
    check_taint clang_O3_fix 0
fi

# --- C. Valgrind Callgrind single-call CryptHash instruction slope (4096-bit msg) ---
check_cg() {   # label mode ("slope" or "const")
    lbl=$1; mode=$2
    : > "$scratch/cg_$lbl"
    for w in 0 1024 2048 3072 4096; do
        ir=$(valgrind --tool=callgrind --toggle-collect=CryptHash --callgrind-out-file=/dev/null \
            "$scratch/v_$lbl" weight "$w" 2>&1 >/dev/null | sed -n 's/.*Collected : \([0-9][0-9]*\).*/\1/p')
        [ -n "$ir" ] || bad "$lbl: empty callgrind count at w=$w"
        echo "$w $ir" >> "$scratch/cg_$lbl"
    done
    awk -v lbl="$lbl" -v mode="$mode" '
        NR==1 { base = $2; prev = $2 }
        {
            w[NR] = $1; ir[NR] = $2
            if (mode == "const") {
                if ($2 != base) fail = 1
            } else {
                if ($1 < 4096 && $2 != base - $1) fail = 1
                if ($1 == 4096 && $2 != base - 4096 && $2 != base - 4097) fail = 1
            }
        }
        END {
            if (mode == "const") {
                printf "C. callgrind %-12s: constant %d instructions across w=0..4096 (slope 0)\n", lbl, base
            } else {
                printf "C. callgrind %-12s: %d - 1*w (%d at w=4096; delta %+d)\n", lbl, base, ir[NR], ir[NR] - base
            }
            if (fail) exit 1
        }
    ' "$scratch/cg_$lbl" || { cat "$scratch/cg_$lbl"; bad "$lbl: callgrind slope check ($mode) failed"; }
}

check_cg gcc_O3     slope
check_cg gcc_O2     const
check_cg gcc_O3_fix const
if [ -n "$CLANG" ]; then
    check_cg clang_O3     slope
    check_cg clang_O2     const
    check_cg clang_O3_fix const
fi

# --- D. Local cycle timing summary (info only, S_BOX_8 isolated via fix control) ---
for lbl in gcc_O3 gcc_O2 gcc_O3_fix; do
    echo "D. timing $lbl: $("$scratch/v_$lbl" time 800)"
done
if [ -n "$CLANG" ]; then
    for lbl in clang_O3 clang_O2 clang_O3_fix; do
        echo "D. timing $lbl: $("$scratch/v_$lbl" time 800)"
    done
fi

echo "ATTACK $id: set_bit_msb_first branch survives gcc -O3 (and clang) with cj=1 and exact -1 inst/bit Callgrind slope, while gcc -O2 and branchless-patched controls keeping S_BOX_8 intact have cj=0 and 0 slope: CONFIRMED"
exit 0
