#!/bin/sh
# hash-23-2: ROL64(a, 0) in the reference Qilinf shifts a 64-bit value by 64.
# Clang LTO builds tuned for AMD Zen 3-5 then return wrong, colliding digests.
# Controls: GCC -O2, and the same Clang flags with the shift counts masked.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-23-2
REF=hash-23/QILIN/Implementations/Reference_Implementation
MAN=hash-23/kat.sha256
[ "$(uname -m)" = x86_64 ] || { echo "SKIP $ID: needs an x86-64 host"; exit 77; }
for t in gcc sha256sum; do
    command -v $t >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done
[ -f "$MAN" ] || { echo "NOT CONFIRMED $ID: $MAN missing"; exit 1; }
for inst in QILIN-512 QILIN-768 QILIN-1024; do
    d=$REF/$inst
    grep -qF '#define ROL64(a, offset) ((((uint64_t)a) << (offset)) | (((uint64_t)a) >> (64-(offset))))' "$d/CryptHash_AlgorithmInstance.h" &&
    grep -qF 'const int m[28]= {0, 0, 0, 0, 0, 0, 1, 39,' "$d/CryptHash_AlgorithmInstance.c" &&
    grep -qF 'y[j][i]=y[n1[j-7]][i]^ROL64(y[n2[j-7]][i],m[j-7]);' "$d/CryptHash_AlgorithmInstance.c" ||
    { echo "NOT CONFIRMED $ID: cited source lines changed in $inst"; exit 1; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

CL=
printf 'int f(void){return 0;}\n' > "$tmp/t.c"
for c in ${CLANG:-} clang clang-22 clang-21 clang-20 clang-19 clang-18; do
    command -v "$c" >/dev/null 2>&1 || continue
    case $("$c" -dumpmachine 2>/dev/null) in x86_64*) ;; *) continue ;; esac
    "$c" -O2 -flto -fPIC -shared "$tmp/t.c" -o "$tmp/t.so" 2>/dev/null || continue
    CL=$c; break
done
[ -n "$CL" ] || { echo "SKIP $ID: no x86-64 Clang with LTO linking found (set CLANG=)"; exit 77; }

# Driver: "kat" runs the submitted (static) KAT_2_12 generator; otherwise hash
# A = 0^rate and B = A with byte 8 = ff, and count single-byte changes of A
# that leave the digest unchanged.
cat > "$tmp/drv.c" <<'EOC'
#define main iccs_kat_main
#include "KAT_CryptHash.c"
#undef main
int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "kat") == 0)
        return gen_KAT_2_12(ALGORITHM_INSTANCE, DIGEST_BIT_LENGTH);
    int bits = DIGEST_BIT_LENGTH, rb = (3136 - 2 * bits) / 8, ob = bits / 8, inert = 0;
    unsigned char a[264] = {0}, b[264] = {0}, m[264], da[128], db[128], d[128];
    b[8] = 0xff;
    CryptHash(bits, a, (unsigned long long)rb * 8, da);
    CryptHash(bits, b, (unsigned long long)rb * 8, db);
    for (int p = 0; p < rb; p++) {
        memset(m, 0, sizeof m); m[p] = 0xff;
        CryptHash(bits, m, (unsigned long long)rb * 8, d);
        inert += memcmp(d, da, ob) == 0;
    }
    printf("%d %d %d\n", memcmp(da, db, ob) == 0, inert, rb);
    return 0;
}
EOC

# run <label> <inst> <srcdir> <cc> <flags...>: prints "kat coll inert rate"
run() {
    lab=$1; inst=$2; src=$3; cc=$4; shift 4
    b=$tmp/$lab-$inst; mkdir -p "$b"
    "$cc" "$@" -fPIC -shared -I"$src" "$src/CryptHash_AlgorithmInstance.c" -o "$b/lib.so" 2>"$b/err" || { echo "build-failed"; return; }
    gcc -O1 -I"$src" -c "$tmp/drv.c" -o "$b/drv.o" 2>>"$b/err" &&
    gcc -O1 -I"$src" -c "$src/drng.c" -o "$b/drng.o" 2>>"$b/err" &&
    gcc "$b/drv.o" "$b/drng.o" "$b/lib.so" -Wl,-rpath,"$b" -o "$b/run" 2>>"$b/err" || { echo "build-failed"; return; }
    (cd "$b" && ./run kat >/dev/null 2>&1)
    h=$(sed 's/\r//; s/[ 	]*$//' "$b/output/KAT_2_12_$inst.txt" 2>/dev/null | grep -v '^$' | sha256sum | cut -d' ' -f1)
    want=$(grep " $inst/KAT_2_12_$inst.txt\$" "$MAN" | cut -d' ' -f1)
    [ -n "$want" ] && [ "$h" = "$want" ] && k=match || k=mismatch
    echo "$k $("$b/run")"
}

TRIG="-std=c99 -O2 -flto -mtune=znver4"
PERF="-O3 -march=x86-64 -mavx2 -mtune=znver4 -flto -fomit-frame-pointer -std=c99"
grep -qw avx2 /proc/cpuinfo 2>/dev/null && have_avx2=1 || have_avx2=0
fail=0
for inst in QILIN-512 QILIN-768 QILIN-1024; do
    P=$tmp/patched/$inst; mkdir -p "$P"; cp "$REF/$inst"/*.c "$REF/$inst"/*.h "$P/"
    sed -i 's|^#define ROL64(a, offset) .*|#define ROL64(a, offset) ((((uint64_t)(a)) << ((offset) \& 63)) \| (((uint64_t)(a)) >> ((64-(offset)) \& 63)))|' "$P/CryptHash_AlgorithmInstance.h"
    set -- $(run gcc "$inst" "$REF/$inst" gcc -std=c99 -O2);             g_k=${1:-x} g_c=${2:-x}
    set -- $(run pat "$inst" "$P" "$CL" $TRIG);                          p_k=${1:-x} p_c=${2:-x}
    set -- $(run trg "$inst" "$REF/$inst" "$CL" $TRIG);                  t_k=${1:-x} t_c=${2:-x} t_i=${3:-x} t_r=${4:-x}
    if [ "$g_k $g_c" != "match 0" ] || [ "$p_k $p_c" != "match 0" ]; then
        echo "NOT CONFIRMED $ID $inst: controls failed (gcc: $g_k/$g_c, masked: $p_k/$p_c)"; fail=1; continue
    fi
    ok=0
    if [ "$t_k $t_c" = "mismatch 1" ]; then
        echo "ATTACK $ID $inst CONFIRMED: $CL $TRIG: KAT_2_12 differs from kat.sha256; 0^$t_r and 0^8||ff||0^$((t_r - 9)) collide; $t_i of $t_r single-byte changes leave the digest unchanged"
        ok=1
    fi
    if [ $have_avx2 = 1 ]; then
        set -- $(run prf "$inst" "$REF/$inst" "$CL" $PERF);              f_k=${1:-x} f_c=${2:-x} f_i=${3:-x} f_r=${4:-x}
        if [ "$f_k $f_c" = "mismatch 1" ]; then
            echo "ATTACK $ID $inst CONFIRMED: $CL $PERF: KAT_2_12 differs; collision; $f_i of $f_r single-byte changes inert"
            ok=1
        fi
    fi
    if [ $ok = 1 ]; then
        echo "  controls $inst: gcc -O2 and masked ROL64 with the same Clang flags reproduce kat.sha256, no collision"
    else
        echo "NOT CONFIRMED $ID $inst: $CL builds gave KAT $t_k, collision $t_c"; fail=1
    fi
done
exit $fail
