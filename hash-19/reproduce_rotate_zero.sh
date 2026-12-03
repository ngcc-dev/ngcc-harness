#!/bin/sh
# hash-19-6: rotl(x, 0) in the scalar MoFang trees shifts a 64-bit value by 64.
# Clang -O2 builds of the nine scalar trees return wrong digests; in three
# optimized trees, digest words of one-block messages are plain XORs of message
# words. Controls: GCC -O2; Clang -O2 of the three SSE2 trees; masked rotl.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-19-6
B=hash-19/MoFang/Implementations
MAN=hash-19/kat.sha256
[ "$(uname -m)" = x86_64 ] || { echo "SKIP $ID: needs an x86-64 host"; exit 77; }
for t in gcc sha256sum; do
    command -v $t >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done
SCALAR="Reference_Implementation/MoFang-256 Reference_Implementation/MoFang-512 Reference_Implementation/MoFang-768
Reference_Implementation/MoFang-1024 Reference_Implementation/MoFang-256-XOF Reference_Implementation/MoFang-768-XOF
Optimized_Implementation/MoFang-256 Optimized_Implementation/MoFang-512 Optimized_Implementation/MoFang-256-XOF"
SSE2="Optimized_Implementation/MoFang-768 Optimized_Implementation/MoFang-1024 Optimized_Implementation/MoFang-768-XOF"
for t in $SCALAR; do
    f=$B/$t/CryptHash_AlgorithmInstance.c
    grep -qF 'return (x << shift) | (x >> (64 - shift));' "$f" &&
    grep -qF '{0,3,6},' "$f" && grep -qF '{0,24,48},' "$f" ||
    { echo "NOT CONFIRMED $ID: cited source lines changed in $t"; exit 1; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
CL=
printf 'int f(void){return 0;}\n' > "$tmp/t.c"
for c in ${CLANG:-} clang clang-22 clang-21 clang-20 clang-19 clang-18; do
    command -v "$c" >/dev/null 2>&1 || continue
    case $("$c" -dumpmachine 2>/dev/null) in x86_64*) ;; *) continue ;; esac
    "$c" -O2 -fPIC -shared "$tmp/t.c" -o "$tmp/t.so" 2>/dev/null || continue
    CL=$c; break
done
[ -n "$CL" ] || { echo "SKIP $ID: no x86-64 Clang found (set CLANG=)"; exit 77; }

# Driver: "kat" runs the submitted (static) KAT_2_12 generator. Otherwise, for
# 64 random one-block messages, count digest words 0, 4 and 6 (those inside the
# digest) that equal block word w XOR block word w+9 (the two key halves).
cat > "$tmp/drv.c" <<'EOC'
#define main iccs_kat_main
#include "KAT_CryptHash.c"
#undef main
int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "kat") == 0)
        return gen_KAT_2_12(ALGORITHM_INSTANCE, DIGEST_BIT_LENGTH);
    int bits = DIGEST_BIT_LENGTH, nl = bits / 64, hit = 0, tot = 0;
    unsigned char m[144], p[144], d[128];
    srand(7);
    for (int k = 0; k < 64; k++) {
        int L = 8 * (k % 140);                      /* 0..1112 bits: one 1152-bit block */
        for (int i = 0; i < 144; i++) m[i] = rand() & 0xff;
        CryptHash(bits, m, (unsigned long long)L, d);
        memset(p, 0, sizeof p); memcpy(p, m, L / 8); p[L / 8] = 0x80;
        for (int w = 0; w < nl; w += 2) {
            if (w != 0 && w != 4 && w != 6) continue;
            int eq = 1;
            for (int i = 0; i < 8; i++) eq &= d[8 * w + i] == (p[8 * w + i] ^ p[72 + 8 * w + i]);
            hit += eq; tot++;
        }
    }
    printf("%d %d\n", hit, tot);
    return 0;
}
EOC

run() { # <label> <srcdir> <inst> <cc> <flags...>: prints "kat leakhits leaktotal"
    lab=$1; src=$2; inst=$3; cc=$4; shift 4
    b=$tmp/$lab; mkdir -p "$b"
    "$cc" "$@" -fPIC -shared -I"$src" "$src/CryptHash_AlgorithmInstance.c" -o "$b/lib.so" 2>"$b/err" &&
    gcc -O1 -I"$src" -c "$tmp/drv.c" -o "$b/drv.o" 2>>"$b/err" &&
    gcc -O1 -I"$src" -c "$src/drng.c" -o "$b/drng.o" 2>>"$b/err" &&
    gcc "$b/drv.o" "$b/drng.o" "$b/lib.so" -Wl,-rpath,"$b" -o "$b/run" 2>>"$b/err" || { echo "build-failed"; return; }
    (cd "$b" && ./run kat >/dev/null 2>&1)
    name=$(sed -n 's/^#define ALGORITHM_INSTANCE "\(.*\)".*/\1/p' "$src/CryptHash_AlgorithmInstance.h" | tr -d '\r')
    h=$(sed 's/\r//; s/[ 	]*$//' "$b/output/KAT_2_12_$name.txt" 2>/dev/null | grep -v '^$' | sha256sum | cut -d' ' -f1)
    want=$(grep " $inst/KAT_2_12_$name.txt\$" "$MAN" | cut -d' ' -f1)
    [ -n "$want" ] && [ "$h" = "$want" ] && k=match || k=mismatch
    echo "$k $("$b/run")"
}

fail=0; n=0
for t in $SCALAR $SSE2; do
    inst=${t#*/}; tier=${t%%_*}; n=$((n + 1))
    set -- $(run g$n "$B/$t" "$inst" gcc -std=c99 -O2);  gk=${1:-x} gh=${2:-x}
    set -- $(run c$n "$B/$t" "$inst" "$CL" -std=c99 -O2); ck=${1:-x} chit=${2:-x} ctot=${3:-x}
    case " $SSE2 " in
    *" $t "*)
        if [ "$gk $ck" = "match match" ]; then echo "  control $tier $inst (SSE2 rotl128): gcc -O2 and $CL -O2 both reproduce kat.sha256"
        else echo "NOT CONFIRMED $ID: SSE2 control $tier $inst gave gcc $gk, clang $ck"; fail=1; fi ;;
    *)
        if [ "$gk" != match ]; then echo "NOT CONFIRMED $ID: gcc -O2 control $tier $inst does not reproduce kat.sha256"; fail=1
        elif [ "$ck" = mismatch ]; then
            msg="$CL -O2 digests differ from kat.sha256 (gcc -O2 matches)"
            [ "$chit" != 0 ] && msg="$msg; digest words 0/4/6 equal XORs of message words in $chit of $ctot checks"
            echo "ATTACK $ID $tier $inst CONFIRMED: $msg"
        else echo "NOT CONFIRMED $ID $tier $inst: $CL -O2 reproduces kat.sha256"; fail=1; fi ;;
    esac
done
# masked-rotation control on one reference and one optimized tree
for t in Reference_Implementation/MoFang-512 Optimized_Implementation/MoFang-512; do
    P=$tmp/patched/$t; mkdir -p "$P"; cp "$B/$t"/*.c "$B/$t"/*.h "$P/"
    sed -i 's|return (x << shift) \| (x >> (64 - shift));|return (x << (shift \& 63)) \| (x >> ((64 - shift) \& 63));|' "$P/CryptHash_AlgorithmInstance.c"
    n=$((n + 1)); set -- $(run p$n "$P" MoFang-512 "$CL" -std=c99 -O2)
    if [ "${1:-x} ${2:-x}" = "match 0" ]; then echo "  control ${t%%_*} MoFang-512 with rotation counts masked: $CL -O2 reproduces kat.sha256, no message words in the digest"
    else echo "NOT CONFIRMED $ID: masked control ${t%%_*} gave ${1:-x} ${2:-x}"; fail=1; fi
done
exit $fail
