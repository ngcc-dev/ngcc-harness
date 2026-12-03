#!/bin/sh
# hash-16-2: in the optimized LLH-1024 tree, rotl128x4_consts_t is 72 bytes,
# so SHIFTROWS_AVX512[1..5] are not 64-byte aligned, yet the AVX-512 path loads
# them with _mm512_load_si512. Clang emits vmovdqa64 at those addresses, which
# faults. The AVX-512 path is selected at run time unless LLH_FORCE_AVX2=1.
# On any x86-64 host the witness checks the layout and the Clang machine code;
# on an AVX-512 host it also runs the builds. Control: -DLLH_FORCE_AVX2=1 and
# the reference implementation.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-16-2
IMPL="hash-16/LLH/Implementations and Test_Vectors/LLH_C/API_CryptHash/Implementations"
OPT="$IMPL/Optimized_Implementation/LLH-1024"
REF="$IMPL/Reference_Implementation/LLH-1024"
[ "$(uname -m)" = x86_64 ] || { echo "SKIP $ID: needs an x86-64 host"; exit 77; }
for t in gcc objdump; do command -v $t >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }; done
C="$OPT/llh_core.c"
[ "$(sed -n 723p "$C" | tr -d ' ')" = "uint64_tcounts[8];" ] &&
[ "$(sed -n 724p "$C" | tr -d ' ')" = "__mmask8select_high;" ] &&
[ "$(sed -n 741p "$C")" = "static const ALIGN64 rotl128x4_consts_t SHIFTROWS_AVX512[6] = {" ] &&
[ "$(sed -n 865p "$C" | tr -d ' ')" = "_mm512_load_si512((constvoid*)rot->counts);" ] &&
grep -qF '#define LLH_FORCE_AVX2 0' "$C" ||
{ echo "NOT CONFIRMED $ID: cited source lines changed"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
CL=
printf 'int f(void){return 0;}\n' > "$tmp/t.c"
for c in ${CLANG:-} clang clang-22 clang-21 clang-20 clang-19 clang-18; do
    command -v "$c" >/dev/null 2>&1 || continue
    case $("$c" -dumpmachine 2>/dev/null) in x86_64*) ;; *) continue ;; esac
    "$c" -O2 -c "$tmp/t.c" -o "$tmp/t.o" 2>/dev/null || continue
    CL=$c; break
done
[ -n "$CL" ] || { echo "SKIP $ID: no x86-64 Clang found (set CLANG=)"; exit 77; }

# 1. layout of the submitted table (the probe includes the unmodified source)
cat > "$tmp/probe.c" <<'EOC'
#include "CryptHash_AlgorithmInstance.c"
#include <stdio.h>
int main(void)
{
    printf("%zu", sizeof(rotl128x4_consts_t));
    for (int k = 0; k < 6; k++) printf(" %u", (unsigned)((uintptr_t)&SHIFTROWS_AVX512[k] % 64));
    printf("\n");
    return 0;
}
EOC
gcc -O2 -mavx2 -I"$OPT" "$tmp/probe.c" -o "$tmp/probe" 2>"$tmp/err" || { echo "NOT CONFIRMED $ID: probe build failed"; exit 1; }
layout=$("$tmp/probe")
[ "$layout" = "72 0 8 16 24 32 40" ] || { echo "NOT CONFIRMED $ID: layout '$layout'"; exit 1; }

# 2. builds: reference, Clang and GCC with runtime dispatch, Clang forced AVX2
cat > "$tmp/main.c" <<'EOC'
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include "CryptHash_AlgorithmInstance.h"
int main(int argc, char **argv)
{
    unsigned long long bits = strtoull(argv[1], 0, 10);
    unsigned char m[512], d[128];
    for (int i = 0; i < 512; i++) m[i] = (unsigned char)(i * 37 + 1);
    int fd[2]; if (pipe(fd)) return 2;
    pid_t p = fork();
    if (p == 0) {
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
        int rc = CryptHash(1024, m, bits, d);
        if (rc == 0 && write(fd[1], d, 128) != 128) _exit(3);
        _exit(rc ? 4 : 0);
    }
    close(fd[1]);
    ssize_t n = read(fd[0], d, 128);
    int st; waitpid(p, &st, 0);
    if (WIFSIGNALED(st)) { printf("signal%d\n", WTERMSIG(st)); return 0; }
    if (n != 128) { printf("exit%d\n", WEXITSTATUS(st)); return 0; }
    for (int i = 0; i < 128; i++) printf("%02x", d[i]);
    printf("\n");
    return 0;
}
EOC
gcc -O2 -I"$REF" "$tmp/main.c" "$REF/CryptHash_AlgorithmInstance.c" -o "$tmp/ref" &&
"$CL" -O2 -mavx2 -I"$OPT" "$tmp/main.c" "$OPT/CryptHash_AlgorithmInstance.c" -o "$tmp/clang" &&
gcc -O2 -mavx2 -I"$OPT" "$tmp/main.c" "$OPT/CryptHash_AlgorithmInstance.c" -o "$tmp/gcc" &&
"$CL" -O2 -mavx2 -DLLH_FORCE_AVX2=1 -I"$OPT" "$tmp/main.c" "$OPT/CryptHash_AlgorithmInstance.c" -o "$tmp/forced" 2>"$tmp/err" ||
{ echo "NOT CONFIRMED $ID: build failed"; exit 1; }

# 3. Clang machine code: aligned 512-bit loads at misaligned table entries
bad=$(objdump -d --no-show-raw-insn "$tmp/clang" | grep -E 'vmovdqa64 .*<SHIFTROWS_AVX512\+0x(48|90|d8|120|168)>' | wc -l)
sym=$(nm "$tmp/clang" | awk '$3 == "SHIFTROWS_AVX512" {print $1}')
symmod=$(( 0x$sym % 64 ))
[ "$bad" -gt 0 ] && [ "$symmod" = 0 ] || { echo "NOT CONFIRMED $ID: no misaligned vmovdqa64 in the Clang build"; exit 1; }

fail=0
if grep -qw avx512f /proc/cpuinfo && grep -qw avx512dq /proc/cpuinfo && grep -qw avx512bw /proc/cpuinfo && grep -qw avx512vl /proc/cpuinfo; then
    say() { case $1 in signal*|exit*) echo "$1" ;; "$2") echo "matches reference" ;; *) echo "differs from reference" ;; esac; }
    for len in 0 8 2400; do
        r=$("$tmp/ref" $len); c=$("$tmp/clang" $len); g=$("$tmp/gcc" $len); f=$("$tmp/forced" $len)
        [ "$f" = "$r" ] || { echo "NOT CONFIRMED $ID: forced-AVX2 control differs at $len bits"; fail=1; }
        echo "  $len-bit message on AVX-512: clang: $(say "$c" "$r"); gcc: $(say "$g" "$r"); clang -DLLH_FORCE_AVX2=1: $(say "$f" "$r")"
        case $c in signal*) echo "ATTACK $ID LLH-1024 CONFIRMED: the Clang -O2 -mavx2 build terminates with $c on a $len-bit message" ;; esac
    done
else
    for len in 0 8 2400; do
        [ "$("$tmp/clang" $len)" = "$("$tmp/ref" $len)" ] && [ "$("$tmp/gcc" $len)" = "$("$tmp/ref" $len)" ] ||
        { echo "NOT CONFIRMED $ID: AVX2 path differs from reference at $len bits"; fail=1; }
    done
    echo "  no AVX-512 on this host: the AVX2 path runs and matches the reference; the crash itself is not exercised"
fi
[ $fail = 0 ] && echo "ATTACK $ID LLH-1024 CONFIRMED: sizeof(rotl128x4_consts_t) = 72, entries 1..5 at 8, 16, 24, 32, 40 mod 64; the $CL -O2 -mavx2 build has $bad vmovdqa64 loads from SHIFTROWS_AVX512+0x48..0x168 (64-byte aligned symbol), which raise #GP on the AVX-512 path"
exit $fail
