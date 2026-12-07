#!/bin/sh
# kem-38: init_comb_table publishes COMB_TABLE before its rows exist, so two first
# decapsulations that overlap in one process crash.  Builds the reference UVW-KEM-128 with the
# CMake flags (-O3 -flto -funroll-all-loops) and the ICCS get_random_number serialised.  Each
# trial is a fresh process whose two threads call kem_dec at once.  The default run slows only
# the 10-byte row allocations (a -Wl,--wrap=malloc delay of 5 us; no code is changed) so that the
# calls overlap; NGCC_LONG=1 also measures the unmodified build's rate.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-38-11
drv=$here/reproduce_comb_table_race.c
I=kem-38/Implementations
D=$I/Reference_Implementation/UVW-KEM-128
[ -f "$drv" ] || { echo "NOT CONFIRMED $id: missing $drv"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }
[ "$(nproc 2>/dev/null || echo 1)" -ge 2 ] || { echo "SKIP $id: needs at least two CPUs"; exit 77; }

fail=0
need() { grep -qF "$2" "$1" || { echo "NOT CONFIRMED $id: source changed: $1: $2"; fail=1; }; }
for t in Reference_Implementation Optimized_Implementation; do
    for v in 128 256 512; do
        f=$I/$t/UVW-KEM-$v/src/list_decoding.c
        need "$f" 'static gf_elem_t **COMB_TABLE = NULL;'
        need "$f" 'if (comb_initialized) return;'
        need "$f" 'COMB_TABLE = (gf_elem_t **)malloc(POLY_X_SIZE * sizeof(gf_elem_t *));'
        need "$f" 'COMB_TABLE[i] = (gf_elem_t *)malloc((RS_M + 1) * sizeof(gf_elem_t));'
    done
done
[ $fail -eq 0 ] || exit 1
echo "source: COMB_TABLE is assigned before its rows in all 6 list_decoding.c"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
cat >"$tmp/slow_malloc.c" <<'EOF'
#define _POSIX_C_SOURCE 200809L
#include <stddef.h>
#include <time.h>
void *__real_malloc(size_t);
void *__wrap_malloc(size_t n)
{
    if (n == 10) { /* (RS_M + 1) * sizeof(gf_elem_t): one COMB_TABLE row */
        struct timespec a, b;
        clock_gettime(CLOCK_MONOTONIC, &a);
        do clock_gettime(CLOCK_MONOTONIC, &b);
        while ((b.tv_sec - a.tv_sec) * 1000000000L + (b.tv_nsec - a.tv_nsec) < 5000);
    }
    return __real_malloc(n);
}
EOF
CF="-std=gnu99 -Wall -Wextra -pedantic -O3 -funroll-all-loops -Iinclude"
SRC="src/KEM_AlgorithmInstance.c src/gf_math.c src/auxfunc.c src/list_decoding.c src/uvw_constants.c"
# the ICCS drng.c is compiled without LTO so that --wrap=get_random_number applies
(cd "$D" && gcc $CF -c -o "$tmp/drng.o" src/drng.c && gcc $CF -c -o "$tmp/slow.o" "$tmp/slow_malloc.c" &&
    gcc $CF -flto -o "$tmp/plain" "$drv" $SRC "$tmp/drng.o" -Wl,--wrap=get_random_number -lpthread &&
    gcc $CF -flto -o "$tmp/slow" "$drv" $SRC "$tmp/drng.o" "$tmp/slow.o" -Wl,--wrap=get_random_number \
        -Wl,--wrap=malloc -lpthread) >"$tmp/log" 2>&1 || { cat "$tmp/log"; echo "NOT CONFIRMED $id: build failed"; exit 1; }

get() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }
c1=$("$tmp/slow" cold 10 1 2>/dev/null)
c2=$("$tmp/slow" warm 10 2 2>/dev/null)
r=$("$tmp/slow" cold 30 2 2>"$tmp/err")
segv=$(grep -c "signal 11" "$tmp/err")
echo "slowed rows, controls: $c1 | $c2"
echo "slowed rows, two cold threads: $r (SIGSEGV: $segv)"
if [ "$(get "$c1" killed)$(get "$c1" wrong_key)$(get "$c2" killed)$(get "$c2" wrong_key)" != "0000" ]; then
    echo "NOT CONFIRMED $id: controls failed"; exit 1
fi
if [ "$segv" -ge 1 ]; then
    echo "ATTACK $id UVW-KEM-128 CONFIRMED: with the row allocations slowed, $segv of 30 processes whose two threads ran their first kem_dec together died with SIGSEGV; one thread, or two threads after one decapsulation, 0 of 10"
else
    echo "NOT CONFIRMED $id: no crash in 30 overlapping first decapsulations"; fail=1
fi
if [ "${NGCC_LONG:-0}" = 1 ]; then
    r=$("$tmp/plain" cold 400 2 2>"$tmp/err")
    segv=$(grep -c "signal 11" "$tmp/err")
    c=$("$tmp/plain" cold 100 1 2>/dev/null)
    echo "unmodified build: two cold threads: $r (SIGSEGV: $segv) | one thread: $c"
    if [ "$(get "$c" killed)$(get "$c" wrong_key)" != "00" ]; then
        echo "NOT CONFIRMED $id: unmodified single-thread control failed"; fail=1
    elif [ "$segv" -ge 1 ]; then
        echo "ATTACK $id UVW-KEM-128-unmodified CONFIRMED: $segv of 400 processes died with SIGSEGV when two threads ran their first kem_dec together; one thread 0 of 100"
    else
        echo "NOTE $id: no crash in 400 unmodified two-thread trials (the race window is about 0.1 ms)"
    fi
fi
[ $fail -eq 0 ] || exit 1
exit 0
