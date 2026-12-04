#!/bin/sh
# sign-24-7: when one Merkle group fails, the optimized Sigurd-128 and
# Sigurd-512 verifiers return without joining the worker threads of the later
# groups, so every such rejected signature leaves thread stacks mapped.
#
# Checks the join loop in both optimized trees and the Makefile's OPT_CFLAGS,
# then builds each tree in a temporary directory with those flags (no
# sanitizer; skipped without AVX2) and runs reproduce_unjoined_threads.c,
# which calls only the public API from one thread. Control: verifications of
# the genuine signature must all be accepted and leave VmSize unchanged (less
# than one thread stack). Test: the same signature with every opened e_hat
# value altered must be rejected every time and grow VmSize by at least 90%
# of (total_groups - 1) default thread stacks per call. The genuine signature
# on another message is shown as an ordinary rejection, without a pass
# criterion. The genuine signature must still verify afterwards.
#
# Sigurd-128 is then run under an address-space limit of its VmSize plus 1 GiB:
# a 256 MiB allocation must succeed before, and fail after, 200 rejected
# verifications, and the genuine signature must still verify.
#
# Crash step, Sigurd-128, only with NGCC_LONG=1 because it loads every CPU:
# while nproc + 6 busy loops load the CPUs, 20 forked
# processes in turn each verify the altered signature 30 times, and after each
# call clear a 256 KiB local array, sleep 200 us and read it back, as ordinary
# caller code reuses the stack. Control: the same with the genuine signature,
# which must give no fault and no wrong verdict. The test must give at least
# one SIGSEGV in a thread other than the main thread to be reported as
# confirmed; the count depends on scheduling, so a run without one is shown
# for information and does not fail the witness.
#
# If GCC's AddressSanitizer works, a sanitizer build of Sigurd-128 run with
# detect_stack_use_after_return=1 is shown for information; whether it reports
# depends on thread timing. Runs in about a minute, mostly building.
#
# Exit status: 0 confirmed; 1 a check, build or control failed; 77 gcc or AVX2
# missing.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-24-7: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-24-7: $1"; exit 1; }

top=sign-24/Implementations
driver=$here/reproduce_unjoined_threads.c
[ -f "$driver" ] || bad "driver not found"
optflags='-std=c99 -O3 -DNDEBUG -Wall -Wextra -mavx2 -march=native -mtune=native -flto -fomit-frame-pointer -funroll-loops -falign-functions=32 -falign-loops=32 -fno-semantic-interposition -pthread'
[ ! -f "$top/Makefile" ] || grep -Fxq "OPT_CFLAGS := $optflags" "$top/Makefile" || bad "Makefile differs from the archive"
for l in 128 512; do
    f=$top/Optimized_Implementation/Sigurd-$l/sig_core.c
    grep -Fq 'if (pthread_create(&threads[i], NULL, merkle_verify_group_thread, &tasks[i]) == 0)' "$f" &&
        [ "$(grep -F -A5 'pthread_join(threads[i], NULL);' "$f" | tr -d ' \r\n')" = 'pthread_join(threads[i],NULL);}if(!tasks[i].success){return0;}' ] ||
        bad "optimized Sigurd-$l join loop differs from the archive"
done
echo 'source: in both optimized trees the join loop in Commitment_Open_Verifier_Raw is "pthread_join(threads[i], NULL); } if (!tasks[i].success) { return 0;"'
if ! gcc -march=native -dM -E -x c /dev/null 2>/dev/null | grep -q '__AVX2__'; then
    echo 'SKIP sign-24-7: the CPU lacks AVX2, which the optimized flags require'
    exit 77
fi

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for l in 128 512; do
    d=$top/Optimized_Implementation/Sigurd-$l
    (gcc -O2 -std=gnu11 -w -I"$d" -pthread -c -o "$scratch/d$l.o" "$driver" &&
        gcc $optflags -w -I"$d" -o "$scratch/t$l" "$scratch/d$l.o" "$d/SIG_AlgorithmInstance.c" \
            "$d/sig_core.c" "$d/rsencode.c" "$d/rsencode_common.c" "$d/auxfunc.c" "$d/drng.c" -lm) \
        >"$scratch/cc" 2>&1 || { cat "$scratch/cc"; bad "optimized Sigurd-$l build failed"; }
done

for l in 128 512; do
    case $l in 128) n=100 g=2 ;; 512) n=10 g=8 ;; esac
    out=$("$scratch/t$l" leak "$n") || bad "Sigurd-$l run failed"
    printf '%s\n' "$out" | sed "s/^/Sigurd-$l: /"
    stack=$(printf '%s\n' "$out" | sed -n 's/^total_groups=[0-9]*, default thread stack \([0-9]*\) KiB$/\1/p')
    ctl=$(printf '%s\n' "$out" | sed -n "s/^control: genuine signature accepted $n\\/$n, VmSize \\([-+][0-9]*\\) KiB.*/\\1/p")
    tst=$(printf '%s\n' "$out" | sed -n "s/^test: opened values altered rejected $n\\/$n, VmSize +\\([0-9]*\\) KiB.*/\\1/p")
    [ -n "$stack" ] && [ -n "$ctl" ] && [ "${ctl#[-+]}" -lt "$stack" ] ||
        bad "Sigurd-$l control failed"
    printf '%s\n' "$out" | grep -Fxq 'after: genuine signature accepted' || bad "Sigurd-$l genuine signature rejected afterwards"
    [ -n "$tst" ] || bad "Sigurd-$l altered signatures not all rejected"
    want=$((9 * (g - 1) * n * stack / 10))
    [ "$tst" -ge "$want" ] || bad "Sigurd-$l VmSize grew by $tst KiB, expected at least $want"
    echo "ATTACK sign-24-7 Sigurd-$l CONFIRMED: $n rejected verifications left $((tst / stack)) thread stacks of $((stack / 1024)) MiB mapped ($((g - 1)) per call); $n genuine verifications left none"
done

out=$("$scratch/t128" exhaust 200) || bad "Sigurd-128 exhaust run failed"
echo "Sigurd-128: $out"
case "$out" in
    *'256 MiB malloc before ok; 200/200 rejected;'*'256 MiB malloc after failed; genuine signature afterwards accepted') ;;
    *) bad "Sigurd-128 address-space exhaustion not shown" ;;
esac
echo 'ATTACK sign-24-7 Sigurd-128 CONFIRMED: under an address-space limit of VmSize + 1 GiB, 200 rejected signatures leave no room for a 256 MiB allocation that succeeded before; Sigurd still verifies'

if [ "${NGCC_LONG:-0}" = 1 ]; then
    cpus=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null)
    case "$cpus" in '' | *[!0-9]*) cpus=4 ;; esac
    busy=
    i=0
    while [ "$i" -lt $((cpus + 6)) ]; do
        sh -c 'while :; do :; done' &
        busy="$busy $!"
        i=$((i + 1))
    done
    trap 'kill $busy 2>/dev/null; rm -rf -- "$scratch"' EXIT HUP INT TERM
    ctl=$("$scratch/t128" crash 20 30 genuine)
    tst=$("$scratch/t128" crash 20 30)
    kill $busy 2>/dev/null
    wait 2>/dev/null
    busy=
    echo "Sigurd-128 under load, control: $ctl"
    echo "Sigurd-128 under load, test: $tst"
    [ "$ctl" = 'crash: genuine signature, 20 processes x 30 calls: SIGSEGV in a worker thread 0, in the main thread 0, wrong verdict 0, other abnormal exit 0' ] ||
        bad "Sigurd-128 crash control failed"
    set -- $(printf '%s\n' "$tst" | sed -n 's/^crash: altered signature, 20 processes x 30 calls: SIGSEGV in a worker thread \([0-9]*\), in the main thread \([0-9]*\), wrong verdict \([0-9]*\), other abnormal exit \([0-9]*\)$/\1 \2 \3 \4/p')
    [ $# = 4 ] || bad "Sigurd-128 crash step unexpected output"
    [ "$3" = 0 ] || bad "Sigurd-128 an altered signature was accepted"
    if [ "$1" -gt 0 ]; then
            echo "ATTACK sign-24-7 Sigurd-128 CONFIRMED: $1 of 20 processes verifying the altered signature died of SIGSEGV in an unjoined worker thread after the caller reused its stack; 0 of 20 with the genuine signature"
    else
        echo 'info sign-24-7 Sigurd-128 crash step: no worker-thread SIGSEGV in this run; it depends on scheduling'
    fi

else
    echo 'info Sigurd-128 crash step under CPU load skipped (set NGCC_LONG=1)'
fi

printf 'int main(void){return 0;}\n' >"$scratch/a.c"
if gcc -fsanitize=address -o "$scratch/a" "$scratch/a.c" >/dev/null 2>&1 && "$scratch/a"; then
    d=$top/Optimized_Implementation/Sigurd-128
    if gcc -std=gnu11 -O3 -DNDEBUG -mavx2 -march=native -pthread -g -fno-omit-frame-pointer -fsanitize=address -w \
        -I"$d" -o "$scratch/asan" "$driver" "$d/SIG_AlgorithmInstance.c" "$d/sig_core.c" "$d/rsencode.c" \
        "$d/rsencode_common.c" "$d/auxfunc.c" "$d/drng.c" -lm >"$scratch/cc" 2>&1; then
        ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=1 "$scratch/asan" asan 200 >"$scratch/asan.out" 2>&1
        if grep -q 'AddressSanitizer: stack-use-after-return' "$scratch/asan.out"; then
            echo 'info Sigurd-128 AddressSanitizer (detect_stack_use_after_return=1):'
            grep -E 'ERROR: AddressSanitizer|^(READ|WRITE) of|^    #[01] |is located in stack|<==' "$scratch/asan.out" | head -7 |
                sed 's/^==[0-9]*==//; s/ at pc 0x[0-9a-f]* bp 0x[0-9a-f]* sp 0x[0-9a-f]*//; s/ 0x[0-9a-f]* in / in /; s/on address 0x[0-9a-f]*/on an address/; s/at 0x[0-9a-f]* thread/at an address, thread/; s/^Address 0x[0-9a-f]*/An address/' |
                sed "s|$PWD/||"
        else
            echo "info Sigurd-128 AddressSanitizer: no stack-use-after-return report in this run ($(tail -1 "$scratch/asan.out")); it depends on thread timing"
        fi
    else
        echo 'info Sigurd-128 AddressSanitizer build failed; skipped'
    fi
else
    echo 'info AddressSanitizer unavailable; sanitizer step skipped'
fi
exit 0
