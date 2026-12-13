#!/bin/sh
# sign-24-6 extension: Sigurd signing also runs on static state.
#   reference: Commitment_Raw RS-encodes v_hat' and e_hat' through RS_encode, which stages its
#              input and output in the static g_rs_workspace (sig_core.c:55,640-745,946-947);
#   optimized: sig_sign runs Prover on the static g_cached_prover_workspace and, when the
#              caller's key is cached, on the static g_sign_state_cache (SIG_AlgorithmInstance.c:
#              71,73,515-524,541,548,558).
# Builds Sigurd-128 from both trees in a temporary directory (reference: Implementations/Makefile
# CFLAGS -std=c99 -O2; optimized: OPT_CFLAGS, needs AVX2), the ICCS DRBG serialised with a mutex
# (drng.c compiled with get_random_number renamed). Every output is verified afterwards, one
# verification per child process. Reports, per mode: invalid signatures returned with status
# 0, signatures valid for a message the key's owner did not ask to sign (under the other key for
# the caller's message, or under the caller's key for a message of an overlapping call of the
# other thread), byte copies of the other thread's output, and signatures valid for a request of
# the other thread.
# Controls: the same jobs in one thread return only valid signatures.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-24-6
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
top=sign-24/Implementations
drv=$here/reproduce_sign_race.c
[ -f "$drv" ] || bad "driver missing"
for l in 128 256 512; do
    r=$top/Reference_Implementation/Sigurd-$l o=$top/Optimized_Implementation/Sigurd-$l
    grep -Fq 'static RSWorkspace g_rs_workspace;' "$r/sig_core.c" &&
        grep -Fq '    RS_encode(e_hat_encoded, e_hat_prime_raw);' "$r/sig_core.c" &&
        grep -Fq 'static SignStateCache g_sign_state_cache;' "$o/SIG_AlgorithmInstance.c" &&
        grep -Fq 'static ProverWorkspace g_cached_prover_workspace;' "$o/SIG_AlgorithmInstance.c" &&
        grep -Fq '    Prover(&g_cached_prover_workspace, m,' "$o/SIG_AlgorithmInstance.c" ||
        bad "Sigurd-$l differs from the archive"
done
echo 'source: reference signers encode through the static g_rs_workspace; optimized sig_sign uses the static g_cached_prover_workspace and g_sign_state_cache (all three sets)'
t=$(mktemp -d) || exit 2
trap 'rm -rf -- "$t"' EXIT HUP INT TERM
build() { # tree flags out
    d=$top/$1_Implementation/Sigurd-128
    (cd "$d" && gcc $2 -w -Dget_random_number=ngcc_real_get_random_number -c -o "$3.drng.o" drng.c &&
        gcc -O2 -std=gnu11 -w -I. -pthread -c -o "$3.drv.o" "$drv" &&
        gcc $2 -w -o "$3" "$3.drv.o" "$3.drng.o" SIG_AlgorithmInstance.c sig_core.c rsencode.c rsencode_common.c auxfunc.c -lm) \
        >"$3.log" 2>&1
}
field() { echo "$1" | sed -n "s/.* $2=\([0-9]*\).*/\1/p"; }
build Reference '-std=c99 -O2 -pthread' "$t/ref" || { cat "$t/ref.log"; bad "reference build failed"; }
s=$("$t/ref" serial 32) || bad "reference serial run failed"
echo "reference one thread:          $s"
[ "$(field "$s" rc0_invalid)" = 0 ] && [ "$(field "$s" valid_own)" = 64 ] || bad "reference single-thread control failed"
inv=0 forged=0
for m in lock2 lock1; do
    s=$("$t/ref" $m 64) || bad "reference $m run failed"
    echo "reference $m:                 $s"
    inv=$((inv + $(field "$s" rc0_invalid)))
    forged=$((forged + $(field "$s" FORGED_other_key_own_message) + $(field "$s" FORGED_own_key_other_message)))
done
[ $inv -gt 0 ] || bad "reference: no invalid signature under concurrency"
echo "ATTACK $ID Sigurd-128 reference CONFIRMED: concurrent sig_sign calls returned $inv invalid signatures with status 0; $forged valid for a message the key owner did not ask to sign"
if grep -qw avx2 /proc/cpuinfo 2>/dev/null; then
    build Optimized '-std=c99 -O3 -DNDEBUG -mavx2 -march=native -mtune=native -flto -fomit-frame-pointer -funroll-loops -falign-functions=32 -falign-loops=32 -fno-semantic-interposition -pthread' "$t/opt" ||
        { cat "$t/opt.log"; bad "optimized build failed"; }
    s=$("$t/opt" serial 32) || bad "optimized serial run failed"
    echo "optimized one thread:          $s"
    [ "$(field "$s" rc0_invalid)" = 0 ] && [ "$(field "$s" valid_own)" = 64 ] || bad "optimized single-thread control failed"
    s1=$("$t/opt" lock1 128) || bad "optimized lock1 run failed"
    echo "optimized lock1 (one key):     $s1"
    s2=$("$t/opt" free2 300) || bad "optimized free2 run failed"
    echo "optimized free2 (two keys):    $s2"
    c=$(field "$s1" copy_of_other_threads_output)
    [ "$c" -gt 0 ] || bad "optimized: no same-key copy observed"
    f=$(( $(field "$s2" FORGED_other_key_own_message) + $(field "$s2" FORGED_own_key_other_message) ))
    echo "ATTACK $ID Sigurd-128 optimized CONFIRMED: with one key, $c callers received the other caller's signature on its message; two keys gave $(field "$s2" rc0_invalid) invalid signatures and $f valid for a message the key owner did not ask to sign"
else
    echo "SKIP optimized tree: CPU lacks AVX2"
fi
exit 0
