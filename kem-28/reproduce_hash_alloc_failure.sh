#!/bin/sh
# OAEP-NTRU: hash_g and hash_h_prime are void wrappers that drop the status of the contest
# pseudoXOF (symmetric.c), which returns without writing its output when either of its two
# fixed-size allocations fails (auxfunc.c:486, :493). kem_enc never sets `fail` and returns 0.
# The driver fails one such allocation during kem_enc and checks:
#  hash_g: randomness keeps the DRBG bytes that made e, so s = e and c = h*e + e; an outsider
#          recovers e = c * (h + 1)^-1 from (pk, ct) and computes the returned key and tag;
#          the recipient's kem_dec rejects;
#  hash_h_prime: kem_enc returns 0 with sigma unwritten; reported, and counted when the stack
#          slot still holds the previous encapsulation's tag and key (layout-dependent).
# Controls: the same calls with the fault armed on a size that is never allocated.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-28-5
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_hash_alloc_failure.c
[ -f "$drv" ] || bad "driver $drv missing"
impl=kem-28/Implementations
for t in Reference Optimized Additional; do for n in 648 1296 2592; do
    d=$impl/${t}_Implementation/OAEP-NTRU-$n
    grep -Fq 'pseudoXOF(NTRUOAEP_N / 4 * 8, data, (NTRUOAEP_N / 4 + 1)*8, buf);' "$d/symmetric.c" || bad "$d hash_g differs"
    grep -Fq 'pseudoXOF(KeyConfirmation_BYTES * 8, data, (1 + NTRUOAEP_N / 2 + NTRUOAEP_SYMBYTES) * 8, buf);' "$d/symmetric.c" || bad "$d hash_h_prime differs"
    [ "$(grep -c '^void hash_' "$d/symmetric.c")" = 3 ] || bad "$d hash wrappers are not void"
    grep -Fq 'hash_g(randomness, buff + NTRUOAEP_SYMBYTES + NTRUOAEP_N / 4);' "$d/KEM_AlgorithmInstance.c" || bad "$d kem_enc hash_g differs"
    grep -Fq 'poly_sotp(&p_s, msg, randomness);' "$d/KEM_AlgorithmInstance.c" || bad "$d kem_enc sotp differs"
    grep -Fq 'return (int)fail;' "$d/KEM_AlgorithmInstance.c" || bad "$d kem_enc return differs"
    grep -Fq 'cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);' "$d/auxfunc.c" || bad "$d auxfunc.c differs"
done; done
echo "source: in all nine trees hash_g and hash_h_prime drop the pseudoXOF status and kem_enc returns 0"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
trees="Reference Additional"
grep -qw avx2 /proc/cpuinfo 2>/dev/null && trees="$trees Optimized" || echo "note: no AVX2; optimized trees not run"
for t in $trees; do for n in 648 1296 2592; do
    d=$impl/${t}_Implementation/OAEP-NTRU-$n
    if [ $t = Optimized ]; then
        s='auxfunc.c drng.c poly.c symmetric.c avx2.c ntt_asm_consts.c asm/ntt_full.s asm/invntt_full.s asm/baseinv_full.s asm/basemul_full.s asm/baseadd_full.s'
        [ $n = 648 ] || s=$(echo "$s" | sed 's/poly.c /poly.c ntt.c /')
        x='-O3 -fomit-frame-pointer -mavx2'; [ $n = 2592 ] && x="$x -DOAEP2592_ASM_NTT"
    else
        s='auxfunc.c drng.c poly.c ntt.c symmetric.c'; x='-O3 -fomit-frame-pointer'
    fi
    (cd "$d" && gcc $x -w -I. -Wl,--wrap=malloc -o "$scratch/$t$n" "$drv" KEM_AlgorithmInstance.c $s) >"$scratch/cc$t$n" 2>&1 &
done; wait; done
for t in $trees; do for n in 648 1296 2592; do
    [ -x "$scratch/$t$n" ] || { cat "$scratch/cc$t$n"; bad "$t OAEP-NTRU-$n build failed"; }
    out=$("$scratch/$t$n" 8 2>"$scratch/err") || bad "$t OAEP-NTRU-$n run failed"
    echo "$out" | grep -v '^RESULT' | sed "s/^/$t OAEP-NTRU-$n: /"
    echo "$t OAEP-NTRU-$n: helper messages: $(grep -o 'auxfunc.c, line [0-9]*' "$scratch/err" | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
    set -- $(echo "$out" | sed -n 's/^RESULT //p')
    [ $# -eq 9 ] || bad "$t OAEP-NTRU-$n: no RESULT line"
    T=$1
    [ "$2" -eq 0 ] && [ "$3" -eq "$T" ] && [ "$4" -eq "$T" ] && [ "$5" -eq "$T" ] || bad "$t OAEP-NTRU-$n hash_g"
    [ "$6" -eq 0 ] && [ "$7" -eq "$T" ] && [ "$8" -eq "$T" ] && [ "$9" -eq "$T" ] || bad "$t OAEP-NTRU-$n hash_h_prime (these non-LTO builds must return the previous key and tag)"
    echo "ATTACK $id $t OAEP-NTRU-$n CONFIRMED: after one failed hash_g allocation kem_enc returns 0 with a key an outsider computes from (pk, ct) in $3/$T and $4/$T trials; after a failed hash_h_prime allocation it returns 0 with sigma unwritten (previous call's key and tag in $7/$T and $8/$T)"
done; done
exit 0
