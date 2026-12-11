#!/bin/sh
# sign-24: with one Reed-Solomon code (Algorithm 4.1), the Table 2 tail gives
# Sigurd-128 and -512 only Q_VC padding coefficients, so each signature leaks one
# F-linear form of the witness; a few signatures recover it and sign new messages.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-24-9
csrc="$here/reproduce_tail_deficit.c"

command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }
[ -f "$csrc" ] || { echo "NOT CONFIRMED $id: missing $csrc"; exit 1; }

impl=sign-24/Implementations
check() { # file, fixed string
    grep -Fq -- "$2" "$1" || { echo "NOT CONFIRMED $id: $1 no longer contains: $2"; exit 1; }
}
def='void RS_encode(RawGF2EX e_hat_encoded[N], const RawGF2EX e_hat_prime[N_PRIME_LEN])'
for L in 128 256 512; do
    case $L in 128) tail='EXTRA_RANDOM_TAIL = opennum,' ;; 256) tail='EXTRA_RANDOM_TAIL = 172,' ;; 512) tail='EXTRA_RANDOM_TAIL = opennum,' ;; esac
    for t in Reference_Implementation Optimized_Implementation; do
        check "$impl/$t/Sigurd-$L/sig_core.h" "$tail"
        check "$impl/$t/Sigurd-$L/sig_core.h" 'TAIL_LEN = SIGMA_REPETITIONS + TAIL_POLY_LEN + EXTRA_RANDOM_TAIL,'
    done
    f=$impl/Reference_Implementation/Sigurd-$L/sig_core.c
    check "$f" "$def"
    check "$f" 'fill_random_raw_poly_array(augmentation_raw, TAIL_LEN);'
    check "$f" 'add_raw(e_eval, &temp_e, &e_hat_prime_raw[i]);'
    check "$f" 'assign_raw(&e_hat_encoded_output[i], &e_hat_encoded[trees[i] * group_size + leaf_index]);'
done
check "$impl/Reference_Implementation/Sigurd-128/sig_core.h" 'opennum = 160,'
check "$impl/Reference_Implementation/Sigurd-256/sig_core.h" 'opennum = 171,'
check "$impl/Reference_Implementation/Sigurd-512/sig_core.h" 'opennum = (SIG512_RS_RATE_FACTOR == 4) ? 512 : ((SIG512_RS_RATE_FACTOR == 8) ? 342 : 256),'
check "$impl/Reference_Implementation/Sigurd-512/sig_core.h" '#define SIG512_RS_RATE_FACTOR 16'

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-sigurd-tail.XXXXXX") || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
SRCS="SIG_AlgorithmInstance.c rsencode.c rsencode_common.c auxfunc.c drng.c"
build() { # level, variant (one = Table 2 tail; plus1 = tail Q_VC + 1)
    src=$impl/Reference_Implementation/Sigurd-$1; d=$tmp/$1$2; mkdir -p "$d"
    cp "$src"/*.c "$src"/*.h "$d"/ && rm -f "$d/KAT_SIG.c" && cp "$csrc" "$d/witness.c" || exit 2
    sed "s/^void RS_encode(RawGF2EX e_hat_encoded\[N\], const RawGF2EX e_hat_prime\[N_PRIME_LEN\])\$/static void RS_encode_32_chunks(RawGF2EX e_hat_encoded[N], const RawGF2EX e_hat_prime[N_PRIME_LEN])/" \
        "$src/sig_core.c" > "$d/sig_core.c"
    [ "$(grep -c '^static void RS_encode_32_chunks(' "$d/sig_core.c")" = 1 ] || { echo "NOT CONFIRMED $id: encoder patch failed ($1)"; exit 1; }
    if [ "$2" = plus1 ]; then
        sed 's/^    EXTRA_RANDOM_TAIL = opennum,$/    EXTRA_RANDOM_TAIL = opennum + 1,/' "$src/sig_core.h" > "$d/sig_core.h"
        [ "$(grep -c 'EXTRA_RANDOM_TAIL = opennum + 1,' "$d/sig_core.h")" = 1 ] || { echo "NOT CONFIRMED $id: tail patch failed"; exit 1; }
    fi
    def2=; grep -Fq 'unsigned char fs_commitment_input[FS_COMMITMENT_INPUT_BYTES], unsigned long e_bits[M],' "$src/sig_core.c" && def2=-DPROVER_EBITS
    (cd "$d" && gcc -std=c99 -O2 -w $def2 -I. witness.c $SRCS -lm -o attack) || { echo "NOT CONFIRMED $id: build failed ($1 $2)"; exit 1; }
}
fail=0
run() { # level, variant, seed, max signatures, mode
    echo "== Sigurd-$1 $(case $2 in one) echo "one code, Table 2 tail" ;; plus1) echo "one code, tail Q_VC + 1 (patched control)" ;; esac), key $3, $5"
    (cd "$tmp/$1$2" && ./attack "$3" "$4" "$5") > "$tmp/out" 2>&1; r=$?
    cat "$tmp/out"
    return $r
}
levels="128 512"
for L in $levels; do
    build $L one
    seeds=1; [ "${NGCC_LONG:-0}" = 1 ] && seeds="1 2 3"
    for s in $seeds; do
        if run $L one $s 8 recover; then
            n=$(sed -n 's/^RESULT recovered=1 sigs=\([0-9]*\) forged=1 control_rejected=1$/\1/p' "$tmp/out")
            echo "ATTACK $id Sigurd-$L CONFIRMED: key $s: witness recovered from $n signatures (public data only); fresh-message forgery accepted, one-block-altered control rejected"
        else
            echo "NOT CONFIRMED $id Sigurd-$L: key $s: recovery failed"; fail=1
        fi
    done
done
build 256 one
if run 256 one 1 6 control; then
    echo "   control Sigurd-256 (Table 2 tail Q_VC + 1): padding not cancelled, system inconsistent, as expected"
else
    echo "NOT CONFIRMED $id: Sigurd-256 control did not behave as expected"; fail=1
fi
build 128 plus1
if run 128 plus1 1 6 control; then
    echo "   control Sigurd-128 with tail Q_VC + 1: padding not cancelled, system inconsistent, as expected"
else
    echo "NOT CONFIRMED $id: patched Sigurd-128 control did not behave as expected"; fail=1
fi
exit $fail
