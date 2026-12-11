#!/bin/sh
# sign-09: sig_sign and sig_verify allocate m_len_bytes + DOVE_PK_SEED_BYTES bytes in a size_t without an
# overflow check, then copy m_len_bytes bytes of the message into the block. A declared length of
# 2^64 - 8 wraps the allocation to 8 bytes. Built at DOVE128 with AddressSanitizer for the classic and
# pkc_skc reference trees: the wrapped length must be reported at the message copy in both functions,
# and the control (a 64-byte message) must return 0.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-09-6
cc=${CC:-gcc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }
echo 'int main(void){return 0;}' | "$cc" -fsanitize=address -x c - -o /dev/null 2>/dev/null ||
    { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }

ref=sign-09/Implementations/Digital_Signature-DOVE-x86-reference_implementation/API_PKC/Implementations/Reference_Implementation
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
status=0
for v in classic pkc_skc; do
    d=$ref/DOVE_${v}_ref
    f=$d/SIG_AlgorithmInstance.c
    lines=$(tr -d '\r' <"$f" | grep -nFx '    size_t input_len = m_len_bytes + DOVE_PK_SEED_BYTES;' | cut -d: -f1 | tr '\n' ' ')
    copies=$(tr -d '\r' <"$f" | grep -nFx '    memcpy(input, m, m_len_bytes);' | cut -d: -f1 | tr '\n' ' ')
    set -- $copies
    if [ "$(echo $lines | wc -w)" -ne 2 ] || [ "$#" -ne 2 ]; then
        echo "NOT CONFIRMED $id $v: unchecked m_len_bytes + DOVE_PK_SEED_BYTES not found"; status=1; continue
    fi
    sl=$1; vl=$2
    "$cc" -O1 -g -w -fsanitize=address -DDOVE_PARAM_SET=DOVE128 -I"$d" -I"$d/uov" -o "$tmp/$v" \
        "$here/reproduce_message_length_wrap.c" "$f" "$d/matrix.c" "$d/gf256.c" "$d/auxfunc.c" "$d/drng.c" \
        "$d/uov/blas_matrix_ref.c" >"$tmp/$v.log" 2>&1 || { cat "$tmp/$v.log"; echo "NOT CONFIRMED $id $v: build failed"; status=1; continue; }
    for fn in sign verify; do
        line=$sl; [ "$fn" = verify ] && line=$vl
        ctl=$(ASAN_OPTIONS=detect_leaks=0 "$tmp/$v" "$fn" 64 2>&1)
        out=$(ASAN_OPTIONS=detect_leaks=0 "$tmp/$v" "$fn" 0xfffffffffffffff8 2>&1)
        echo "$out" | grep -E '^declared|ERROR: AddressSanitizer|in sig_' | sed 's/^/  /'
        if echo "$ctl" | grep -q "^$fn returned 0$" &&
           echo "$out" | grep -q 'allocation m_len+16=8$' &&
           echo "$out" | grep -q 'ERROR: AddressSanitizer' &&
           echo "$out" | grep -q "in sig_$fn .*SIG_AlgorithmInstance.c:$line"; then
            echo "ATTACK $id DOVE128-$v CONFIRMED: sig_$fn with m_len = 2^64 - 8 allocates 8 bytes and copies the message into it (line $line); 64-byte control returns 0"
        else
            echo "NOT CONFIRMED $id DOVE128-$v sig_$fn"; echo "$ctl"; status=1
        fi
    done
done
exit "$status"
