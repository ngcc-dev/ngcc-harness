#!/bin/sh
# hash-21-6: a message word loaded into the shifted-out stage s0 of a module reaches
# the next state only through the local feedback phi, which is not injective in it.
# A meet-in-the-middle over its two 16-bit halves (2^17 half evaluations) finds every
# other value with the same phi, and the replaced message has the same digest.
# Runs random 64-byte and 512-byte targets at every level, reference and optimized.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo "SKIP hash-21-6: gcc unavailable"; exit 77; }
base="hash-21/Neulaser/Implementations and Test_Vectors/API_CryptHash/Implementations"
[ -d "$base" ] || { echo "NOT CONFIRMED hash-21-6: $base missing"; exit 1; }
short=100; long=5; [ "${NGCC_LONG:-0}" = 1 ] && { short=1000; long=20; }

for t in Reference Optimized; do
    for l in 512 768 1024; do
        f="$base/${t}_Implementation/Neulaser-$l/CryptHash_AlgorithmInstance.c"
        if [ $t = Reference ]; then
            shift_line='T[i][j] = S[i][j + 1];'
            load_line='S[w / NL_WORDS_PER_MODULE][w % NL_WORDS_PER_MODULE] = nl_load32_be(material + 4 * w);'
        else
            shift_line='memcpy(T[i], S[i] + 1, (NL_WORDS_PER_MODULE - 1U) * sizeof(uint32_t));'
            load_line='S[w / NL_WORDS_PER_MODULE][w % NL_WORDS_PER_MODULE] = nl_load32_be(src);'
        fi
        grep -qF 'uint32_t nonlin = nl_F(S[i][15], S[i][10], S[i][5], S[i][0]);' "$f" &&
        grep -qF 'x += 8193ULL * (uint64_t)L[0];' "$f" &&
        grep -qF 'uint32_t u = (a << 16) | (b >> 16);' "$f" &&
        grep -qF 'uint32_t v = (b << 16) | (a >> 16);' "$f" &&
        grep -qF 'D[i] = S[i][1];' "$f" &&
        grep -qF "$shift_line" "$f" &&
        grep -qF "$load_line" "$f" ||
            { echo "NOT CONFIRMED hash-21-6: $f differs from the cited lines"; exit 1; }
    done
done
echo "source: in all six trees s0 enters only the local feedback (8193*s0 and input R3 of F) and is then shifted out"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
fail=0
for t in Reference Optimized; do
    for l in 512 768 1024; do
        d="$base/${t}_Implementation/Neulaser-$l"
        gcc -O2 -w -I"$d" -o "$tmp/sp" "$here/reproduce_feedback_second_preimage.c" -lm 2>"$tmp/cc" ||
            { tail -5 "$tmp/cc"; echo "NOT CONFIRMED hash-21-6: $t Neulaser-$l build failed"; fail=1; continue; }
        a=$("$tmp/sp" $short 64 7); ra=$?
        b=$("$tmp/sp" $long 512 11); rb=$?
        printf '%s: %s\n%s: %s\n' "$t" "$(printf '%s\n' "$a" | tail -1)" "$t" "$(printf '%s\n' "$b" | tail -1)"
        if [ $ra -eq 0 ] && [ $rb -eq 0 ]; then
            echo "ATTACK hash-21-6 $t Neulaser-$l CONFIRMED: same-length second preimages of given 64- and 512-byte messages, 2^17 half evaluations per usable word"
        else
            echo "NOT CONFIRMED hash-21-6: $t Neulaser-$l"; fail=1
        fi
    done
done
[ $fail -eq 0 ] || exit 1
exit 0
