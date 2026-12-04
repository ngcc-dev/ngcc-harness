#!/bin/sh
# sign-32-2: the 12-byte UVW signature header is trusted by deserialize_sn.
# A full-length signature with a large lambda or k field makes sig_verify read
# up to 8191 + 2 x 8192 bytes from a signature of 1,244 to 4,956 bytes; an
# all-zero signature (k = 0) underflows vf3_init and crashes on a NULL copy.
# Checks all six trees (reference and optimized UVW-128/256/512) built with the
# submitted Makefile flags. NGCC_LONG=1 adds an honest UVW-128 key and signature
# (about one minute) as an end-to-end control.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-32-2
I=sign-32/Implementations
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }

for fam in Reference Optimized; do
    for s in 128 256 512; do
        d=$I/${fam}_Implementation/UVW-$s
        for pat in 'sn->r = malloc(sn->param.lambda / 8);' \
                   'memcpy(sn->r, buf + pos, sn->param.lambda / 8);' \
                   'sn->e = vf3_alloc(sn->param.k);' \
                   'memcpy(sn->e->r0, buf + pos, e_bytes);'; do
            grep -qF "$pat" "$d/SIG_AlgorithmInstance.c" || fail "$d: source changed ($pat)"
        done
        grep -qF 'e->alloc = 1 + ((length - 1) / WORD_LENGTH);' "$d/fq_arithmetic/vf3.c" \
            || fail "$d: vf3_init changed"
        grep -qF 'if (memcmp(&pk.param, &sign.param, sizeof(uvw_param))) return false;' "$d/uvw.c" \
            || fail "$d: uvw_verify parameter check changed"
    done
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
drv=$here/reproduce_header_overread.c
asan=1
echo 'int main(void){return 0;}' > "$tmp/t.c"
"$CC" -fsanitize=address -o "$tmp/t" "$tmp/t.c" >/dev/null 2>&1 && "$tmp/t" || asan=0

ok=0
for fam in Reference Optimized; do
    if [ $fam = Reference ]; then F="-DUSE_API_PKC -O2"; else F="-DUSE_API_PKC -O3 -march=native -mtune=native"; fi
    for s in 128 256 512; do
        d=$I/${fam}_Implementation/UVW-$s
        b=$tmp/${fam}-$s
        srcs="$d/SIG_AlgorithmInstance.c $d/uvw.c $d/gauss.c $d/auxfunc.c $d/drng.c $d/fq_arithmetic/vf3.c $d/fq_arithmetic/mf3.c $d/fq_arithmetic/dp.c"
        "$CC" $F -w -I"$d" -o "$b" "$drv" $srcs -Wl,--wrap=uvw_verify || fail "build $d"
        set_name="UVW-$s $(echo $fam | tr 'A-Z' 'a-z')"

        # control: header with w + 1 (no length field changed) at a guard page completes and is rejected
        out=$("$b" ctl guard 2>/dev/null); rc=$?
        [ $rc -eq 0 ] && echo "$out" | grep -q 'internal_uvw_verify=0' || fail "$set_name control (rc=$rc)"
        len=$(echo "$out" | sed -n 's/.*sn_len=\([0-9]*\).*/\1/p')
        res=""
        for m in lambda k; do
            "$b" $m guard >/dev/null 2>&1; rc=$?
            [ $rc -eq 139 ] || [ $rc -eq 11 ] || fail "$set_name $m at guard page did not fault (rc=$rc)"
            out=$("$b" $m slack 2>/dev/null); rc=$?
            [ $rc -eq 0 ] && echo "$out" | grep -q 'internal_uvw_verify=0' \
                || fail "$set_name $m with zero slack (rc=$rc)"
        done
        "$b" zero slack >/dev/null 2>&1; rc=$?
        [ $rc -eq 139 ] || [ $rc -eq 11 ] || fail "$set_name all-zero signature did not crash (rc=$rc)"
        res="lambda=0xffff and k=0xffff fault at a guard page and are rejected with zero slack; all-zero signature SIGSEGV"

        if [ $asan = 1 ]; then
            "$CC" $F -w -g -fsanitize=address -fno-omit-frame-pointer -I"$d" -o "$b.asan" "$drv" $srcs \
                -Wl,--wrap=uvw_verify || fail "asan build $d"
            ASAN_OPTIONS=detect_leaks=0 "$b.asan" ctl heap > "$b.c.log" 2>&1
            grep -q 'ERROR: AddressSanitizer' "$b.c.log" && fail "$set_name ASan control reported an error"
            ASAN_OPTIONS=detect_leaks=0 "$b.asan" lambda heap > "$b.l.log" 2>&1
            ASAN_OPTIONS=detect_leaks=0 "$b.asan" k heap > "$b.k.log" 2>&1
            grep -q 'READ of size 8191' "$b.l.log" && grep -q "0 bytes after $len-byte region" "$b.l.log" \
                && grep -q 'deserialize_sn' "$b.l.log" || fail "$set_name ASan lambda report missing"
            grep -q 'READ of size 8192' "$b.k.log" && grep -q "0 bytes after $len-byte region" "$b.k.log" \
                && grep -q 'deserialize_sn' "$b.k.log" || fail "$set_name ASan k report missing"
            res="$res; ASan: 8191- and 8192-byte reads past the $len-byte signature in deserialize_sn"
        fi
        echo "ATTACK $ID $set_name CONFIRMED: $res"
        ok=$((ok + 1))
    done
done
[ $asan = 1 ] || echo "note: AddressSanitizer unavailable; ASan checks skipped"

if [ "${NGCC_LONG:-0}" = 1 ]; then
    d=$I/Reference_Implementation/UVW-128
    out=$("$tmp/Reference-128" honest 2>/dev/null); rc=$?
    echo "$out" | grep -q '^honest sig_verify=0 internal_uvw_verify=1' \
        && echo "$out" | grep -q '^changed-message sig_verify=0 internal_uvw_verify=0' \
        && [ $rc -eq 139 -o $rc -eq 11 ] \
        || fail "UVW-128 honest control (rc=$rc)"
    echo "ATTACK $ID UVW-128 reference CONFIRMED: honest signature verifies internally; with lambda=0xffff it faults at a guard page"
fi
[ $ok -eq 6 ] || fail "only $ok of 6 trees confirmed"
