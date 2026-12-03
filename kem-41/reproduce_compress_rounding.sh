#!/bin/sh
# kem-41: the submitted poly_compress is one below the specified Round(256 a / 769) on five
# residues, so a build that follows Section 2.3 produces other ciphertexts, other KAT files
# and, against the submitted code, other shared keys.
#
# 1. Exhaustive check over Z_769 of the multiply-and-shift in each reference poly.c.
# 2. For each reference set: build the unmodified tree ("code") and a copy whose poly_compress
#    divides exactly, as the comment above it and Section 2.3 say ("spec"). Compare the KAT
#    file hashes with kem-41/kat.sha256, compare ciphertexts for the same seeds, and decapsulate
#    each build's ciphertexts with the other build. Control: each build against itself.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-41-5
cc=${CC:-cc}
n=${NGCC_TRIALS:-200}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }
command -v sha256sum >/dev/null 2>&1 || { echo "SKIP $id: sha256sum not found"; exit 77; }

ref=kem-41/Implementations/Reference_Implementation
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
status=0
for s in 128 256 512; do
    d="$ref/ZEN_$s"
    case $s in 256) mul=2727; sh=21 ;; *) mul=10908; sh=23 ;; esac
    for l in 'd += 384;' "d *= $mul;" "d >>= $sh;" 'a[i] = d & 255;'; do
        grep -qF "$l" "$d/poly.c" || { echo "NOT CONFIRMED $id ZEN_$s: '$l' not found in poly.c"; status=1; continue 2; }
    done
    # 1. exhaustive comparison: code ((a<<8)+384)*mul>>sh & 255; spec floor(256a/769 + 1/2) mod 256
    differ=$(awk -v m="$mul" -v sh="$sh" 'BEGIN { s = 2^sh; out = "";
        for (a = 0; a < 769; a++) {
            c = int(((a * 256 + 384) * m) / s) % 256;
            p = int((512 * a + 769) / 1538) % 256;
            if (c != p) out = out (out == "" ? "" : ",") a ":" c "/" p;
        } print out }')
    echo "ZEN_$s: code/spec differ at a:code/spec = ${differ:-none}"

    # 2. builds
    mkdir -p "$tmp/c$s" "$tmp/s$s"
    for f in "$d"/*.c "$d"/*.h; do ln -s "$PWD/$f" "$tmp/c$s/"; done
    for f in "$d"/*.c "$d"/*.h; do ln -s "$PWD/$f" "$tmp/s$s/"; done
    rm "$tmp/s$s/poly.c"
    awk -v m="$mul" -v sh="$sh" '
        $0 ~ "d \\*= " m ";" { print "        d /= ZEN_Q; /* Section 2.3: Round(256a/q) */"; next }
        $0 ~ "d >>= " sh ";" { next }
        { print }' "$d/poly.c" > "$tmp/s$s/poly.c"
    srcs="auxfunc.c drng.c sample.c ntt.c poly.c symmetric.c pke.c KEM_AlgorithmInstance.c"
    for v in c s; do
        # shellcheck disable=SC2086
        ( cd "$tmp/$v$s" && "$cc" -std=c99 -O2 -w -o kat $srcs KAT_KEM.c && ./kat >/dev/null 2>&1 &&
          "$cc" -std=c99 -O2 -w -I. -o xdec $srcs "$here/reproduce_compress_rounding.c" ) ||
            { echo "NOT CONFIRMED $id ZEN_$s: build or KAT run failed"; status=1; continue 2; }
    done
    want=$(awk -v f="ZEN_$s/KAT_KEM_ZEN_$s.txt" '$3 == f { print $1 }' kem-41/kat.sha256)
    # canonical form of api/README.md: CR and trailing blanks stripped, empty lines dropped
    canon() { sed 's/\r$//; s/[ \t]*$//' "$1" | grep -v '^$' | sha256sum | cut -c1-64; }
    hc=$(canon "$tmp/c$s/output/KAT_KEM_ZEN_$s.txt")
    hs=$(canon "$tmp/s$s/output/KAT_KEM_ZEN_$s.txt")
    grep '^CT = ' "$tmp/c$s/output/KAT_KEM_ZEN_$s.txt" > "$tmp/c$s.ct"
    grep '^CT = ' "$tmp/s$s/output/KAT_KEM_ZEN_$s.txt" > "$tmp/s$s.ct"
    katn=$(wc -l < "$tmp/c$s.ct")
    katct=$(paste -d' ' "$tmp/c$s.ct" "$tmp/s$s.ct" | awk '$3 != $6' | wc -l)
    "$tmp/c$s/xdec" enc "$n" > "$tmp/c$s.enc"
    "$tmp/s$s/xdec" enc "$n" > "$tmp/s$s.enc"
    ctdiff=$(paste -d' ' "$tmp/c$s.enc" "$tmp/s$s.enc" | awk '$2 != $5' | wc -l)
    cc_=$("$tmp/c$s/xdec" dec < "$tmp/c$s.enc" | grep -c '^diff')
    ss_=$("$tmp/s$s/xdec" dec < "$tmp/s$s.enc" | grep -c '^diff')
    cs_=$("$tmp/s$s/xdec" dec < "$tmp/c$s.enc" | grep -c '^diff')
    sc_=$("$tmp/c$s/xdec" dec < "$tmp/s$s.enc" | grep -c '^diff')
    echo "ZEN_$s: KAT sha256 code $( [ "$hc" = "$want" ] && echo matches || echo DIFFERS ) kat.sha256, spec $( [ "$hs" = "$want" ] && echo matches || echo differs ); KAT ciphertexts differing: $katct of $katn"
    echo "ZEN_$s: $n seeds: ciphertexts differ $ctdiff; key mismatches code->code $cc_, spec->spec $ss_, code->spec $cs_, spec->code $sc_"
    if [ "$differ" = "371:123/124,374:124/125,377:125/126,380:126/127,383:127/128" ] && [ "$hc" = "$want" ] &&
       [ "$hs" != "$want" ] && [ "$cc_" -eq 0 ] && [ "$ss_" -eq 0 ] && [ "$cs_" -gt 0 ] && [ "$sc_" -gt 0 ]; then
        echo "ATTACK $id ZEN_$s CONFIRMED: Compress one too low at a in {371,374,377,380,383}; a Section 2.3 build changes the KAT hash and derives a different key on $cs_/$n code ciphertexts"
    else
        echo "NOT CONFIRMED $id ZEN_$s"; status=1
    fi
done
exit "$status"
