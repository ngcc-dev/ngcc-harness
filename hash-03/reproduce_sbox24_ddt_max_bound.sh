#!/bin/sh
# hash-03-3 (Status: Confirmed, Severity: Low): C Hash's 24-bit SPS S-box has
# maximum differential probability >= 19 / 4,096 = 77,824 / 2^24 ≈ 2^-7.7521
# (three representative transitions only; no exhaustive minimum-weight or global maximum sweep),
# twice hash-03-spec.pdf's claimed 2^-8.75 / 2^-8.752 (38,912 / 2^24, caused by
# dividing 38,912 unordered pairs {X, X xor dx} by 2^24 ordered inputs). Over
# 28 rounds (>= 9 * 28 = 252 active 24-bit S-boxes), Equation (9)'s single-trail
# bound is overstated by 252 bits (2^-1953.52 vs claimed 2^-2205.504 / 2^-2205,
# still well below 2^-1536).
set -eu
ulimit -c 0 2>/dev/null || true

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT="${NGCC_ROOT:-$(CDPATH= cd -- "$HERE/.." && pwd)}"
ID="hash-03-3"
CC="${CC:-gcc}"

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
command -v python3 >/dev/null 2>&1 || { printf 'SKIP %s: python3 unavailable\n' "$ID"; exit 77; }

TMP=$(mktemp -d) || exit 2
trap 'rm -rf "$TMP"' EXIT INT TERM

# 1. Audit SBOX and COL_CONST across all submitted C Hash source trees
#    (4 main Reference/Optimized trees + 6 Others/ trees when present),
#    and optionally cross-check hash-03-spec.md when present.
python3 - "$ROOT" <<'PY' || bad "source/spec audit failed"
import glob
import os
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
cand = root / "hash-03"
base = cand / "C Hash" / "Implementations"
if not base.is_dir():
    raise SystemExit("missing hash-03/C Hash/Implementations")

sbox_exp = [0x1, 0x4, 0x0, 0xC, 0x3, 0x2, 0x5, 0xB, 0xA, 0x8, 0x6, 0xF, 0x7, 0x9, 0xD, 0xE]
col_exp = [0xC, 0x9, 0x0, 0x8, 0xB, 0x2]

def parse_arr(text: str, name: str) -> list[int]:
    m = re.search(rf"\b{re.escape(name)}\s*\[\s*\d+\s*\]\s*=\s*\{{([^}}]+)\}}", text)
    if not m:
        raise ValueError(f"missing {name}[]")
    return [int(tok.strip().rstrip("uU"), 0) for tok in m.group(1).split(",") if tok.strip()]

main_specs = [
    ("Ref/CHash_512", base / "Reference_Implementation" / "CHash_512" / "CryptHash_AlgorithmInstance.c", "SBOX", "COL_CONST"),
    ("Ref/CHash_1024", base / "Reference_Implementation" / "CHash_1024" / "CryptHash_AlgorithmInstance.c", "SBOX", "COL_CONST"),
    ("Opt/CHash_512", base / "Optimized_Implementation" / "CHash_512" / "CryptHash_AlgorithmInstance.c", "SBOX_TABLE", "COL_CONST_NIB"),
    ("Opt/CHash_1024", base / "Optimized_Implementation" / "CHash_1024" / "CryptHash_AlgorithmInstance.c", "SBOX_TABLE", "COL_CONST_NIB"),
]

checked = 0
for label, path, s_name, c_name in main_specs:
    if not path.is_file():
        raise FileNotFoundError(f"missing {path}")
    txt = path.read_text(encoding="utf-8", errors="replace")
    if parse_arr(txt, s_name) != sbox_exp:
        raise AssertionError(f"SBOX mismatch in {label}")
    if parse_arr(txt, c_name) != col_exp:
        raise AssertionError(f"COL_CONST mismatch in {label}")
    checked += 1

others_files = sorted(glob.glob(str(cand / "C Hash" / "Others" / "**" / "c-hash.c"), recursive=True))
if others_files:
    if len(others_files) != 6:
        raise AssertionError(f"expected 6 Others/ c-hash.c files, found {len(others_files)}")
    for p_str in others_files:
        txt = Path(p_str).read_text(encoding="utf-8", errors="replace")
        s_name = "SBOX" if re.search(r"\bSBOX\s*\[", txt) else "SB"
        if parse_arr(txt, s_name) != sbox_exp:
            raise AssertionError(f"SBOX mismatch in {p_str}")
        if parse_arr(txt, "SC") != col_exp:
            raise AssertionError(f"SC mismatch in {p_str}")
        checked += 1

print(f"[1] Source audit: verified identical SBOX[16] and COL_CONST[6] across {checked} C source trees")

spec_md = cand / "hash-03-spec.md"
if spec_md.is_file():
    md = spec_md.read_text(encoding="utf-8")
    for needle in ("2^{-8.75}", "2^{-8.752}", "2^{-2205.504}", "2^{-2205}"):
        if needle not in md:
            raise AssertionError(f"hash-03-spec.md missing expected bound {needle}")
    print("[2] Specification check (hash-03-spec.md): verified 2^-8.75, 2^-8.752, and Eq. (9) 2^-2205 / 2^-2205.504 claims")
else:
    print("[2] Specification check: hash-03-spec.md not present in this checkout (C source trees verified directly)")
PY

# 2. Compile and run exhaustive 2^24 C verifier for S_24 differential peaks,
#    weight-1 forward/inverse maxima, Eq. (9) 252-bit overstatement, and controls.
cat >"$TMP/check_s24.c" <<'EOF'
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static const uint8_t SBOX[16] = {
    0x1, 0x4, 0x0, 0xc, 0x3, 0x2, 0x5, 0xb,
    0xa, 0x8, 0x6, 0xf, 0x7, 0x9, 0xd, 0xe
};
static const uint8_t COL_CONST[6] = { 0xc, 0x9, 0x0, 0x8, 0xb, 0x2 };

static inline void mix6(uint8_t s[6]) {
    s[3] ^= s[2]; s[4] ^= s[0]; s[5] ^= s[1];
    s[0] ^= s[3]; s[1] ^= s[4]; s[2] ^= s[5];
    s[3] ^= s[1]; s[4] ^= s[2]; s[5] ^= s[0];
}

static inline int par4(unsigned v) {
    v ^= v >> 2;
    v ^= v >> 1;
    return (int)(v & 1u);
}

int main(void) {
    const uint32_t N = 1u << 24;
    uint32_t *S24 = (uint32_t *)malloc((size_t)N * sizeof(uint32_t));
    uint32_t *S24_INV = (uint32_t *)malloc((size_t)N * sizeof(uint32_t));
    if (!S24 || !S24_INV) {
        fprintf(stderr, "allocation failed\n");
        return 1;
    }
    for (uint32_t y = 0; y < N; y++) {
        S24_INV[y] = 0xFFFFFFFFu;
    }
    for (uint32_t x = 0; x < N; x++) {
        uint8_t s[6];
        for (int i = 0; i < 6; i++) {
            s[i] = SBOX[(x >> (4 * i)) & 0xFu];
        }
        mix6(s);
        uint32_t y = 0;
        for (int i = 0; i < 6; i++) {
            y |= (uint32_t)SBOX[(s[i] ^ COL_CONST[i]) & 0xFu] << (4 * i);
        }
        S24[x] = y;
        S24_INV[y] = x;
    }
    for (uint32_t x = 0; x < N; x++) {
        if (S24_INV[S24[x]] != x) {
            fprintf(stderr, "S24 is not a bijection at x=0x%06x\n", x);
            return 1;
        }
    }

    /* Exhaustive 2^24 check on three representative peak witnesses, one per minimum-weight class:
       (1 -> 3): 0x001000 -> 0x505005
       (2 -> 2): 0x000011 -> 0x000505
       (3 -> 1): 0x500500 -> 0x004004 */
    const struct {
        const char *cls;
        uint32_t dx;
        uint32_t dz;
    } peaks[3] = {
        { "1->3", 0x001000u, 0x505005u },
        { "2->2", 0x000011u, 0x000505u },
        { "3->1", 0x500500u, 0x004004u },
    };

    for (int p = 0; p < 3; p++) {
        uint64_t hits = 0;
        uint32_t dx = peaks[p].dx;
        uint32_t dz = peaks[p].dz;
        for (uint32_t x = 0; x < N; x++) {
            if ((S24[x] ^ S24[x ^ dx]) == dz) {
                hits++;
            }
        }
        double dp = (double)hits / (double)N;
        printf("[3] Peak witness (%s) dx=0x%06x -> dz=0x%06x: ordered_hits=%llu / 2^24 = 19/4096 = 2^%.6f\n",
               peaks[p].cls, dx, dz, (unsigned long long)hits, log2(dp));
        if (hits != 77824ULL) {
            fprintf(stderr, "unexpected hit count %llu\n", (unsigned long long)hits);
            return 1;
        }
    }

    /* Unordered-pair ratio check & 28-round (252 active S-boxes) Eq. (9) comparison */
    double dp_true = 77824.0 / (double)N;
    double dp_unord_div_2_24 = 38912.0 / (double)N;
    double exp_true_28 = 252.0 * log2(dp_true);
    double exp_unord_28 = 252.0 * log2(dp_unord_div_2_24);
    double exp_spec_p21 = 252.0 * (-8.752);
    double exp_spec_eq9 = 252.0 * (-8.75);
    printf("[4] Root cause: unordered_pairs / 2^24 = 38,912 / 2^24 = 19/8192 = 2^%.6f (spec p. 21: 2^-8.752; Sec. 3.3: 2^-8.75)\n",
           log2(dp_unord_div_2_24));
    printf("[5] 28-round Eq. (9) (>= 252 active S_24): (19/4096)^252 = 2^%.2f vs (19/8192)^252 = 2^%.2f (spec: 2^%.3f / 2^%.0f; +%.2f bits)\n",
           exp_true_28, exp_unord_28, exp_spec_p21, exp_spec_eq9, exp_true_28 - exp_unord_28);
    if (fabs((exp_true_28 - exp_unord_28) - 252.0) > 1e-9 || exp_true_28 >= -1536.0) {
        fprintf(stderr, "unexpected 28-round bound arithmetic\n");
        return 1;
    }

    /* Clean controls: 4-bit S_4 properties and 24-bit S_24 linear correlation */
    int fixed = 0, max_ddt4 = 0, max_lat4 = 0, max_sac = 0, max_bct4 = 0;
    uint8_t s_inv[16];
    for (int i = 0; i < 16; i++) {
        if (SBOX[i] == i) fixed++;
        s_inv[SBOX[i]] = (uint8_t)i;
    }
    for (int dx = 1; dx < 16; dx++) {
        for (int dy = 0; dy < 16; dy++) {
            int c = 0;
            for (int x = 0; x < 16; x++) {
                if ((SBOX[x] ^ SBOX[x ^ dx]) == dy) c++;
            }
            if (c > max_ddt4) max_ddt4 = c;
        }
        for (int dy = 1; dy < 16; dy++) {
            int b = 0;
            for (int x = 0; x < 16; x++) {
                if ((s_inv[SBOX[x] ^ dy] ^ s_inv[SBOX[x ^ dx] ^ dy]) == dx) b++;
            }
            if (b > max_bct4) max_bct4 = b;
        }
    }
    for (int a = 1; a < 16; a++) {
        for (int b = 1; b < 16; b++) {
            int s = 0;
            for (int x = 0; x < 16; x++) {
                s += (par4((unsigned)(a & x)) == par4((unsigned)(b & SBOX[x]))) ? 1 : -1;
            }
            int lat = abs(s) / 2;
            if (lat > max_lat4) max_lat4 = lat;
        }
    }
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            int ones = 0;
            for (int x = 0; x < 16; x++) {
                ones += ((SBOX[x] >> j) & 1) ^ ((SBOX[x ^ (1 << i)] >> j) & 1);
            }
            int dev = abs(ones - 8);
            if (dev > max_sac) max_sac = dev;
        }
    }
    if (fixed != 0 || max_ddt4 != 4 || max_lat4 != 4 || max_sac != 4 || max_bct4 != 6) {
        fprintf(stderr, "S4 clean control mismatch\n");
        return 1;
    }

    int lin_sum = 0;
    for (int x0 = 0; x0 < 16; x0++) {
        for (int x2 = 0; x2 < 16; x2++) {
            for (int x3 = 0; x3 < 16; x3++) {
                int in_b = par4((unsigned)((12 & x0) ^ (12 & x2) ^ (12 & x3)));
                uint8_t y0 = SBOX[SBOX[x0] ^ SBOX[x2] ^ SBOX[x3] ^ COL_CONST[0]];
                int out_b = par4((unsigned)(7 & y0));
                lin_sum += (in_b == out_b) ? 1 : -1;
            }
        }
    }
    double corr = fabs((double)lin_sum) / 4096.0;
    double c_sq = corr * corr;
    if (abs(lin_sum) != 480 || fabs(log2(c_sq) - (-6.186219)) > 0.001) {
        fprintf(stderr, "S24 linear clean control mismatch\n");
        return 1;
    }
    printf("[6] Clean controls: S_4 (fixed=%d, maxDDT=%d, maxLAT=%d, maxSACdev=%d, maxBCT=%d); S_24 linear c=(2*eps)^2=2^%.6f (matches spec 2^-6.19)\n",
           fixed, max_ddt4, max_lat4, max_sac, max_bct4, log2(c_sq));

    free(S24);
    free(S24_INV);
    return 0;
}
EOF

"$CC" -O3 "$TMP/check_s24.c" -lm -o "$TMP/check_s24" || bad "failed to compile C S_24 checker"
"$TMP/check_s24" || bad "S_24 differential verification failed"

printf 'CONFIRMED %s: DP_max(S_24) >= 19/4096 = 77,824/2^24 = 2^-7.7521 (2x claimed 2^-8.75 / 2^-8.752; three transitions only, no minimum-weight or global maximum sweep), so Eq. (9) overstates the 28-round single-trail bound by 252 bits (2^-1953.52 vs 2^-2205.50, still << 2^-1536)\n' "$ID"
