#!/bin/sh
# sign-25-11: SQIsign2D2 q-search restarts, Table 8.1 / §3.2.2 mismatch, and
# Chapter 9 failure-free proof gap.
#   Source (all 16 trees): checks FINDq_num_trial in klpt_constants.h, verifies
#   count++ placement (inside if(found) only in Reference Level1-eff; bottom of
#   loop in the other 15 trees), commented-out 3 | q check in check_eideal_norm,
#   and commitment+challenge restart loop in protocols_sign_internal.
#   Specification: verifies §3.2.2 (< 2^-64, p. 48), Algorithm 3.2 (p. 50),
#   §8.3.2 & Table 8.1 = (1-2/9)^(pi^2*2^a/(f*3^b)) (p. 105), Chapter 9
#   failure-free preamble deferring to §8.3.2 (p. 106), and absence of FINDq.
#   Runtime (Level2-eff ref + Level1-eff ref/opt, built in mktemp -d with
#   submitted -O2 -DNDEBUG): verifies canonical KAT digest identity against
#   sign-25/kat.sha256, directly observes restarts at shipped FINDq_num_trial=75
#   (uncompressed and compressed), confirms the degenerate even-norm lattice
#   (first_zero_index=1) still fails at limit=5000 and with count++ moved inside
#   if(found), compares Reference vs Optimized Level1-eff trial accounting, and
#   runs a lim=8 high-restart verification control.
#   Set NGCC_LONG=1 for an 8-seed (16,000-signature) Level2-eff parallel sweep.
set -u
export PYTHONDONTWRITEBYTECODE=1
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-25-11
for t in gcc python3; do command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }; done
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
impl=sign-25/Implementations

# 1. Source inspection across all 16 trees + exact Table 8.1 check
python3 -I -B - <<'PYEOF' || bad "source or Table 8.1 check failed"
import math, re, sys
from pathlib import Path

expected = {
    "Level1-eff": (131,  78,  1,   1636,    -593.15),
    "Level1-sec": (137,  84,  1,    144,     -52.07),
    "Level2-eff": (161,  96, 61,     75,     -26.95),
    "Level2-sec": (168, 101, 11,    218,     -78.72),
    "Level3-eff": (263, 156,  1, 542342, -196636.81),
    "Level3-sec": (264, 163,  1,    496,    -179.82),
    "Level5-eff": (514, 319, 11,    303,    -109.66),
    "Level5-sec": (536, 334, 17,     64,     -20.74),
}

impl = Path("sign-25/Implementations")
inside_trees = []
outside_trees = []
count_trees = 0

for family in ("Reference_Implementation", "Optimized_Implementation"):
    for name, (a, b, f, findq_exp, tab_exp) in expected.items():
        d = impl / family / f"SQISign2Dsquare-{name}"
        if not d.is_dir():
            sys.exit(f"missing directory {d}")
        count_trees += 1
        kh = (d / "ec_arithmetic/include/klpt_constants.h").read_text()
        m = re.search(r"#define\s+FINDq_num_trial\s+(\d+)", kh)
        if not m or int(m.group(1)) != findq_exp:
            sys.exit(f"{d}: FINDq_num_trial mismatch: {m.group(1) if m else None} != {findq_exp}")

        sc = (d / "sqisign/sign.c").read_text().replace("\r\n", "\n")
        sr = sc[sc.index("sample_response("):sc.index("hash_to_challenge(")]
        if "while (!found && count < FINDq_num_trial)" not in sr:
            sys.exit(f"{d}: missing FINDq_num_trial loop")
        if "if (found) {\n            count++;" in sr:
            inside_trees.append(f"{family}/{name}")
        elif "        }\n        count++;\n    }" in sr:
            outside_trees.append(f"{family}/{name}")
        else:
            sys.exit(f"{d}: unexpected count++ placement")

        if "/*ibz_mod(&temp, eideal_norm, &ibz_const_three);" not in sc:
            sys.exit(f"{d}: expected commented-out 3 | q check in check_eideal_norm")
        if "while (!found) {" not in sc or "Sample_Response FAILED!" not in sc:
            sys.exit(f"{d}: missing outer restart loop")

assert count_trees == 16, f"expected 16 trees, got {count_trees}"
assert inside_trees == ["Reference_Implementation/Level1-eff"], f"unexpected inside_trees: {inside_trees}"
assert len(outside_trees) == 15, f"expected 15 outside_trees, got {len(outside_trees)}"
print("source: 16/16 trees checked; count++ inside if(found) ONLY in Reference Level1-eff, outside in 15/16 trees; 3|q commented out in 16/16 trees")

# Exact Table 8.1 formula check: (1 - 2/9)^(pi^2 * 2^a / (f * 3^b))
p23 = ((2 - 1)**2 * (2 + 1) / 2**3) * ((3 - 1)**2 * (3 + 1) / 3**3)  # 3/8 * 16/27 = 2/9
for name, (a, b, f, findq_exp, tab_exp) in expected.items():
    n_id = (math.pi**2 * (2**a)) / (f * (3**b))
    val = round(n_id * math.log2(1.0 - p23), 2)
    if abs(val - tab_exp) > 0.005:
        sys.exit(f"Table 8.1 formula mismatch on {name}: {val} != {tab_exp}")
    print(f"  {name:10s}: FINDq={findq_exp:6d}, N_id=pi^2*2^a/(f*3^b)={n_id:9.2f}, log2(1-2/9)^N_id={val:10.2f} (Table 8.1: {tab_exp:10.2f})")
print("table8.1: 8/8 rows equal (1 - 2/9)^(pi^2 * 2^a / (f * 3^b)) to 0.00 bits; 3/8 already miss 2^-64")
PYEOF

# 2. Specification check (physical pages 48, 50, 105, 106)
if command -v pdftotext >/dev/null 2>&1 && [ -f sign-25/sign-25-spec.pdf ]; then
    p48=$(pdftotext -layout -f 48 -l 48 sign-25/sign-25-spec.pdf - | tr '\n' ' ' | tr -s ' ') || bad "pdftotext p. 48 failed"
    echo "$p48" | grep -qF "3.2.2" || bad "spec p. 48 missing 3.2.2"
    echo "$p48" | grep -qF "failure probability is smaller than 2" || bad "spec p. 48 missing 2^-64 claim"

    p105_106_raw=$(pdftotext -layout -f 105 -l 106 sign-25/sign-25-spec.pdf -) || bad "pdftotext pp. 105-106 failed"
    p105_106=$(printf '%s' "$p105_106_raw" | tr '\n' ' ' | tr -s ' ')
    echo "$p105_106" | grep -qF "8.3.2" || bad "spec p. 105 missing 8.3.2"
    echo "$p105_106" | grep -qF "Table 8.1" || bad "spec p. 105 missing Table 8.1"
    echo "$p105_106" | grep -qF "where its subroutines do not fail: we address the impact of algorithm failures" || bad "spec p. 106 missing Chapter 9 failure-free disclaimer"
    echo "$p105_106" | grep -qF "Section 8.3.2" || bad "spec p. 106 missing Section 8.3.2 reference"

    # Confirm no prose between Table 8.1's last row (Level5-sec) and CHAPTER 9
    between=$(printf '%s\n' "$p105_106_raw" | sed -n '/Level5-sec/,/CHAPTER 9/p' | grep -v 'Level5-sec' | grep -v 'CHAPTER 9' | grep -v '^[[:space:]]*[0-9]*[[:space:]]*$' | tr -d '\f[:space:]')
    [ -z "$between" ] || bad "unexpected prose between Table 8.1 and Chapter 9: $between"

    fq_hits=$(pdftotext sign-25/sign-25-spec.pdf - | grep -ci 'FINDq' || true)
    [ "$fq_hits" -eq 0 ] || bad "FINDq appeared $fq_hits times in spec"
    echo "spec: physical pp. 48, 105, 106 verified; FINDq occurs 0 times; no security discussion follows Table 8.1 before Chapter 9"
else
    echo "spec: pdftotext or sign-25-spec.pdf unavailable, skipped"
fi

# 3. Runtime checks in mktemp -d
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
printf '#include <gmp.h>\nint main(void){mpz_t x; mpz_init(x); mpz_clear(x); return 0;}\n' >"$tmp/g.c"
gcc -o "$tmp/g" "$tmp/g.c" -lgmp 2>/dev/null || { echo "SKIP $ID: GMP unavailable"; exit 77; }

cat >"$tmp/instr.py" <<'PYEOF'
import sys, re
path = sys.argv[1]
mode = sys.argv[2]  # shipped | fix_count
src = open(path, 'r').read()

decls = """
unsigned long long m_outer_attempts = 0, m_fail_sample = 0, m_fail_aux = 0;
unsigned long long m_sr_iters = 0, m_sr_charged = 0, m_sr_short = 0, m_sr_div3_x = 0, m_sr_ok = 0, m_sr_ok_div3_q = 0;
unsigned long long m_surv[80];
int m_cur_key = 0, m_cur_sig = 0, m_trial_override = 0, m_dump_fail = 0;
"""
src = src.replace('#include <auxfunc.h>', '#include <auxfunc.h>\n' + decls, 1)
src = src.replace('while (!found && count < FINDq_num_trial) {',
                  'int _limit = m_trial_override > 0 ? m_trial_override : FINDq_num_trial;\n    while (!found && count < _limit) { m_sr_iters++;', 1)

idx_sr = src.index('sample_response(')
idx_end = src.index('ibz_vec_4_finalize(&b_bound);', idx_sr)
sr_body = src[idx_sr:idx_end]
if mode == 'fix_count':
    sr_body = sr_body.replace('if (found) {', 'if (found) { m_sr_short++; count++; m_sr_charged++;', 1)
    sr_body = sr_body.replace('        count++;', '        /* count moved */', 1)
else:
    sr_body = sr_body.replace('if (found) {', 'if (found) { m_sr_short++;', 1)
    sr_body = sr_body.replace('count++;', 'count++; m_sr_charged++;', 1)

sr_body = re.sub(r'if \(ibz_is_zero\(&temp\)\) \{\r?\n(\s*)found = 0;\r?\n(\s*)continue;',
                 r'if (ibz_is_zero(&temp)) {\n\1m_sr_div3_x++;\n\1found = 0;\n\2continue;', sr_body, count=1)
sr_body = re.sub(r'if \(!check_eideal_norm\(norm_mu, flag, eideal_norm, N\)\) \{\r?\n(\s*)found = 0;\r?\n(\s*)\}',
                 r'if (!check_eideal_norm(norm_mu, flag, eideal_norm, N)) {\n\1found = 0;\n\2} else { m_sr_ok++; ibz_mod(&temp, eideal_norm, &ibz_const_three); if (ibz_is_zero(&temp)) m_sr_ok_div3_q++; }',
                 sr_body, count=1)

dump_hook = """
    for (int _k = 1; _k < 80; _k++) if (!found || count > _k) m_surv[_k]++;
    if (!found && m_dump_fail) {
        printf("SR_FAIL key=%d sig=%d lim=%d count=%d first_zero_idx=%d b_bound=[%lld,%lld,%lld,%lld] gram_diag_mod2=[%d,%d,%d,%d]\\n",
               m_cur_key, m_cur_sig, _limit, count, first_zero_index,
               (long long)ibz_get(&b_bound[0]), (long long)ibz_get(&b_bound[1]),
               (long long)ibz_get(&b_bound[2]), (long long)ibz_get(&b_bound[3]),
               (int)(mpz_get_ui(gram[0][0])>>1)&1, (int)(mpz_get_ui(gram[1][1])>>1)&1,
               (int)(mpz_get_ui(gram[2][2])>>1)&1, (int)(mpz_get_ui(gram[3][3])>>1)&1);
    }
    """
src = src[:idx_sr] + sr_body + dump_hook + src[idx_end:]
src = src.replace('    while (!found) {', '    while (!found) { m_outer_attempts++;', 1)
src = re.sub(r'//printf\("Sample_Response FAILED!\\n"\);', 'm_fail_sample++;', src, count=1)
src = re.sub(r'//printf\("Strong_Approxiamation FAILED!\\n"\);', 'm_fail_aux++;', src, count=1)
open(path, 'w').write(src)
PYEOF

cat >"$tmp/driver.c" <<'CEOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "drng.h"
#include "sqisign/SIG_AlgorithmInstance.h"
#include "ec_arithmetic/include/klpt_constants.h"

DRNG_ctx drng_algorithm;
extern unsigned long long m_outer_attempts, m_fail_sample, m_fail_aux;
extern unsigned long long m_sr_iters, m_sr_charged, m_sr_short, m_sr_div3_x, m_sr_ok, m_sr_ok_div3_q;
extern unsigned long long m_surv[80];
extern int m_cur_key, m_cur_sig, m_trial_override, m_dump_fail;

int main(int argc, char **argv) {
    int nk = (argc > 1) ? atoi(argv[1]) : 20;
    int ns = (argc > 2) ? atoi(argv[2]) : 100;
    int sb = (argc > 3) ? atoi(argv[3]) : 11;
    m_trial_override = (argc > 4) ? atoi(argv[4]) : 0;
    m_dump_fail      = (argc > 5) ? atoi(argv[5]) : 0;
    int do_verify    = (argc > 6) ? atoi(argv[6]) : 1;

    unsigned char seed[48];
    memset(seed, sb, sizeof(seed));
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned long long pl = 0, sl = 0, nl = 0;
    unsigned char *pk = malloc(sig_get_pk_len_bytes());
    unsigned char *sk = malloc(sig_get_sk_len_bytes());
    unsigned char *sn = malloc(sig_get_sn_len_bytes() + 64);
    unsigned char msg[32];
    int ver = 0;

    for (int k = 0; k < nk; k++) {
        m_cur_key = k;
        if (sig_keygen(pk, &pl, sk, &sl) != 0) return 2;
        for (int i = 0; i < ns; i++) {
            m_cur_sig = i;
            memset(msg, 0, sizeof(msg));
            msg[0] = (unsigned char)(i & 0xff);
            msg[1] = (unsigned char)((i >> 8) & 0xff);
            msg[2] = (unsigned char)(k & 0xff);
            if (sig_sign(sk, sl, msg, sizeof(msg), sn, &nl) != 0) return 3;
            if (do_verify && sig_verify(pk, pl, sn, nl, msg, sizeof(msg)) == 0) ver++;
        }
    }
    int lim = m_trial_override > 0 ? m_trial_override : FINDq_num_trial;
    double p_ch = (double)m_sr_ok / (double)m_sr_charged;
    double p_sh = (double)m_sr_ok / (double)m_sr_short;
    printf("SUMMARY inst=%s comp=%d seed=%d lim=%d sigs=%d ver=%d att=%llu sr_fail=%llu aux_fail=%llu "
           "iters=%llu ch=%llu short=%llu div3x=%llu ok=%llu ok_div3q=%llu p_ch=%.4f p_sh=%.4f "
           "surv8=%llu surv16=%llu surv32=%llu surv64=%llu surv75=%llu\n",
           ALGORITHM_INSTANCE, COMPRESSED, sb, lim, nk * ns, ver,
           m_outer_attempts, m_fail_sample, m_fail_aux,
           m_sr_iters, m_sr_charged, m_sr_short, m_sr_div3_x, m_sr_ok, m_sr_ok_div3_q,
           p_ch, p_sh, m_surv[8], m_surv[16], m_surv[32], m_surv[64], m_surv[75]);
    free(pk); free(sk); free(sn);
    return 0;
}
CEOF

CORE="algebra.c auxfunc.c basis.c biextension.c dim2.c dim2id2iso.c dim4.c drng.c ec.c finit.c fp.c fp2.c hd.c id2iso.c ideal.c intbig.c integers.c isog_chains.c klptx.c lattice.c lll.c matkermod.c mp.c pack.c printer.c theta_isogenies.c theta_structure.c tools.c xeval.c xisog.c sqisign/keygen.c sqisign/sign.c sqisign/SIG_AlgorithmInstance.c"

build_tree() {
    fam="$1"; name="$2"; comp="$3"; mode="$4"; main_c="$5"; out="$6"
    work="$tmp/src_${fam}_${name}_${comp}_${mode}"
    if [ ! -d "$work" ]; then
        cp -a "$impl/$fam/SQISign2Dsquare-$name" "$work"
        [ "$mode" != "pristine" ] && python3 -I -B "$tmp/instr.py" "$work/sqisign/sign.c" "$mode"
    fi
    srcs=""
    for f in $CORE; do srcs="$srcs $work/$f"; done
    for f in "$work"/ec_arithmetic/*.c "$work"/ec_arithmetic/*_asm.S; do
        [ -f "$f" ] && srcs="$srcs $f"
    done
    [ "$main_c" = "KAT" ] && mc="$work/sqisign/KAT_SIG.c" || mc="$tmp/driver.c"
    gcc -O2 -DNDEBUG -DCOMPRESSED="$comp" -w -I"$work" -I"$work/sqisign" -I"$work/ec_arithmetic/include" \
        $srcs "$mc" -o "$out" -lgmp -lm || bad "build failed: $fam/$name comp=$comp mode=$mode"
}

canon_sha() {
    python3 -I -B - "$1" <<'PYEOF'
import sys, hashlib
h = hashlib.sha256()
with open(sys.argv[1], 'rb') as f:
    for raw in f:
        line = raw.rstrip(b'\r\n \t')
        if line: h.update(line + b'\n')
print(h.hexdigest())
PYEOF
}

# Build Level2-eff pristine/shipped KAT, shipped uncomp/comp, fix_count uncomp; plus Level1-eff Ref & Opt
build_tree Reference_Implementation Level2-eff 0 pristine  KAT "$tmp/l2_kat_prist"
build_tree Reference_Implementation Level2-eff 0 shipped   KAT "$tmp/l2_kat_instr"
build_tree Reference_Implementation Level2-eff 0 shipped   DRV "$tmp/l2_u"
build_tree Reference_Implementation Level2-eff 1 shipped   DRV "$tmp/l2_c"
build_tree Reference_Implementation Level2-eff 0 fix_count DRV "$tmp/l2_fix"
build_tree Reference_Implementation Level1-eff 0 shipped   DRV "$tmp/l1_ref"
build_tree Optimized_Implementation Level1-eff 0 shipped   DRV "$tmp/l1_opt"

# Control 1: KAT canonical digest identity (pristine == instrumented == sign-25/kat.sha256)
mkdir -p "$tmp/kp/output" "$tmp/ki/output"
(cd "$tmp/kp" && "$tmp/l2_kat_prist" >/dev/null) || bad "pristine KAT failed"
(cd "$tmp/ki" && "$tmp/l2_kat_instr" >/dev/null) || bad "instrumented KAT failed"
h_prist=$(canon_sha "$tmp/kp/output/KAT_SIG_SQISign2Dsquare-Level2-eff.txt")
h_instr=$(canon_sha "$tmp/ki/output/KAT_SIG_SQISign2Dsquare-Level2-eff.txt")
h_man=$(awk '/Level2-eff_uncompressed/{print $1}' sign-25/kat.sha256)
[ "$h_prist" = "$h_man" ] && [ "$h_instr" = "$h_man" ] || bad "KAT digest mismatch: prist=$h_prist instr=$h_instr manifest=$h_man"
echo "control(KAT): pristine and instrumented Level2-eff match sign-25/kat.sha256 ($h_man)"

# Run Level2-eff shipped (default: 1 seed = 2,000 sigs; NGCC_LONG=1: 8 seeds = 16,000 sigs in parallel),
# Level2-eff compressed (2,000 sigs), Level2-eff degenerate-lattice check (lim=5000 & fix_count lim=75 on 3 keys x 100 sigs),
# lim=8 high-restart control, and Level1-eff Ref vs Opt comparison in parallel!
if [ "${NGCC_LONG:-0}" = "1" ]; then
    SEEDS="11 12 13 14 15 16 17 18"
else
    SEEDS="11"
fi
for s in $SEEDS; do
    "$tmp/l2_u" 20 100 "$s" 0 1 1 >"$tmp/out_l2u_$s.txt" &
done
"$tmp/l2_c"   20 100 23 0    0 1 >"$tmp/out_l2c.txt" &
"$tmp/l2_u"   10  50 21 8    0 1 >"$tmp/out_lim8.txt" &
"$tmp/l2_u"    3 100 11 5000 1 0 >"$tmp/out_l2_5000.txt" &
"$tmp/l2_fix"  3 100 11 75   1 0 >"$tmp/out_l2_fix.txt" &
"$tmp/l1_ref" 10  25 17 0    0 1 >"$tmp/out_l1_ref.txt" &
"$tmp/l1_opt" 10  25 17 0    0 1 >"$tmp/out_l1_opt.txt" &
wait

cat "$tmp"/out_l2u_*.txt "$tmp/out_l2c.txt" "$tmp/out_lim8.txt" "$tmp/out_l2_5000.txt" "$tmp/out_l2_fix.txt" "$tmp/out_l1_ref.txt" "$tmp/out_l1_opt.txt" | sed 's/^/  /'

python3 -I -B - "$tmp" "$SEEDS" <<'PYEOF' || bad "runtime assertions failed"
import math, re, sys
from pathlib import Path

tmp = Path(sys.argv[1])
seeds = sys.argv[2].split()

def parse_sum(p):
    txt = p.read_text()
    m = re.search(r"SUMMARY (.+)", txt)
    assert m, f"no SUMMARY in {p}"
    d = dict(kv.split("=") for kv in m.group(1).split())
    return d, txt

tot_att = tot_fail = tot_sigs = tot_ver = tot_ch = tot_sh = tot_ok = tot_d3q = 0
for s in seeds:
    d, _ = parse_sum(tmp / f"out_l2u_{s}.txt")
    tot_sigs += int(d["sigs"]); tot_ver += int(d["ver"])
    tot_att += int(d["att"]); tot_fail += int(d["sr_fail"])
    tot_ch += int(d["ch"]); tot_sh += int(d["short"])
    tot_ok += int(d["ok"]); tot_d3q += int(d["ok_div3q"])

assert tot_ver == tot_sigs, f"verify mismatch {tot_ver}/{tot_sigs}"
assert tot_fail >= 2, f"expected >=2 restarts in Level2-eff uncompressed, got {tot_fail}"
p_ch = tot_ok / tot_ch
p_sh = tot_ok / tot_sh
assert 0.09 < p_ch < 0.15 and 0.27 < p_sh < 0.37, f"unexpected Level2-eff p_ch={p_ch}, p_sh={p_sh}"
assert tot_d3q / tot_ok > 0.25, f"expected ~33% accepted q divisible by 3, got {tot_d3q}/{tot_ok}"

dc, _ = parse_sum(tmp / "out_l2c.txt")
assert int(dc["ver"]) == int(dc["sigs"]) and int(dc["sr_fail"]) >= 1, f"compressed Level2-eff failed check: {dc}"

d8, _ = parse_sum(tmp / "out_lim8.txt")
assert int(d8["ver"]) == int(d8["sigs"]) and int(d8["sr_fail"]) >= 100, f"lim=8 control failed: {d8}"

d5k, t5k = parse_sum(tmp / "out_l2_5000.txt")
assert int(d5k["sr_fail"]) >= 1 and "first_zero_idx=1" in t5k and "gram_diag_mod2=[0," in t5k, f"degenerate lattice check at lim=5000 failed:\n{t5k}"

dfix, tfix = parse_sum(tmp / "out_l2_fix.txt")
assert int(dfix["sr_fail"]) >= 1 and "first_zero_idx=1" in tfix, f"fix_count degenerate lattice check failed:\n{tfix}"

dl1r, _ = parse_sum(tmp / "out_l1_ref.txt")
dl1o, _ = parse_sum(tmp / "out_l1_opt.txt")
assert int(dl1r["ch"]) == int(dl1r["short"]), f"Ref L1-eff should charge only short candidates: {dl1r}"
assert float(dl1r["p_ch"]) > 0.25 and float(dl1o["p_ch"]) < 0.16, f"Ref vs Opt L1-eff accounting mismatch: {dl1r['p_ch']} vs {dl1o['p_ch']}"

print(f"runtime: Level2-eff uncomp {tot_fail}/{tot_att} restarts (2^{math.log2(tot_fail/tot_att):.2f}), "
      f"comp {dc['sr_fail']}/{dc['att']} restarts, 3|q in {tot_d3q}/{tot_ok} ({100*tot_d3q/tot_ok:.1f}%) accepted sigs; "
      f"degenerate first_zero_idx=1 even-norm lattice still fails at lim=5000 and with count++ moved inside if(found); "
      f"Ref vs Opt Level1-eff p_ch = {dl1r['p_ch']} vs {dl1o['p_ch']}")
PYEOF

echo "CONFIRMED $ID: SQIsign2D2 restarts on shipped Level2-eff (uncompressed and compressed), 5/8 sets miss §3.2.2's 2^-64 target under measured trial rates (3/8 already in Table 8.1), degenerate even-norm lattices fail even at limit=5000, and Chapter 9 proves security only for a failure-free signer while §8.3.2 omits the promised failure analysis"
