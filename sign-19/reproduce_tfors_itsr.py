#!/usr/bin/env python3
"""sign-19-13: Algorithm 19 has no TFORS length bound, so verifiers written from it accept
interleaved-target subset-resilience (ITSR) forgeries below the 128-, 256- and 512-bit levels.

After q_s = 2^64 signatures (the specification's per-key count), a forger hashes fresh (R, M, ctr)
until the TFORS instance and all k selected leaves were revealed by earlier signatures on that
instance, then assembles the TFORS signature from the revealed leaves and reuses their hypertree
signature.  Model: H_msg and H2 random oracles; k distinct sets of k', positions uniform on t = 2^a;
the instance has delta ~ Poisson(2^(64-h)) earlier signatures.  Per H_msg trial the success is
E_delta[e_k(c) / C(k', k)] with c_j = 1 - (1 - 1/t)^gamma_j (exact up to Monte Carlo over
the earlier set choices).  Algorithm 19 checks only that the transmitted length equals the Octopus
count; the submitted verifiers also require it to be at most SPX_TFORS_SIG_MAX (sign.c:54), which
the target must then pass too.  NGCC_LONG=1 measures that case: earlier signatures are drawn from
the signer's forced-pruning rule, and covered targets are kept only if they pass the bound.
"""
import math, os, subprocess, sys
from pathlib import Path

ID = "sign-19-13"
try:
    import numpy as np
except ImportError:
    print(f"SKIP {ID}: numpy unavailable"); sys.exit(77)
root = Path(os.environ.get("NGCC_ROOT", Path(__file__).resolve().parent.parent))
base = root / "sign-19" / "Implementations and Test_Vectors" / "Implementations"
spec = root / "sign-19" / "sign-19-spec.pdf"
SETS = ("128s", "256f", "512s")
LEVEL = {"128s": 128, "256f": 256, "512s": 512}
LONG = os.environ.get("NGCC_LONG") == "1"

def bad(m): print(f"NOT CONFIRMED {ID}: {m}"); sys.exit(1)

# 1. source and specification checks
P = {}
for s in SETS:
    keys = {}
    for hf in ("SM3", "SHAKE"):
      for tree, d in ((f"ref {hf}", base / "Reference_Implementation" / f"Phoenix-{hf}-{s}"),
                      (f"avx2 {hf}", base / "Optimized_Implementation" / "avx2" / f"Phoenix-{hf}-{s}-avx2")):
        if not d.is_dir(): print(f"SKIP {ID}: {d} missing"); sys.exit(77)
        src = d / "sign.c" if (d / "sign.c").is_file() else d / "SIG_AlgorithmInstance.c"
        sc = src.read_text(errors="replace")
        if "return tfors_siglen >= tfors_sig_min && tfors_siglen <= SPX_TFORS_SIG_MAX;" not in sc or \
           "if (!tfors_siglen_is_valid(tfors_siglen) ||" not in sc:
            bad(f"{tree} {s}: SPX_TFORS_SIG_MAX check not found")
        hdr = (d / "params" / f"params-phoenix-{hf.lower()}-{s}.h").read_text()
        v = {}
        for name in ("SPX_N", "SPX_FULL_HEIGHT", "SPX_TFORS_A", "SPX_TFORS_K_PRIME", "SPX_TFORS_K", "SPX_TFORS_SIG_MAX"):
            for ln in hdr.splitlines():
                f = ln.split()
                if len(f) >= 3 and f[0] == "#define" and f[1] == name: v[name] = int(f[2])
        keys[tree] = v
    core = lambda x: {kk: vv for kk, vv in keys[x].items() if kk != "SPX_TFORS_SIG_MAX"}
    if any(core(x) != core("ref SM3") for x in keys): bad(f"{s}: SM3, SHAKE, reference and AVX2 parameters differ")
    other = sorted({f"{x} {keys[x]['SPX_TFORS_SIG_MAX']}" for x in keys
                    if keys[x]["SPX_TFORS_SIG_MAX"] != keys["ref SM3"]["SPX_TFORS_SIG_MAX"]})
    if other: print(f"note: {s} SPX_TFORS_SIG_MAX differs in " + ", ".join(other) + "; costs below use the SM3 reference bound")
    v = keys["ref SM3"]
    P[s] = (v["SPX_N"], v["SPX_FULL_HEIGHT"], v["SPX_TFORS_A"], v["SPX_TFORS_K"], v["SPX_TFORS_K_PRIME"], v["SPX_TFORS_SIG_MAX"])
try:
    flat = " ".join(subprocess.run(["pdftotext", "-layout", str(spec), "-"], check=True,
                                   capture_output=True, text=True).stdout.split())
except (OSError, subprocess.CalledProcessError):
    print(f"SKIP {ID}: pdftotext unavailable"); sys.exit(77)
i18 = flat.find("Algorithm 18 Phoenix sign internal"); i19 = flat.find("Algorithm 19 Phoenix verify internal")
i7 = flat.find("7 Security Proof of Phoenix", i19)
if min(i18, i19, i7) < 0: bad("Algorithm 18/19 not found in the specification")
alg18, alg19 = flat[i18:i19], flat[i19:i7]
for a in ("if siglenTFORS ≤ TFORS SIG MAX then",):
    if a not in alg18: bad(f"Algorithm 18 anchor missing: {a}")
for a in ("expectedLenTFORS ← (k + authCount) · n", "if siglenTFORS ̸= expectedLenTFORS then"):
    if a not in alg19: bad(f"Algorithm 19 anchor missing: {a}")
if "SIG MAX" in alg19: bad("Algorithm 19 mentions TFORS SIG MAX")
if "number of supported signatures (264 )" not in flat: bad("2^64 signature count not found")
print("spec: Algorithm 18 stops at TFORS SIG MAX; Algorithm 19 checks only siglen = (k + authCount) n; 2^64 signatures per key (Sect. 8)")
print("code: SM3 and SHAKE reference and AVX2 verifiers reject siglen > SPX_TFORS_SIG_MAX (sign.c:54); shared parameters " +
      ", ".join(f"{s}: n={P[s][0]} h={P[s][1]} a={P[s][2]} k={P[s][3]} k'={P[s][4]} max={P[s][5]}" for s in SETS))

def lse(xs):
    xs = [x for x in xs if x > -math.inf]; m = max(xs)
    return m + math.log2(sum(2.0 ** (x - m) for x in xs))
def pois(lam_log2, d):
    lam = 2.0 ** lam_log2
    return (d * math.log(lam) - lam - math.lgamma(d + 1)) / math.log(2)
def ek(cvec, k):                       # e_k of each row, rows scaled to avoid underflow
    e = np.zeros((cvec.shape[0], k + 1)); e[:, 0] = 1.0
    for j in range(cvec.shape[1]):
        e[:, 1:] = e[:, 1:] + cvec[:, j:j + 1] * e[:, :-1]
    return e[:, k]
def auth_count(leaves, H):             # Octopus: sum_{l=1}^{H-1} |N_l| + 2 - k
    L = np.sort(leaves, axis=1); tot = np.zeros(L.shape[0], dtype=np.int64)
    for l in range(1, H):
        v = L >> l; tot += 1 + np.count_nonzero(v[:, 1:] != v[:, :-1], axis=1)
    return tot + 2 - L.shape[1]

rng = np.random.default_rng(20261212)
res = {}
for s in SETS:
    n, h, a, k, kp, sm = P[s]; t = 2 ** a; lam = 64 - h; H = a + int(math.log2(kp))
    lc = math.log2(math.comb(kp, k))
    # spec verifier: earlier signatures' set choices sampled, coverage exact given them
    terms = []; reps = 400
    for d in range(1, 80):
        pl = pois(lam, d)
        if pl < -140: 
            if d > 2 ** max(lam, 0): break
            continue
        sel = np.argsort(rng.random((reps * d, kp)), axis=1)[:, :k]
        inc = np.zeros((reps * d, kp)); np.put_along_axis(inc, sel, 1.0, axis=1)
        gam = inc.reshape(reps, d, kp).sum(axis=1)
        c = t * (1 - (1 - 1 / t) ** gam)
        e = ek(c, k); e = e[e > 0]
        if e.size == 0: continue
        terms.append(pl + math.log2(e.sum() / reps) - k * a - lc)
    spec_cost = -lse(terms)
    # forced-pruning acceptance rate of a random digest under the submitted bound
    B = 400000
    sets = np.argsort(rng.random((B, kp)), axis=1)[:, :k]; pos = rng.integers(0, t, size=(B, k))
    pacc = float(np.mean((k + auth_count(pos * kp + sets, H)) * n <= sm))
    res[s] = (spec_cost, pacc)
    print(f"Phoenix-{s}: Algorithm 19 verifier: ITSR forgery after 2^64 signatures costs 2^{spec_cost:.2f} H_msg trials "
          f"(level {LEVEL[s]}); a random digest passes the SPX_TFORS_SIG_MAX bound with probability 2^{math.log2(pacc):.2f}", flush=True)

if LONG:
    def accepted(cnt, n, a, k, kp, sm):
        H = a + int(math.log2(kp)); S = []; Q = []
        while sum(len(x) for x in S) < cnt:
            st = np.argsort(rng.random((100000, kp)), axis=1)[:, :k]; ps = rng.integers(0, 2 ** a, size=(100000, k))
            ok = (k + auth_count(ps * kp + st, H)) * n <= sm; S.append(st[ok]); Q.append(ps[ok])
        return np.concatenate(S)[:cnt], np.concatenate(Q)[:cnt]
    DL = {"128s": range(1, 8), "256f": range(8, 29), "512s": range(10, 31)}
    for s in SETS:
        n, h, a, k, kp, sm = P[s]; t = 2 ** a; H = a + int(math.log2(kp)); lc = math.log2(math.comb(kp, k))
        terms = []
        for d in DL[s]:
            vals = []
            for _ in range(8):
                hs, hp = accepted(d, n, a, k, kp, sm)
                rev = [set() for _ in range(kp)]
                for sr, pr in zip(hs, hp):
                    for j, x in zip(sr, pr): rev[j].add(int(x))
                r = np.array([len(x) for x in rev], dtype=float)
                if np.count_nonzero(r) < k: vals.append(-math.inf); continue
                E = np.zeros((kp + 1, k + 1)); E[kp, 0] = 1.0
                for j in range(kp - 1, -1, -1):
                    E[j, 0] = 1.0; E[j, 1:] = E[j + 1, 1:] + r[j] * E[j + 1, :-1]
                M = 20000; m = np.full(M, k); ch = np.zeros((M, kp), dtype=bool)
                for j in range(kp):           # covered target: sets weighted by r_j, positions among revealed
                    den = E[j, m]; pr = np.where(m > 0, r[j] * E[j + 1, np.maximum(m - 1, 0)] / np.where(den > 0, den, 1), 0)
                    inc = rng.random(M) < pr; ch[:, j] = inc; m = m - inc
                ra = np.zeros((kp, int(r.max())), dtype=np.int64)
                for j in range(kp): lst = sorted(rev[j]); ra[j, :len(lst)] = lst
                cols = np.nonzero(ch)[1].reshape(M, k); pick = (rng.random((M, k)) * r[cols]).astype(np.int64)
                f = float(np.mean((k + auth_count(ra[cols, pick] * kp + cols, H)) * n <= sm))
                cover = math.log2(E[0, k]) - lc - k * a
                vals.append(cover + math.log2(f) if f > 0 else -math.inf)
            fin = [v for v in vals if v > -math.inf]
            if fin: terms.append(pois(64 - h, d) + lse(fin) - math.log2(len(vals)))
        ref_cost = -lse(terms)
        print(f"Phoenix-{s}: submitted verifier (SPX_TFORS_SIG_MAX): 2^{ref_cost:.2f} H_msg trials (level {LEVEL[s]})", flush=True)
        if ref_cost <= LEVEL[s]: bad(f"{s}: the submitted verifier is also below the level")

below = [s for s in SETS if res[s][0] < LEVEL[s] - 0.5]
if below != list(SETS): bad("not every set is below its level for the Algorithm 19 verifier: " + ", ".join(f"{s} {res[s][0]:.2f}" for s in SETS))
print("LIMITATION: costs are computed from the random-oracle model above; no forgery was run")
print(f"ATTACK {ID} Phoenix-SM3/SHAKE-128s,-256f,-512s CONFIRMED: a verifier written from Algorithm 19 accepts ITSR forgeries assembled from 2^64 signatures at " +
      ", ".join(f"2^{res[s][0]:.1f}" for s in SETS) + " H_msg trials" + ("; the submitted verifiers' length bound keeps them above the levels" if LONG else ""))
