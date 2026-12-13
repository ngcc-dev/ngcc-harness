#!/usr/bin/env python3
"""kem-19-10: Theorem 4.3's Game 3 -> Game 4 step cannot simulate Cv from a CRT-MLWR sample on Cu.

Checks the frozen specification text (Theorem 4.3, Games G4 and G5, Definition 2.8, Algorithm 11)
and the reference encryption, where one secret s' enters both Cu and Cv.  A toy enumeration then
shows that replacing Cv by a value computed from an independent secret, which is all a reduction
holding only (A, Cu) can do, changes the joint distribution.  The toy is not a Lore attack.
"""
from fractions import Fraction
from pathlib import Path
import itertools, os, subprocess, sys

ID = "kem-19-10"
root = Path(os.environ.get("NGCC_ROOT", Path(__file__).resolve().parent.parent))
spec = root / "kem-19" / "kem-19-spec.pdf"
enc = (root / "kem-19" / "Implementations and Test_Vectors" / "Implementations" /
       "Reference_Implementation" / "Lore-SM3" / "Lore-L1" / "indcpa.c")
for p in (spec, enc):
    if not p.is_file():
        print(f"SKIP {ID}: {p} missing"); sys.exit(77)
try:
    text = subprocess.run(["pdftotext", "-layout", str(spec), "-"], check=True,
                          capture_output=True, text=True).stdout
except (OSError, subprocess.CalledProcessError):
    print(f"SKIP {ID}: pdftotext unavailable"); sys.exit(77)
flat = " ".join(text.split())
anchors = (
    "Theorem 4.3 (IND-CPA security of Lore.PKE)",
    "Definition 2.8 (Decision-CRT MLWR",
    "Game G4 : Here we replace the compressed ciphertext components C′uq and Cut by uniformly random elements",
    "Under the same CRT MLWR assumption applied to Cu",
    "By the MLWE assumption (specifically, the term b′⊤ s′ +e′′ is pseudo-",
    "Algorithm 11 PKE Encryption",
    "Cuq ← A⊤ s′ mod q, Cut ← A⊤ s′ mod t",
    "6: Cvq ← b′⊤ ′ q s +Encode(µ, n, κ, λ)+e ′′ mod q",
)
for a in anchors:
    if a not in flat:
        print(f"NOT CONFIRMED {ID}: specification anchor missing: {a}"); sys.exit(1)
src = enc.read_text(errors="replace")
for a in ("poly_crt_vec_pointwise_acc_montgomery_sparse(&cu_final.vec[i], &at_ntt[i], &sp_crt, sp_t_sparse);",
          "poly_crt_vec_pointwise_acc_montgomery_sparse(&cv_crt, (const poly_crt_vec*)&b_ntt, &sp_crt, sp_t_sparse);"):
    if a not in src:
        print(f"NOT CONFIRMED {ID}: reference anchor missing: {a}"); sys.exit(1)
line = lambda a: 1 + src[:src.index(a)].count("\n")
print("spec: Theorem 4.3, Games G4/G5, Definition 2.8 and Algorithm 11 lines 4 and 6 present")
print(f"reference: Lore-SM3/Lore-L1/indcpa.c:{line('&cu_final.vec[i], &at_ntt[i], &sp_crt')} (Cu) and "
      f":{line('(const poly_crt_vec*)&b_ntt, &sp_crt')} (Cv) use the same sp_crt")

# Toy: Z_q with q = 17, scalar A and b uniform, s' and e'' in {-1, 0, 1}, Cu = round(4 A s'/q),
# Cv = b s' + e'' mod q.  Real: (A, b, Cu, Cv) with one s'.  Simulated: Cv from an independent s''.
q, p = 17, 4
w = {-1: Fraction(1, 4), 0: Fraction(1, 2), 1: Fraction(1, 4)}
rnd = lambda x: ((p * (x % q) * 2 + q) // (2 * q)) % p
real, sim = {}, {}
for A, b in itertools.product(range(q), repeat=2):
    pab = Fraction(1, q * q)
    for s, e, s2 in itertools.product(w, repeat=3):
        pr = pab * w[s] * w[e] * w[s2]
        k1 = (A, b, rnd(A * s), (b * s + e) % q)
        k2 = (A, b, rnd(A * s), (b * s2 + e) % q)
        real[k1] = real.get(k1, 0) + pr
        sim[k2] = sim.get(k2, 0) + pr
tv = sum(abs(real.get(k, 0) - sim.get(k, 0)) for k in set(real) | set(sim)) / 2
print(f"toy statistical distance, shared versus independent secret in Cv: {float(tv):.4f}")
if tv <= 0:
    print(f"NOT CONFIRMED {ID}: toy distributions agree"); sys.exit(1)
print("LIMITATION: proof-step check and toy only; no Lore distinguisher or key recovery")
print(f"PROOF GAP {ID} CONFIRMED: Game G4 needs Cv, which depends on the CRT-MLWR secret of Cu, so Theorem 4.3 does not follow from Definition 2.8 and MLWE as stated")
