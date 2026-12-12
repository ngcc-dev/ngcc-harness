#!/usr/bin/env python3
"""sign-25-8 SQIsign2D2: a compressed verifier never returns on a crafted public key.

In the compressed verifier (COMPRESSED == 1 branch of protocols_verif_internal, sqisign/sign.c)
the hash comparison only updates `verif`; the function goes on to call
ec_curve_to_basis_3(&B3, &pk->curve).  That search (basis.c, the `while (1)` loops of
ec_curve_to_basis_3) multiplies each candidate point by the cofactor (p+1)/3^g and leaves the
loop only when POWER_OF_3 triplings reach the identity.  On a curve that is not one of the
scheme's supersingular curves no point qualifies, and nothing bounds the loop.  The public key
is decoded without any curve check.

Each case below is verified in a child process with a timeout: the honest key and signature
(accept), a changed message (reject), the honest key with a crafted signature curve (reject),
three crafted public keys with the honest signature and one with an all-zero signature (no
return), and the same crafted key on the uncompressed instance (reject).  The default run uses
Level1-eff and Level2-eff; NGCC_LONG=1 runs all eight levels.
"""
import concurrent.futures as cf
import ctypes
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("NGCC_ROOT") or HERE.parent)
CAND = ROOT / "sign-25"
IMPL = CAND / "Implementations"
ID = "sign-25-8"
U8 = ctypes.c_ubyte
ULL = ctypes.c_ulonglong
ALL = [f"Level{l}-{v}" for l in (1, 2, 3, 5) for v in ("eff", "sec")]
SETS = ALL if os.environ.get("NGCC_LONG") == "1" else ["Level1-eff", "Level2-eff"]

CHILD = r'''
import ctypes, hashlib, json, sys
U8 = ctypes.c_ubyte; ULL = ctypes.c_ulonglong
def arr(d, extra=64):
    b = (U8 * (len(d) + extra))(); ctypes.memmove(b, bytes(d), len(d)); return b
L = ctypes.CDLL(sys.argv[1])
L.ngcc_seed.argtypes = [ctypes.POINTER(U8), ULL]
d = hashlib.sha512(b"fresh verifier").digest(); L.ngcc_seed(arr(d), len(d))
a = json.loads(sys.stdin.read()); pk, sn, m = (bytes.fromhex(a[k]) for k in ("pk", "sn", "m"))
L.sig_verify.argtypes = [ctypes.POINTER(U8), ULL] * 3; L.sig_verify.restype = ctypes.c_int
print("RESULT", L.sig_verify(arr(pk), len(pk), arr(sn), len(sn), arr(m), len(m)), flush=True)
'''


def arr(d, extra=64):
    b = (U8 * (len(d) + extra))()
    ctypes.memmove(b, bytes(d), len(d))
    return b


def verify(lib, pk, sn, m, timeout):
    t0 = time.time()
    try:
        p = subprocess.run([sys.executable, "-I", "-c", CHILD, str(lib)],
                           input=json.dumps({"pk": pk.hex(), "sn": sn.hex(), "m": m.hex()}),
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "no return", time.time() - t0
    r = [ln.split()[1] for ln in p.stdout.splitlines() if ln.startswith("RESULT ")]
    return ("accept" if r[-1] == "0" else "reject") if r else f"rc={p.returncode}", time.time() - t0


def keypair_and_signature(lib, label, m):
    L = ctypes.CDLL(str(lib))
    for f in ("pk", "sk", "sn"):
        getattr(L, f"sig_get_{f}_len_bytes").restype = ULL
    sz = {f: int(getattr(L, f"sig_get_{f}_len_bytes")()) for f in ("pk", "sk", "sn")}
    P, PL = ctypes.POINTER(U8), ctypes.POINTER(ULL)
    L.ngcc_seed.argtypes = [P, ULL]
    L.sig_keygen.argtypes = [P, PL, P, PL]
    L.sig_sign.argtypes = [P, ULL, P, ULL, P, PL]
    d = hashlib.sha512(f"{ID} {label}".encode()).digest()
    L.ngcc_seed(arr(d), len(d))
    pk, sk = (U8 * (sz["pk"] + 64))(), (U8 * (sz["sk"] + 64))()
    pl, sl = ULL(sz["pk"]), ULL(sz["sk"])
    assert L.sig_keygen(pk, ctypes.byref(pl), sk, ctypes.byref(sl)) == 0
    pk, sk = bytes(pk)[:pl.value], bytes(sk)[:sl.value]
    sn, nl = (U8 * (sz["sn"] + 4096))(), ULL(sz["sn"])
    assert L.sig_sign(arr(sk), len(sk), arr(m), len(m), sn, ctypes.byref(nl)) == 0
    return pk, bytes(sn)[:nl.value]


def level_params(s):
    d = IMPL / f"Reference_Implementation/SQISign2Dsquare-{s}"
    fpb = int(re.search(r"#define FP_ENCODED_BYTES (\d+)",
                        (d / "ec_arithmetic/include/encoded_sizes.h").read_text()).group(1))
    fp = next((d / "ec_arithmetic").glob("fp_p*.c"))
    p = int(re.search(r"m = 0x([0-9a-f]+)", fp.read_text()).group(1), 16)
    return fpb, p


def set_coeff(b, fpb, re_, im_):
    b = bytearray(b)
    b[0:fpb] = re_.to_bytes(fpb, "little")
    b[fpb:2 * fpb] = im_.to_bytes(fpb, "little")
    return bytes(b)


def source_checks():
    n = 0
    for fam in ("Reference", "Optimized"):
        for s in ALL:
            d = IMPL / f"{fam}_Implementation/SQISign2Dsquare-{s}"
            sign = (d / "sqisign/sign.c").read_text()
            basis = (d / "basis.c").read_text()
            pack = (d / "pack.c").read_text()
            vf = sign[sign.index("protocols_verif_internal(signature_t *sig"):]
            comp = vf[vf.index("#elif COMPRESSED == 1"):]
            body = comp[comp.index("hash_to_challenge(out, &E_com, m, pk, l);"):]
            ok = ("verif = verif & (memcmp((void*)out, (void*)sig->chall, (NWORDS_ORDER_3)*sizeof(digit_t)) == 0);" in body
                  and "ec_curve_to_basis_3(&B3, &pk->curve);" in body
                  and body.index("verif = verif & (memcmp") < body.index("ec_curve_to_basis_3(&B3, &pk->curve);")
                  and "return" not in body[:body.index("ec_curve_to_basis_3(&B3, &pk->curve);")])
            fn = basis[basis.index("ec_curve_to_basis_3(ec_basis_t* PQ3, const ec_curve_t* curve)"):]
            fn = fn[:fn.index("\n}\n")]
            ok &= fn.count("while (1) {") == 2 and "xTPL(&P3, &P, &A3);" in fn and "if (ec_is_zero(&P3)) {" in fn
            dec = pack[pack.index("public_key_from_bytes(public_key_t *pk, const unsigned char *enc)"):]
            dec = dec[:dec.index("\n}\n")]
            ok &= "enc = ec_curve_from_bytes(&pk->curve, enc);" in dec and "verify" not in dec
            if not ok:
                print(f"NOT CONFIRMED {ID}: {d} differs from the cited source")
                return False
            n += 1
    print(f"source: in {n}/16 trees the compressed verifier calls ec_curve_to_basis_3(&B3, &pk->curve) after the "
          f"hash comparison without returning; its two while (1) searches are unbounded; public_key_from_bytes checks nothing")
    return True


def run(s):
    comp = CAND / f"lib/libSQISign2Dsquare-{s}_compressed.so"
    unc = CAND / f"lib/libSQISign2Dsquare-{s}_uncompressed.so"
    fpb, p = level_params(s)
    m = b"SQIsign2D2 public-key loop"
    pk, sn = keypair_and_signature(comp, s + " c", m)
    upk, usn = keypair_and_signature(unc, s + " u", m)
    re0 = int.from_bytes(pk[:fpb], "little") % p
    im0 = int.from_bytes(pk[fpb:2 * fpb], "little") % p
    r = int.from_bytes(hashlib.sha512(f"{ID} {s} random A".encode()).digest() * 3, "little")
    honest, t_h = verify(comp, pk, sn, m, 120)
    hang = max(5.0, 30 * t_h)
    ure0 = int.from_bytes(upk[:fpb], "little") % p
    sre0 = int.from_bytes(sn[:fpb], "little") % p
    sim0 = int.from_bytes(sn[fpb:2 * fpb], "little") % p
    cases = [
        ("control: changed message", comp, pk, sn, m + b"!", "reject"),
        ("control: honest key, signature curve A.re+1", comp, pk, set_coeff(sn, fpb, (sre0 + 1) % p, sim0), m, "reject"),
        ("public key A.re+1, honest signature", comp, set_coeff(pk, fpb, (re0 + 1) % p, im0), sn, m, "no return"),
        ("public key A=3, honest signature", comp, set_coeff(pk, fpb, 3, 0), sn, m, "no return"),
        ("public key A random in Fp2, honest signature", comp, set_coeff(pk, fpb, r % p, (r >> 1100) % p), sn, m,
         "no return"),
        ("public key A.re+1, all-zero signature", comp, set_coeff(pk, fpb, (re0 + 1) % p, im0), bytes(len(sn)), m,
         "no return"),
        ("control: uncompressed, public key A.re+1", unc, set_coeff(upk, fpb, (ure0 + 1) % p,
                                                                    int.from_bytes(upk[fpb:2 * fpb], "little") % p),
         usn, m, "reject"),
    ]
    with cf.ThreadPoolExecutor(max_workers=int(os.environ.get("NGCC_JOBS", "4"))) as ex:
        futs = [ex.submit(verify, lib, k, sg, msg, hang) for _, lib, k, sg, msg, _ in cases]
        res = [f.result() for f in futs]
    ok = honest == "accept"
    print(f"{s} compressed: honest key and signature: {honest} ({t_h:.2f} s); hang bound {hang:.0f} s", flush=True)
    for (label, _, _, _, _, want), (got, t) in zip(cases, res):
        good = got == want
        ok &= good
        print(f"  {label}: {got} ({t:.2f} s){'' if good else '  <-- UNEXPECTED, expected ' + want}", flush=True)
    return ok, hang


def main():
    libs = [CAND / f"lib/libSQISign2Dsquare-{s}_{v}.so" for s in SETS for v in ("compressed", "uncompressed")]
    if not all(x.is_file() for x in libs):
        print(f"SKIP {ID}: SQIsign2D2 libraries missing (build them with make -C sign-25)")
        return 77
    if not source_checks():
        return 1
    res = {s: run(s) for s in SETS}
    if all(v[0] for v in res.values()):
        print(f"ATTACK {ID} {','.join(SETS)} CONFIRMED: a crafted public key keeps the compressed verifier in "
              f"ec_curve_to_basis_3 past the timeout (with an honest or an all-zero signature); controls return promptly")
        return 0
    print(f"NOT CONFIRMED {ID}: unexpected results at " + ", ".join(s for s, v in res.items() if not v[0]))
    return 1


if __name__ == "__main__":
    sys.exit(main())
