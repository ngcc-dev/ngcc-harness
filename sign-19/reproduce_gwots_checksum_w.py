#!/usr/bin/env python3
"""Phoenix AVX2 "-s" headers set the wrong GWOTS checksum-chain width.

Four AVX2 parameter headers (SHAKE-128s, SHAKE-256s, SM3-192s, SM3-256s) set
SPX_GWOTS_CHECKSUM_W to 1 or 16 instead of the 32 used by the reference
headers and by specification Table 3 (T = 1 x 5).  The width sets both the
counter-search window and the length of the checksum chain, so the AVX2 key
generation derives a different PK.root from the same seed.

The script checks the cited source lines, then builds the unmodified
reference and AVX2 trees and an AVX2 copy with only the two checksum lines
set to 32/5, all in a temporary directory.  For SHAKE-128s and SHAKE-256s it
runs KAT record 0: the reference must reproduce the submitted public key and
signature (control), the AVX2 build must derive a different PK.root and fail
cross-verification in both directions, and the patched AVX2 copy must derive
the KAT public key again.  For SM3-192s and SM3-256s (whose AVX2 hashes also
differ from the reference for another reason) it shows that the AVX2 PK.root
depends on the wrong header value.  Run from the repository root:

    python3 -B sign-19/reproduce_gwots_checksum_w.py
"""

from __future__ import annotations

import concurrent.futures
import ctypes
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ID = "sign-19-9"
ROOT = Path(os.environ.get("NGCC_ROOT") or Path(__file__).resolve().parent.parent)
IMPL = ROOT / "sign-19/Implementations and Test_Vectors/Implementations"
API = ROOT / "api"
CC = os.environ.get("CC", "cc")

SHAKE_REF = ["address.c", "counter.c", "hash_shake.c", "fips202.c", "merkle.c", "octopus.c",
             "randombytes.c", "sign.c", "tfors.c", "thash_shake_simple.c", "utils.c",
             "utilsx1.c", "gwots.c", "gwotsx1.c", "SIG_AlgorithmInstance.c"]
SHAKE_OPT = ["address.c", "counter.c", "fips202.c", "fips202x4.c", "hash_shake.c",
             "hash_shake256x4.c", "keccak4x/KeccakP-1600-times4-SIMD256.c", "merkle.c",
             "octopus.c", "randombytes.c", "tfors.c", "thash_shake_simple.c",
             "thash_shake_simplex4.c", "utils.c", "utilsx1.c", "utilsx4.c", "gwots.c",
             "gwotsx1.c", "gwotsx4.c", "SIG_AlgorithmInstance.c"]
SM3_OPT = ["address.c", "counter.c", "hash_sm3.c", "sm3_drng.c", "hash_sm3x4.c", "hash_sm3x8.c",
           "merkle.c", "octopus.c", "pseudoXOF_avx2.c", "randombytes.c", "sign.c", "tfors.c",
           "thash_sm3_simple.c", "thash_sm3_simplex8.c", "thash_sm3_simplex4.c", "utils.c",
           "utilsx1.c", "utilsx4.c", "utilsx8.c", "gwots.c", "gwotsx1.c",
           "SIG_AlgorithmInstance.c", "sm3_avx2.c", "sm3_x4.c", "sm3_x8.c"]

# AVX2 header: (W, LOGW) as submitted.  Reference headers and spec Table 3
# (physical p. 40) use W = 32 (T = 1 x 5) with the window given here.
SETS = {
    "Phoenix-SHAKE-128s": ((1, 1), (870, 901)),
    "Phoenix-SHAKE-256s": ((16, 4), (2077, 2108)),
    "Phoenix-SM3-192s": ((16, 4), (1473, 1504)),
    "Phoenix-SM3-256s": ((16, 4), (2077, 2108)),
}

# KAT record 0 of the submitted KAT_SIG_Phoenix-SHAKE-{128s,256s}.txt (the KAT
# files are not kept in the tree).  Seed and M are the same in both files.
SEED = bytes.fromhex(
    "927F06B594798A4DDFAA4F03F92AAAF04E1D453F6ED1DE19B86D3AADE048A654"
    "83DF4754049B5CD3F586406CF2C64875C51EDB576DF342B5A970F40EABC15D3C")
MSG = bytes.fromhex(
    "EE402D1730D0117B9F51BE0672592FCEC438A2945A81F5D894B869DC863CCBF5"
    "7E5C8E7766D74E27E965235CD91E5E30E5583167053E1014")
KAT = {
    "Phoenix-SHAKE-128s": (
        "F3ED01B1EDD0990CF690D80621E96A7CCF994E9D47E4593FDCBF4EE7A1493EA6",
        "01d31a3a66e3f4f5d06d524fedfde03d13acb85afd90fed77c5a61f114dfc97e"),
    "Phoenix-SHAKE-256s": (
        "A72AEB7C32E645CF82C01562B69C75E4049A02C53D99A5E6AA4DF7B0C44E3B7B"
        "739FD0E0AB8C1C3C4FAB324465D88160E97ED83201B587918216B4B1B935BFC3",
        "0d6b8d8abc2b1bc718e0887f0842dee7b7a1b15a201f21d1ab3b679cc766823c"),
}

failures: list[str] = []


def fail(msg: str) -> None:
    failures.append(msg)
    print(f"NOT CONFIRMED {ID}: {msg}")


def skip(msg: str) -> None:
    print(f"SKIP {ID}: {msg}")
    sys.exit(77)


def header(tree: Path, inst: str) -> Path:
    return tree / "params" / f"params-{inst.lower()}.h"


def define(text: str, name: str) -> int:
    return int(re.search(rf"^#define {name} (\d+)\s*$", text, re.M).group(1))


def window(text: str) -> tuple[int, int]:
    """GWOTS_SUM_BASE and BASE + GWOTS_SUM_RANGE as the header macros compute them."""
    w1, w2 = define(text, "SPX_GWOTS_W1"), define(text, "SPX_GWOTS_W2")
    l1, l2 = define(text, "SPX_GWOTS_W1_LEN"), define(text, "SPX_GWOTS_W2_LEN")
    w = define(text, "SPX_GWOTS_CHECKSUM_W")
    base = (l1 * (w1 - 1) + l2 * (w2 - 1)) // 2 - w // 2
    return base, base + w - 1


def check_sources() -> dict[str, tuple[int, int]]:
    avx2_windows = {}
    for inst, ((w, logw), spec_win) in SETS.items():
        ref = IMPL / "Reference_Implementation" / inst
        opt = IMPL / "Optimized_Implementation/avx2" / f"{inst}-avx2"
        rtext, otext = header(ref, inst).read_text(), header(opt, inst).read_text()
        for text, lines, where in (
                (otext, [f"#define SPX_GWOTS_CHECKSUM_W {w}\n", f"#define SPX_GWOTS_CHECKSUM_LOGW {logw}\n",
                         "#define GWOTS_SUM_BASE (GWOTS_EXPECTED_SUM - (SPX_GWOTS_CHECKSUM_W / 2))",
                         "#define GWOTS_SUM_RANGE ((SPX_GWOTS_CHECKSUM_W) - 1)"], "AVX2 header"),
                (rtext, ["#define SPX_GWOTS_CHECKSUM_W 32\n", "#define SPX_GWOTS_CHECKSUM_LOGW 5\n"],
                 "reference header"),
                ((opt / "gwotsx1.c").read_text(), ["w = SPX_GWOTS_CHECKSUM_W;"], "AVX2 gwotsx1.c"),
                ((opt / "gwots.c").read_text(),
                 ["lengths[SPX_GWOTS_LEN1] = (unsigned int)(csum - GWOTS_SUM_BASE);",
                  "SPX_GWOTS_CHECKSUM_W - 1 - lengths["], "AVX2 gwots.c")):
            for line in lines:
                if line not in text:
                    fail(f"{inst}: {where} no longer contains {line.strip()!r}")
        if window(rtext) != spec_win:
            fail(f"{inst}: reference window {window(rtext)} differs from specification Table 3 {spec_win}")
        avx2_windows[inst] = window(otext)
    return avx2_windows


def build(src: Path, out: Path, opt: bool, inst: str, sources: list[str], shim: Path) -> Path:
    flags = ["-O3", "-std=c99", "-fPIC", "-shared", "-w", f"-DPARAMS={inst.lower()}",
             "-DALLOW_DEEP_TREES", "-DSUBMISSION_DRNG", f'-DPARAMNAME="{inst}"', "-I", str(src)]
    if opt:
        flags += ["-mavx2", "-march=native", "-DAVX2_OPTIMIZED"]
    files = [str(src / s) for s in sources] + [str(API / "drng.c"), str(API / "auxfunc.c"), str(shim)]
    subprocess.run([CC, *flags, "-o", str(out), *files], check=True)
    return out


def patched_copy(inst: str, tmp: Path) -> Path:
    dst = tmp / f"{inst}-avx2-w32"
    shutil.copytree(IMPL / "Optimized_Implementation/avx2" / f"{inst}-avx2", dst)
    h = header(dst, inst)
    text = h.read_text()
    text = re.sub(r"^#define SPX_GWOTS_CHECKSUM_W \d+$", "#define SPX_GWOTS_CHECKSUM_W 32", text, flags=re.M)
    text = re.sub(r"^#define SPX_GWOTS_CHECKSUM_LOGW \d+$", "#define SPX_GWOTS_CHECKSUM_LOGW 5", text, flags=re.M)
    h.write_text(text)
    return dst


class Sig:
    def __init__(self, path: Path):
        self.lib = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
        for fn in ("sig_get_pk_len_bytes", "sig_get_sk_len_bytes", "sig_get_sn_len_bytes"):
            getattr(self.lib, fn).restype = ctypes.c_ulonglong
        self.pk_n = self.lib.sig_get_pk_len_bytes()
        self.sk_n = self.lib.sig_get_sk_len_bytes()
        self.sn_n = self.lib.sig_get_sn_len_bytes()
        self.state = (ctypes.c_ubyte * 165).in_dll(self.lib, "drng_algorithm")
        self.lib.init_random_number.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulonglong]

    def keygen(self) -> tuple[bytes, bytes]:
        assert self.lib.init_random_number(self.state, ctypes.create_string_buffer(SEED), len(SEED)) == 0
        pk, sk = ctypes.create_string_buffer(self.pk_n), ctypes.create_string_buffer(self.sk_n)
        pn, sn = ctypes.c_ulonglong(), ctypes.c_ulonglong()
        assert self.lib.sig_keygen(pk, ctypes.byref(pn), sk, ctypes.byref(sn)) == 0
        return pk.raw[:pn.value], sk.raw[:sn.value]

    def sign(self, sk: bytes) -> bytes:
        sig, sl = ctypes.create_string_buffer(self.sn_n + 64), ctypes.c_ulonglong()
        rc = self.lib.sig_sign(ctypes.create_string_buffer(sk), len(sk), ctypes.create_string_buffer(MSG),
                               len(MSG), sig, ctypes.byref(sl))
        assert rc == 0, rc
        return sig.raw[:sl.value]

    def verify(self, pk: bytes, sig: bytes) -> int:
        return self.lib.sig_verify(ctypes.create_string_buffer(pk), len(pk), ctypes.create_string_buffer(sig),
                                   len(sig), ctypes.create_string_buffer(MSG), len(MSG))


def run_shake(inst: str, libs: dict[str, Path], win: tuple[int, int]) -> None:
    ref, opt, pat = (Sig(libs[k]) for k in ("ref", "opt", "pat"))
    kat_pk, kat_sig_sha = bytes.fromhex(KAT[inst][0]), KAT[inst][1]
    n = len(kat_pk) // 2
    rpk, rsk = ref.keygen()
    rsig = ref.sign(rsk)
    opk, osk = opt.keygen()
    osig = opt.sign(osk)
    ppk, psk = pat.keygen()
    psig = pat.sign(psk)
    sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    if rpk != kat_pk or sha(rsig) != kat_sig_sha:
        return fail(f"{inst}: control failed, reference does not reproduce KAT record 0")
    if ref.verify(rpk, rsig) != 0 or opt.verify(opk, osig) != 0 or pat.verify(ppk, psig) != 0:
        return fail(f"{inst}: control failed, a build does not verify its own signature")
    if ppk != kat_pk or pat.verify(rpk, rsig) != 0:
        return fail(f"{inst}: control failed, AVX2 with checksum W=32 does not match the reference key")
    if opk[:n] != kat_pk[:n] or opk[n:] == kat_pk[n:]:
        return fail(f"{inst}: AVX2 PK.seed differs or PK.root equals the KAT PK.root")
    r_o, o_r = ref.verify(opk, osig), opt.verify(rpk, rsig)
    if r_o == 0 or o_r == 0:
        return fail(f"{inst}: cross-verification succeeded (ref(avx2)={r_o}, avx2(ref)={o_r})")
    extra = ""
    if inst.endswith("256s"):
        if sha(psig) != kat_sig_sha or ref.verify(ppk, psig) != 0:
            return fail(f"{inst}: control failed, patched AVX2 signature differs from KAT record 0")
        extra = "; with W=32 the AVX2 signature equals the KAT signature"
    print(f"ATTACK {ID} {inst} CONFIRMED: AVX2 checksum window [{win[0]},{win[1]}] "
          f"(spec {SETS[inst][1][0]}..{SETS[inst][1][1]}); KAT record 0 PK.root "
          f"reference/KAT {rpk[n:].hex()[:16]}..., AVX2 {opk[n:].hex()[:16]}...; "
          f"ref.verify(AVX2 sig)={r_o}, AVX2.verify(ref sig)={o_r}; control: AVX2 with W=32 "
          f"derives the KAT key and accepts the reference signature{extra}")


def run_sm3(inst: str, libs: dict[str, Path], win: tuple[int, int]) -> None:
    opt, pat = Sig(libs["opt"]), Sig(libs["pat"])
    opk, _ = opt.keygen()
    ppk, _ = pat.keygen()
    n = len(opk) // 2
    if opk[:n] != ppk[:n] or opk[n:] == ppk[n:]:
        return fail(f"{inst}: AVX2 PK.root does not depend on the checksum width")
    print(f"ATTACK {ID} {inst} CONFIRMED: AVX2 checksum window [{win[0]},{win[1]}] "
          f"(spec {SETS[inst][1][0]}..{SETS[inst][1][1]}); same seed gives AVX2 PK.root "
          f"{opk[n:].hex()[:16]}... and {ppk[n:].hex()[:16]}... with W=32 (PK.seed equal)")


def main() -> None:
    if not (IMPL / "Optimized_Implementation/avx2/Phoenix-SHAKE-128s-avx2").is_dir():
        skip("Phoenix Optimized_Implementation/avx2 tree not present")
    if shutil.which(CC) is None:
        skip(f"C compiler {CC!r} not found")
    try:
        if "avx2" not in Path("/proc/cpuinfo").read_text().split():
            skip("CPU without AVX2")
    except OSError:
        pass
    windows = check_sources()
    if failures:
        sys.exit(1)
    with tempfile.TemporaryDirectory(prefix="phoenix-gwots-w-") as name:
        tmp = Path(name)
        shim = tmp / "shim.c"
        shim.write_text('#include "drng.h"\nDRNG_ctx drng_algorithm;\n')
        jobs = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
            for inst in SETS:
                sm3 = "SM3" in inst
                opt_src = IMPL / "Optimized_Implementation/avx2" / f"{inst}-avx2"
                opt_list = SM3_OPT if sm3 else SHAKE_OPT
                if not sm3:
                    jobs[(inst, "ref")] = pool.submit(build, IMPL / "Reference_Implementation" / inst,
                                                      tmp / f"{inst}-ref.so", False, inst, SHAKE_REF, shim)
                jobs[(inst, "opt")] = pool.submit(build, opt_src, tmp / f"{inst}-avx2.so", True, inst,
                                                  opt_list, shim)
                jobs[(inst, "pat")] = pool.submit(build, patched_copy(inst, tmp), tmp / f"{inst}-avx2-w32.so",
                                                  True, inst, opt_list, shim)
            libs: dict[str, dict[str, Path]] = {}
            for (inst, kind), job in jobs.items():
                try:
                    libs.setdefault(inst, {})[kind] = job.result()
                except subprocess.CalledProcessError as exc:
                    fail(f"{inst}: {kind} build failed ({exc.returncode})")
        if failures:
            sys.exit(1)
        for inst in SETS:
            (run_sm3 if "SM3" in inst else run_shake)(inst, libs[inst], windows[inst])
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
