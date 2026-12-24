#!/usr/bin/env python3
"""sign-11-12: FlexTree specification Table 1.1 produces a 36-byte address in
ADRS.setCounter and Table 1.2 reads 4 bytes in compressed ADRS.getLayerAddress.

Verifies against sign-11/sign-11-spec.pdf (via pdftotext) and all 16 shipped C
implementation trees under sign-11/Implementations/:
  1. Table 1.1 (physical/printed p. 27) Row 9 defines ADRS.setCounter(i) as
     ADRS <- ADRS[0 : 28] || toByte(i, 4) || ADRS[28 : 32] (36 bytes instead of
     32, placing the counter at [28:32] instead of [24:28]), contradicting
     Figure 1.11 (p. 26), Table 1.1's counterIncrement()/getCounter() ([24:28]),
     and Table 1.2's setCounter(i) ([14:18], preserving 22 bytes). Also confirms
     ADRS.setCounter is never invoked by any printed algorithm in the spec.
  2. Table 1.2 (physical/printed p. 27) Row 9 defines i <- ADRS.getLayerAddress()
     on 22-byte compressed ADRS^c (FlexTree-160 and -256, where layerAddr is 1
     byte at [0:1] and treeAddr is 8 bytes at [1:9]) as toInt(ADRS[0 : 4], 4)
     instead of toInt(ADRS[0 : 1], 1), and Algorithms 12 (p. 33, line 1) and
     13 (p. 34, line 8) call ADRS.getLayerAddress() directly to index h_i.
  3. Exact big-endian toInt simulation (Algorithm 1, p. 12) confirms that for
     every layer j >= 1, Table 1.2's getLayerAddress() returns
     j * 2^24 + toInt(ADRS[1:4], 3) >= 16,777,216 (always >= d in {9, 10, 17}),
     and at layer j = 0 returns idxTree >> 40, nonzero with exact probability
     1 - 2^{-(h - h_0 - 40)} > 99.9998% across FlexTree-160s/160f/256s/256f.
     Hence 100% of verbatim FlexTree-160/256 signatures and verifications fail.
  4. All 16 shipped C trees (Reference_Implementation and
     Optimized_Implementation) are unaffected: sm3_offsets.h defines
     SPX_OFFSET_COUNTER 24 (used in merkle.c and wots.c), sign.c passes layer
     heights explicitly via merkle_tree_heights[SPX_D], and all trees use
     32-byte addresses (SPX_ADDR_BYTES 32).
"""

import math
import os
import re
import shutil
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

ID = "sign-11-12"

# Table 1.3 (p. 46) compressed-address parameter sets (FlexTree-160 and -256):
# (name, n, h, d)
COMPRESSED_SETS = (
    ("FlexTree-160s", 20, 67, 9),
    ("FlexTree-160f", 20, 67, 17),
    ("FlexTree-256s", 32, 67, 10),
    ("FlexTree-256f", 32, 68, 17),
)

ALL_PARAM_NAMES = (
    "Flextree-160s",
    "Flextree-160f",
    "Flextree-256s",
    "Flextree-256f",
    "Flextree-384s",
    "Flextree-384f",
    "Flextree-512s",
    "Flextree-512f",
)


def fail(msg: str) -> None:
    print(f"NOT CONFIRMED {ID}: {msg}")
    sys.exit(1)


def find_root() -> Path:
    here = Path(__file__).resolve().parent
    return Path(os.environ.get("NGCC_ROOT", str(here.parent))).resolve()


def to_byte(x: int, length: int) -> bytes:
    """Algorithm 2 (p. 12): big-endian integer to byte string."""
    return x.to_bytes(length, "big")


def to_int(data: bytes, length: int) -> int:
    """Algorithm 1 (p. 12): big-endian byte string to integer."""
    if len(data) != length:
        raise ValueError(f"expected {length} bytes, got {len(data)}")
    return int.from_bytes(data, "big")


def check_pdf(pdf_path: Path) -> None:
    if not pdf_path.is_file():
        fail(f"specification PDF not found at {pdf_path}")
    pdftotext = shutil.which("pdftotext")
    if not pdftotext:
        fail("pdftotext is required to verify sign-11-spec.pdf")

    def extract(first: int | None = None, last: int | None = None, layout: bool = True) -> str:
        cmd = [pdftotext]
        if first is not None and last is not None:
            cmd += ["-f", str(first), "-l", str(last)]
        if layout:
            cmd.append("-layout")
        cmd += [str(pdf_path), "-"]
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)

    p26 = extract(26, 26)
    p27 = extract(27, 27)
    p33 = extract(33, 33)
    p34 = extract(34, 34)
    p45 = extract(45, 45)
    full_text = extract(layout=False)

    # Page 26: Figure 1.11 counter field and compressed ADRS^c description
    if "Figure 1.11: Root hash address" not in p26:
        fail("expected Figure 1.11 on p. 26")
    if "22-byte string" not in p26 or "FlexTree-160 and FlexTree-256" not in p26:
        fail("expected 22-byte compressed ADRS^c definition for FlexTree-160/256 on p. 26")

    # Page 27: split into Table 1.1 and Table 1.2
    t1_marker = "Table 1.1: Member functions for addresses"
    t2_marker = "Table 1.2: Member functions for compressed addresses"
    if t1_marker not in p27 or t2_marker not in p27:
        fail("expected Table 1.1 and Table 1.2 on p. 27")
    t1_text = p27.split(t1_marker, 1)[1].split(t2_marker, 1)[0]
    t2_text = p27.split(t2_marker, 1)[1]

    # Table 1.1 row checks (Row 9: setCounter -> 36 bytes; Row 10/14: [24 : 28])
    t1_set_counter_re = re.compile(
        r"ADRS\.setCounter\(i\)\s+ADRS\s*←\s*ADRS\[0\s*:\s*28\]\s*∥\s*toByte\(i,\s*4\)\s*∥\s*ADRS\[28\s*:\s*32\]"
    )
    if not t1_set_counter_re.search(t1_text):
        fail("Table 1.1 ADRS.setCounter(i) 36-byte defect not found on p. 27")
    if not re.search(r"ADRS\.counterIncrement\(\)\s+ADRS\[24\s*:\s*28\]\s*←", t1_text):
        fail("Table 1.1 ADRS.counterIncrement() on [24:28] not found on p. 27")
    if not re.search(r"ADRS\.getCounter\(\)\s+i\s*←\s*toInt\(ADRS\[24\s*:\s*28\],\s*4\)", t1_text):
        fail("Table 1.1 ADRS.getCounter() on [24:28] not found on p. 27")

    # Verify Table 1.1 row order (Row 9 is setCounter)
    t1_rows = [
        line.strip()
        for line in t1_text.splitlines()
        if re.match(r"^\s*(?:ADRS\.|i\s*←\s*ADRS\.)", line)
    ]
    if len(t1_rows) < 14 or not t1_rows[8].startswith("ADRS.setCounter(i)"):
        fail(f"expected ADRS.setCounter(i) at Table 1.1 row 9, got rows={t1_rows!r}")

    # Table 1.2 row checks (Row 1/2: 1-byte layer, 8-byte tree; Row 9: getLayerAddress -> 4 bytes; Row 10: setCounter OK)
    if not re.search(r"ADRS\.setLayerAddress\(i\)\s+ADRS\s*←\s*toByte\(i,\s*1\)\s*∥\s*ADRS\[1\s*:\s*22\]", t2_text):
        fail("Table 1.2 ADRS.setLayerAddress(i) 1-byte encoding not found on p. 27")
    if not re.search(
        r"ADRS\.setTreeAddress\(i\)\s+ADRS\s*←\s*ADRS\[0\s*:\s*1\]\s*∥\s*toByte\(i,\s*8\)\s*∥\s*ADRS\[9\s*:\s*22\]",
        t2_text,
    ):
        fail("Table 1.2 ADRS.setTreeAddress(i) 8-byte encoding at [1:9] not found on p. 27")
    t2_get_layer_re = re.compile(
        r"i\s*←\s*ADRS\.getLayerAddress\(\)\s+i\s*←\s*toInt\(ADRS\[0\s*:\s*4\],\s*4\)"
    )
    if not t2_get_layer_re.search(t2_text):
        fail("Table 1.2 ADRS.getLayerAddress() 4-byte read defect not found on p. 27")
    if not re.search(
        r"ADRS\.setCounter\(i\)\s+ADRS\s*←\s*ADRS\[0\s*:\s*14\]\s*∥\s*toByte\(i,\s*4\)\s*∥\s*ADRS\[18\s*:\s*22\]",
        t2_text,
    ):
        fail("Table 1.2 ADRS.setCounter(i) 22-byte definition not found on p. 27")

    t2_rows = [
        line.strip()
        for line in t2_text.splitlines()
        if re.match(r"^\s*(?:ADRS\.|i\s*←\s*ADRS\.)", line)
    ]
    if len(t2_rows) < 14 or not re.match(r"^i\s*←\s*ADRS\.getLayerAddress\(\)", t2_rows[8]):
        fail(f"expected i <- ADRS.getLayerAddress() at Table 1.2 row 9, got rows={t2_rows!r}")

    # Confirm setCounter appears only twice in the whole PDF (Tables 1.1 and 1.2, never in an algorithm)
    set_counter_hits = re.findall(r"setCounter", full_text)
    if len(set_counter_hits) != 2:
        fail(f"expected setCounter to appear only in Tables 1.1 and 1.2 (2 hits), got {len(set_counter_hits)}")

    # Pages 33 and 34: Algorithm 12 (line 1) and Algorithm 13 (line 8) call ADRS.getLayerAddress()
    if "Algorithm 12: SignXMSS" not in p33:
        fail("expected Algorithm 12 (SignXMSS) on p. 33")
    if not re.search(r"1\s+i\s*←\s*ADRS\.getLayerAddress\(\)", p33):
        fail("expected line 1 `i <- ADRS.getLayerAddress()` in Algorithm 12 on p. 33")
    if "Algorithm 13: pkFromSigXMSS" not in p34:
        fail("expected Algorithm 13 (pkFromSigXMSS) on p. 34")
    if not re.search(r"8\s+i\s*←\s*ADRS\.getLayerAddress\(\)", p34):
        fail("expected line 8 `i <- ADRS.getLayerAddress()` in Algorithm 13 on p. 34")

    # Page 45: §1.12 confirms 22-byte ADRS^c
    if "size of ADRSc is 22 bytes" not in p45:
        fail("expected 22-byte ADRS^c statement in §1.12 on p. 45")

    print(
        f"pdf: verified {pdf_path.name} pp. 26-27, 33-34, 45: "
        "Table 1.1 Row 9 ADRS.setCounter(i) -> ADRS[0:28]||toByte(i,4)||ADRS[28:32] (36 B; uncalled in algorithms); "
        "Table 1.2 Row 9 ADRS.getLayerAddress() -> toInt(ADRS[0:4], 4) (called in Alg 12 line 1 and Alg 13 line 8)"
    )


def check_math() -> None:
    # 1. Simulate Table 1.1 ADRS.setCounter(i) verbatim vs fixed
    adrs32 = bytes(32)
    ctr_val = 0x12345678
    buggy_adrs = adrs32[0:28] + to_byte(ctr_val, 4) + adrs32[28:32]
    if len(buggy_adrs) != 36:
        fail(f"expected 36-byte result from Table 1.1 setCounter, got {len(buggy_adrs)}")
    if to_int(buggy_adrs[24:28], 4) != 0 or to_int(buggy_adrs[28:32], 4) != ctr_val:
        fail("Table 1.1 setCounter misplaced counter check failed")

    fixed_adrs = adrs32[0:24] + to_byte(ctr_val, 4) + adrs32[28:32]
    if len(fixed_adrs) != 32 or to_int(fixed_adrs[24:28], 4) != ctr_val:
        fail("fixed Table 1.1 setCounter control check failed")

    print(
        f"table1.1-sim: verbatim ADRS.setCounter(0x{ctr_val:08x}) produces {len(buggy_adrs)} bytes "
        f"(getCounter()=[24:28] reads 0x{to_int(buggy_adrs[24:28], 4):08x}, counter at [28:32]); "
        f"fixed [0:24]||toByte(i,4)||[28:32] produces 32 bytes and reads 0x{to_int(fixed_adrs[24:28], 4):08x}"
    )

    # 2. Simulate Table 1.2 ADRS.getLayerAddress() verbatim vs fixed on 22-byte ADRS^c
    def make_adrsc(layer: int, idx_tree: int) -> bytes:
        adrs = bytes(22)
        adrs = to_byte(layer, 1) + adrs[1:22]
        adrs = adrs[0:1] + to_byte(idx_tree, 8) + adrs[9:22]
        return adrs

    def buggy_get_layer(adrsc: bytes) -> int:
        return to_int(adrsc[0:4], 4)

    def fixed_get_layer(adrsc: bytes) -> int:
        return to_int(adrsc[0:1], 1)

    min_layer0_nonzero_pct = 100.0
    for name, n, h, d in COMPRESSED_SETS:
        h0 = math.ceil(h / d)
        tree_bits = h - h0
        top_bits = tree_bits - 40
        if top_bits <= 0:
            fail(f"{name}: expected h - h_0 > 40, got {tree_bits}")

        # Exact layer-0 probability that toInt(ADRS^c[0:4], 4) != 0:
        # idxTree is uniform in [0, 2^(h-h0)); ADRS^c[1:4] holds idxTree >> 40.
        p_zero = Fraction(1, 1 << top_bits)
        p_nonzero = 1 - p_zero
        p_nonzero_pct = float(p_nonzero) * 100.0
        if p_nonzero_pct <= 99.9998:
            fail(f"{name}: layer-0 nonzero rate {p_nonzero_pct:.6f}% did not exceed 99.9998%")
        min_layer0_nonzero_pct = min(min_layer0_nonzero_pct, p_nonzero_pct)

        # Boundary checks at layer 0
        a0_min_fail = make_adrsc(0, 1 << 40)
        a0_max = make_adrsc(0, (1 << tree_bits) - 1)
        if buggy_get_layer(a0_min_fail) != 1:
            fail(f"{name}: expected layer-0 idxTree=2^40 to yield 1, got {buggy_get_layer(a0_min_fail)}")
        expected_max_l0 = ((1 << tree_bits) - 1) >> 40
        if buggy_get_layer(a0_max) != expected_max_l0:
            fail(f"{name}: layer-0 max idxTree mismatch")
        if fixed_get_layer(a0_max) != 0:
            fail(f"{name}: fixed getLayerAddress failed at layer 0")

        # Every layer j in 1..d-1 ALWAYS yields >= 2^24 (even when idxTree == 0)
        for j in range(1, d):
            a_j_zero = make_adrsc(j, 0)
            got = buggy_get_layer(a_j_zero)
            if got != (j << 24) or got < (1 << 24) or got < d:
                fail(f"{name}: layer {j} unexpected buggy_get_layer={got}")
            if fixed_get_layer(a_j_zero) != j:
                fail(f"{name}: fixed getLayerAddress failed at layer {j}")

        print(
            f"table1.2-sim: {name:13s} (n={n}, h={h}, d={d:2d}, h0={h0}, h-h0={tree_bits}): "
            f"layer-0 nonzero = 1 - 2^(-{top_bits}) = {p_nonzero_pct:.6f}%; "
            f"layer-1..{d-1} min returned index = {1 << 24:,} (>= 2^24 >> d={d}) -> 100% failure"
        )

    if min_layer0_nonzero_pct <= 99.9998:
        fail("expected >99.9998% layer-0 nonzero rate across all four sets")


def check_c_implementations(root: Path) -> None:
    impl_base = root / "sign-11" / "Implementations"
    checked = 0
    for variant in ("Reference_Implementation", "Optimized_Implementation"):
        for pname in ALL_PARAM_NAMES:
            tree = impl_base / variant / pname
            if not tree.is_dir():
                fail(f"missing implementation directory {tree}")

            offsets_h = tree / "sm3_offsets.h"
            params_h = tree / "params" / f"params-{pname.lower()}.h"
            sign_c = tree / "sign.c"
            merkle_c = tree / "merkle.c"
            wots_c = tree / "wots.c"

            offsets_txt = offsets_h.read_text(encoding="utf-8")
            if not re.search(r"^\s*#define\s+SPX_OFFSET_COUNTER\s+24\b", offsets_txt, re.M):
                fail(f"{offsets_h}: expected `#define SPX_OFFSET_COUNTER 24`")

            params_txt = params_h.read_text(encoding="utf-8")
            if not re.search(r"^\s*#define\s+SPX_ADDR_BYTES\s+32\b", params_txt, re.M):
                fail(f"{params_h}: expected `#define SPX_ADDR_BYTES 32`")

            sign_txt = sign_c.read_text(encoding="utf-8")
            if "merkle_tree_heights[SPX_D]" not in sign_txt:
                fail(f"{sign_c}: expected explicit merkle_tree_heights[SPX_D]")

            if "SPX_OFFSET_COUNTER" not in merkle_c.read_text(encoding="utf-8"):
                fail(f"{merkle_c}: expected SPX_OFFSET_COUNTER usage")
            if "SPX_OFFSET_COUNTER" not in wots_c.read_text(encoding="utf-8"):
                fail(f"{wots_c}: expected SPX_OFFSET_COUNTER usage")

            checked += 1

    if checked != 16:
        fail(f"expected 16 C implementation trees, checked {checked}")

    print(
        f"code-control: all {checked} shipped C trees (Reference + Optimized, 8 parameter sets) "
        "define SPX_OFFSET_COUNTER 24 (sm3_offsets.h, used in merkle.c/wots.c), "
        "SPX_ADDR_BYTES 32 (no 22-byte ADRS^c), and pass merkle_tree_heights[SPX_D] explicitly (sign.c)"
    )


def main() -> int:
    root = find_root()
    check_pdf(root / "sign-11" / "sign-11-spec.pdf")
    check_math()
    check_c_implementations(root)
    print(
        f"ATTACK {ID} FlexTree CONFIRMED "
        "(spec p. 27 Table 1.1 setCounter produces 36-byte ADRS; "
        "Table 1.2 compressed getLayerAddress reads 4 bytes -> >= 2^24 at every layer >= 1 "
        "and nonzero on >99.9998% of layer-0 calls in Alg 12/13, breaking 100% of verbatim "
        "FlexTree-160/256 signatures; all 16 shipped C trees unaffected)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
