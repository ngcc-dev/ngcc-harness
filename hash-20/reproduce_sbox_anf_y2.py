#!/usr/bin/env python3
"""hash-20-8: MOZI specification §4.3 (p. 12) prints a wrong degree-2 ANF for
S-box bit y2, defining a non-bijective 14/16 map under both MSB-first and
LSB-first bit orderings (and all 24 uniform bit permutations), contradicting
Algorithm 3 (p. 7), Table 2 (p. 8), and all 20 submitted implementation files.
"""
from __future__ import annotations

import itertools
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ID = "hash-20-8"

# Table 2 (hash-20-spec.pdf, physical/printed p. 8), x0 = MSB, x3 = LSB
TABLE2 = [0, 8, 6, 13, 5, 15, 7, 12, 4, 14, 2, 3, 9, 1, 11, 10]


def eval_alg3_msb() -> list[int]:
    """Evaluate Algorithm 3 lines 4-7 (p. 7) with x0 = MSB, x3 = LSB."""
    out = []
    for x in range(16):
        x0 = (x >> 3) & 1
        x1 = (x >> 2) & 1
        x2 = (x >> 1) & 1
        x3 = x & 1
        y3 = (x3 & x2) ^ x1
        y1 = (x2 | x1) ^ x0
        y0 = (y3 & x0) ^ x3
        y2 = (y1 & x3) ^ x2
        out.append((y0 << 3) | (y1 << 2) | (y2 << 1) | y3)
    return out


def vpternlog(a: int, b: int, c: int, imm8: int) -> int:
    return (imm8 >> ((a << 2) | (b << 1) | c)) & 1


def eval_avx512_vpternlog_msb() -> list[int]:
    """Evaluate Optimized AVX-512VL _mm_ternarylogic_epi64 immediates 0x6a/0x56."""
    out = []
    for x in range(16):
        in0 = (x >> 3) & 1
        in1 = (x >> 2) & 1
        in2 = (x >> 1) & 1
        in3 = x & 1
        out3 = vpternlog(in3, in2, in1, 0x6A)
        out1 = vpternlog(in2, in1, in0, 0x56)
        out0 = vpternlog(out3, in0, in3, 0x6A)
        out2 = vpternlog(out1, in3, in2, 0x6A)
        out.append((out0 << 3) | (out1 << 2) | (out2 << 1) | out3)
    return out


def eval_printed_sec43(order: tuple[int, int, int, int]) -> list[int]:
    """Evaluate §4.3 (p. 12) printed ANF under bit positions
    order = (pos_x0, pos_x1, pos_x2, pos_x3).
    """
    p0, p1, p2, p3 = order
    out = []
    for x in range(16):
        x0 = (x >> p0) & 1
        x1 = (x >> p1) & 1
        x2 = (x >> p2) & 1
        x3 = (x >> p3) & 1
        y0 = (x3 & x2 & x0) ^ (x1 & x0) ^ x3
        y1 = (x2 & x1) ^ x2 ^ x1 ^ x0
        y2 = (x3 & x0) ^ (x2 & x1) ^ x1
        y3 = (x3 & x2) ^ x1
        out.append((y0 << p0) | (y1 << p1) | (y2 << p2) | (y3 << p3))
    return out


def mobius_anf_msb(sbox: list[int]) -> list[set[int]]:
    """Compute GF(2) ANF for y0..y3 where bit i of mask corresponds to x_i
    (x0 = bit 0 in mask = MSB bit 3 of nibble x).
    """
    anfs: list[set[int]] = []
    for y_idx in range(4):
        shift = 3 - y_idx
        f = [0] * 16
        for m in range(16):
            x0 = (m >> 0) & 1
            x1 = (m >> 1) & 1
            x2 = (m >> 2) & 1
            x3 = (m >> 3) & 1
            x = (x0 << 3) | (x1 << 2) | (x2 << 1) | x3
            f[m] = (sbox[x] >> shift) & 1
        for i in range(4):
            step = 1 << i
            for mask in range(16):
                if mask & step:
                    f[mask] ^= f[mask ^ step]
        anfs.append({m for m, coeff in enumerate(f) if coeff})
    return anfs


def format_anf(monomials: set[int]) -> str:
    if not monomials:
        return "0"
    terms = []
    for m in sorted(monomials, key=lambda v: (-v.bit_count(), v)):
        if m == 0:
            terms.append("1")
        else:
            terms.append("".join(f"x{i}" for i in range(4) if (m >> i) & 1))
    return " + ".join(terms)


def eval_anf_msb(anfs: list[set[int]]) -> list[int]:
    out = []
    for x in range(16):
        x0 = (x >> 3) & 1
        x1 = (x >> 2) & 1
        x2 = (x >> 1) & 1
        x3 = x & 1
        m = (x0 << 0) | (x1 << 1) | (x2 << 2) | (x3 << 3)
        val = 0
        for y_idx, monos in enumerate(anfs):
            acc = 0
            for mono in monos:
                if (m & mono) == mono:
                    acc ^= 1
            val |= acc << (3 - y_idx)
        out.append(val)
    return out


def strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//.*", "", text)
    return text


def verify_source_files() -> tuple[int, int, int]:
    base = ROOT / "hash-20" / "Mozi" / "Implementations"

    # 6 Reference C files
    ref_dirs = ["MOZI-384", "MOZI-512", "MOZI-768", "MOZI-1024", "MOZI-384-XOF", "MOZI-512-XOF"]
    ref_ok = 0
    for d in ref_dirs:
        path = base / "Reference_Implementation" / d / "CryptHash_AlgorithmInstance.c"
        text = strip_c_comments(path.read_text(encoding="utf-8"))
        assert "B[3][y][k] = (A[3][y][k] & A[2][y][k]) ^ A[1][y][k];" in text, path
        assert "B[1][y][k] = (A[2][y][k] | A[1][y][k]) ^ A[0][y][k];" in text, path
        assert "B[0][y][k] = (B[3][y][k] & A[0][y][k]) ^ A[3][y][k];" in text, path
        assert "B[2][y][k] = (B[1][y][k] & A[3][y][k]) ^ A[2][y][k];" in text, path
        ref_ok += 1

    # 10 Optimized C/C++ implementation files
    opt_specs = [
        ("MOZI-384/CryptHash_AlgorithmInstance.c", True, False),
        ("MOZI-384/CryptHash_AlgorithmInstance_fast.cpp", False, False),
        ("MOZI-384/CryptHash_AlgorithmInstance_fast_1.cpp", True, True),
        ("MOZI-384/CryptHash_AlgorithmInstance_fast_base.cpp", True, True),
        ("MOZI-512/CryptHash_AlgorithmInstance_fast.cpp", False, True),
        ("MOZI-512/CryptHash_AlgorithmInstance_fast_base.cpp", True, True),
        ("MOZI-768/CryptHash_AlgorithmInstance_fast.cpp", False, True),
        ("MOZI-768/CryptHash_AlgorithmInstance_fast_base.cpp", True, True),
        ("MOZI-1024/CryptHash_AlgorithmInstance_fast.cpp", False, True),
        ("MOZI-1024/CryptHash_AlgorithmInstance_fast_base.cpp", True, True),
    ]
    opt_ok = 0
    for rel, ptr_style, has_avx512 in opt_specs:
        path = base / "Optimized_Implementation" / rel
        text = strip_c_comments(path.read_text(encoding="utf-8"))
        p = "*" if ptr_style else ""
        assert f"out3 = _mm_xor_si128(_mm_and_si128({p}in3, {p}in2), {p}in1);" in text, path
        assert f"out1 = _mm_xor_si128(_mm_or_si128({p}in2, {p}in1), {p}in0);" in text, path
        assert f"out0 = _mm_xor_si128(_mm_and_si128(out3, {p}in0), {p}in3);" in text, path
        assert f"out2 = _mm_xor_si128(_mm_and_si128(out1, {p}in3), {p}in2);" in text, path
        if has_avx512:
            assert f"out3 = _mm_ternarylogic_epi64({p}in3, {p}in2, {p}in1, 0x6a);" in text, path
            assert f"out1 = _mm_ternarylogic_epi64({p}in2, {p}in1, {p}in0, 0x56);" in text, path
            assert f"out0 = _mm_ternarylogic_epi64(out3, {p}in0, {p}in3, 0x6a);" in text, path
            assert f"out2 = _mm_ternarylogic_epi64(out1, {p}in3, {p}in2, 0x6a);" in text, path
        opt_ok += 1

    # 4 Additional Verilog MoziSbox.v files
    rtl_ok = 0
    for d in ("MOZI384", "MOZI512", "MOZI768", "MOZI1024"):
        path = base / "Additional_Implementation" / "verilog" / d / "MoziSbox.v"
        compact = re.sub(r"\s+", " ", strip_c_comments(path.read_text(encoding="utf-8")))
        assert "assign b3 = (state_in[128*(3*4 + y) +: 128] & state_in[128*(2*4 + y) +: 128]) ^ state_in[128*(1*4 + y) +: 128];" in compact, path
        assert "assign b1 = (state_in[128*(2*4 + y) +: 128] | state_in[128*(1*4 + y) +: 128]) ^ state_in[128*(0*4 + y) +: 128];" in compact, path
        assert "assign state_out[128*(0*4 + y) +: 128] = (b3 & state_in[128*(0*4 + y) +: 128]) ^ state_in[128*(3*4 + y) +: 128];" in compact, path
        assert "assign state_out[128*(2*4 + y) +: 128] = (b1 & state_in[128*(3*4 + y) +: 128]) ^ state_in[128*(2*4 + y) +: 128];" in compact, path
        rtl_ok += 1

    assert ref_ok == 6 and opt_ok == 10 and rtl_ok == 4
    return ref_ok, opt_ok, rtl_ok


def main() -> int:
    # 1. Control: Table 2 == Algorithm 3 == AVX-512 vpternlogq (0x6a/0x56), bijective 16/16
    alg3 = eval_alg3_msb()
    avx512 = eval_avx512_vpternlog_msb()
    assert len(set(TABLE2)) == 16
    assert alg3 == TABLE2
    assert avx512 == TABLE2

    # 2. Exact Möbius transform of Table 2 & Algorithm 3
    anfs = mobius_anf_msb(TABLE2)
    # Bit mask: x0=0b0001, x1=0b0010, x2=0b0100, x3=0b1000
    expected_anfs = [
        {0b1101, 0b0011, 0b1000},                 # y0 = x0x2x3 + x0x1 + x3
        {0b0110, 0b0100, 0b0010, 0b0001},         # y1 = x1x2 + x2 + x1 + x0
        {0b1110, 0b1001, 0b1010, 0b1100, 0b0100}, # y2 = x1x2x3 + x0x3 + x1x3 + x2x3 + x2
        {0b1100, 0b0010},                         # y3 = x2x3 + x1
    ]
    assert anfs == expected_anfs, f"unexpected ANF: {anfs}"
    assert eval_anf_msb(anfs) == TABLE2  # control: true ANF reproduces Table 2 16/16

    # 3. Printed §4.3 ANF (wrong degree-2 y2 = x3x0 + x2x1 + x1)
    sec43_msb = eval_printed_sec43((3, 2, 1, 0))
    sec43_lsb = eval_printed_sec43((0, 1, 2, 3))

    assert sec43_msb == [0, 8, 4, 13, 7, 15, 5, 12, 4, 14, 0, 3, 11, 1, 9, 10]
    assert len(set(sec43_msb)) == 14
    assert sec43_msb[0] == sec43_msb[10] == 0 and sec43_msb[2] == sec43_msb[8] == 4
    mismatches_msb = [x for x in range(16) if sec43_msb[x] != TABLE2[x]]
    assert mismatches_msb == [2, 4, 6, 10, 12, 14]
    # Every mismatch is solely in bit y2 (bit value 2)
    assert all((sec43_msb[x] ^ TABLE2[x]) == 2 for x in mismatches_msb)

    assert sec43_lsb == [0, 2, 14, 13, 2, 0, 10, 9, 1, 7, 15, 8, 11, 12, 3, 5]
    assert len(set(sec43_lsb)) == 14
    assert sec43_lsb[0] == sec43_lsb[5] == 0 and sec43_lsb[1] == sec43_lsb[4] == 2
    mismatches_lsb = [x for x in range(16) if sec43_lsb[x] != TABLE2[x]]
    assert len(mismatches_lsb) == 14

    bijective_perms = 0
    for perm in itertools.permutations((0, 1, 2, 3)):
        tbl = eval_printed_sec43(perm)
        assert len(set(tbl)) == 14
        if len(set(tbl)) == 16:
            bijective_perms += 1
    assert bijective_perms == 0

    # 4. All 20 submitted implementation files match Algorithm 3 / Table 2
    ref_ok, opt_ok, rtl_ok = verify_source_files()
    total = ref_ok + opt_ok + rtl_ok

    print(f"  Algorithm 3 == Table 2 == AVX-512 (0x6a/0x56): bijective 16/16 (control ok)")
    print(f"  Exact ANF of Table 2: y0={format_anf(anfs[0])}; y1={format_anf(anfs[1])}; y2={format_anf(anfs[2])}; y3={format_anf(anfs[3])}")
    print(f"  Printed §4.3 MSB-first: {sec43_msb} (image 14/16; collisions 0,10->0, 2,8->4; {len(mismatches_msb)}/16 y2 mismatches at x={mismatches_msb})")
    print(f"  Printed §4.3 LSB-first: {sec43_lsb} (image 14/16; collisions 0,5->0, 1,4->2; {len(mismatches_lsb)}/16 mismatches); bijective permutations: {bijective_perms}/24")
    print(f"  Source check: {total}/20 files ({ref_ok} Ref C, {opt_ok} Opt C/C++, {rtl_ok} Verilog MoziSbox.v) match Algorithm 3 / Table 2")
    print(f"PASS {ID}: §4.3 printed y2 ANF is non-bijective (14/16) under both bit orders while true degree-3 ANF matches Algorithm 3, Table 2, and all {total}/20 source files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
