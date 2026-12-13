#!/usr/bin/env python3
"""ZC-DMC first-squeeze-block relation for every same-width profile pair.

Run ``make -C hash-31 exploit-all`` from the repository root (it builds the six
official reference libraries).  Only the archived CryptHash implementations
are used for the verdict.

For profiles A and B of one width W with rates r_A > r_B (bytes
W/8 - (n + 64)/8) and the shared all-zero initial state:
  block 1: B1 = LE32(ctr) || 0 (r_B bytes; zero-extended to r_A bytes for A),
  block 2: a zero block,
  block 3: B's padded final block F = 0^(r_B - 1) || 0x07; for A, F || D,
where D = P_W(B1 || 0)[r_B:r_A].  Both final permutation inputs are then equal,
the capacity-only feed-forward leaves the first r_B bytes equal, and the first
64-bit squeeze block agrees.  ctr is the smallest value whose D ends in the
nibble 0111, which doubles as A's mandatory 01 || 1 0* 1 padding.  The D values
below were computed with one call of the archived 12-round ZuD-W plain
permutation each; a wrong D would make the check fail.
"""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RATE = {(1280, 512): 88, (1280, 768): 56, (1280, 1024): 24,
        (1536, 512): 120, (1536, 768): 88, (1536, 1024): 56}
# (width, n_A, n_B): (ctr, D = P_W(LE32(ctr) || 0)[r_B:r_A])
PAIRS = {
    (1536, 512, 768): (13, "39cef84831618f0b62cb103e413db2e11603c992c7a0247a7acbcb367166e527"),
    (1536, 512, 1024): (13, "eb594171f56b8d1a330206a7dd637dc04eb8c63ba22a250bd1c9961d89a9c955"
                            "39cef84831618f0b62cb103e413db2e11603c992c7a0247a7acbcb367166e527"),
    (1536, 768, 1024): (17, "364ebc4c6d454decaf09debd7fb51326cc2bb9a867f00b9c0ae800f5ed0f5f47"),
    (1280, 512, 768): (3, "20a7dee0fdfd2d129f14c57ebbb00a894449563714768740789a9ce8f9741ac7"),
    (1280, 512, 1024): (3, "92b019c4491da390c570703010313d4ac02fe8e89758c3573b7099bc11b797c4"
                           "20a7dee0fdfd2d129f14c57ebbb00a894449563714768740789a9ce8f9741ac7"),
    (1280, 768, 1024): (1, "a8e7a2bd6011cb5c8f217c9651d8ef172442d09fe864fb81e7224f8193e28747"),
}


def crypt_hash(width: int, bits: int, message: bytes, message_bits: int) -> bytes:
    assert len(message) == (message_bits + 7) // 8
    library = ctypes.CDLL(str(HERE / "lib" / f"libZC-DMC-{width}-{bits}.so"))
    fn = library.CryptHash
    fn.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p]
    fn.restype = ctypes.c_int
    output = ctypes.create_string_buffer(bits // 8)
    source = ctypes.create_string_buffer(message)
    rc = fn(bits, source, message_bits, output)
    if rc != 0:
        raise RuntimeError(f"ZC-DMC-{width}-{bits} CryptHash returned {rc}")
    return output.raw


def check(width: int, na: int, nb: int) -> bool:
    ctr, d_hex = PAIRS[(width, na, nb)]
    ra, rb = RATE[(width, na)], RATE[(width, nb)]
    d = bytes.fromhex(d_hex)
    assert len(d) == ra - rb and d[-1] & 0x0F == 0x07
    first = ctr.to_bytes(4, "little") + bytes(rb - 4)
    final_b = bytes(rb - 1) + b"\x07"
    msg_b = first + bytes(rb) + final_b[:-1] + b"\x00"
    bits_b = 3 * rb * 8 - 4
    msg_a = first + bytes(ra - rb) + bytes(ra) + final_b + d[:-1] + bytes([d[-1] & 0xF0])
    bits_a = 3 * ra * 8 - 4
    dig_a = crypt_hash(width, na, msg_a, bits_a)
    dig_b = crypt_hash(width, nb, msg_b, bits_b)
    ctl_a = crypt_hash(width, na, bytes([msg_a[0] ^ 1]) + msg_a[1:], bits_a)
    ctl_b = crypt_hash(width, nb, bytes([msg_b[0] ^ 1]) + msg_b[1:], bits_b)
    ok = (dig_a[:8] == dig_b[:8] and ctl_a[:8] != dig_b[:8] and ctl_b[:8] != dig_a[:8]
          and dig_a[8:16] != dig_b[8:16])
    print(f"ZC-DMC-{width}-{na} vs -{nb}: ctr={ctr} lengths {bits_a}/{bits_b} bits; "
          f"first squeeze block {dig_a[:8].hex()} / {dig_b[:8].hex()}; "
          f"one-bit controls {ctl_a[:8].hex()} / {ctl_b[:8].hex()}; "
          f"bytes 8..15 {dig_a[8:16].hex()} / {dig_b[8:16].hex()}: {'EQUAL' if ok else 'FAIL'}")
    if (width, na, nb) == (1536, 512, 768):
        ok = ok and dig_a[:8] == bytes.fromhex("7a07b396b47dfec4")
    return ok


def main() -> int:
    results = [check(*pair) for pair in PAIRS]
    if all(results):
        print("ATTACK hash-31-1 all six same-width pairs CONFIRMED: equal first 64-bit squeeze "
              "blocks (ideal probability 2^-64 each); one-bit controls differ; not a full-digest collision")
        return 0
    print("NOT CONFIRMED hash-31-1: at least one pair failed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
