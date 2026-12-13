"""CHAMP: model of the Section 6 Julia listing (big-endian field entries).

Usage: python3 -I reproduce_digest_byte_order.py DIGEST_BITS VECTORS C_DIGESTS
VECTORS has lines "<nbits> <hex>", C_DIGESTS the matching CryptHash outputs.
Prints, per vector, whether the C digest equals the listing's big-endian
serialisation (spec) and whether it equals the same entries written
little-endian (control); the last line counts both.
"""
import sys

PARAMS = {512: (2**128 - 15449, 16), 1024: (2**256 - 36113, 32)}
A = ((-2, 1), (4, -3))
B = ((-5, 2), (-6, 2))


def mul(x, y, p):
    return tuple(tuple(sum(x[i][k] * y[k][j] for k in range(2)) % p for j in range(2)) for i in range(2))


def champ(nbits, msg, p, size, little):
    s = ((1, 0), (0, 1))
    for i in range(nbits):
        bit = (msg[i // 8] >> (7 - i % 8)) & 1
        s = mul(s, B if bit else A, p)
    vals = [s[0][0], s[1][0], s[0][1], s[1][1]]          # h11, h21, h12, h22
    vals = [0 if v == 0 else pow(v, -1, p) for v in vals]
    return b"".join(v.to_bytes(size, "little" if little else "big") for v in vals)


def main():
    bits = int(sys.argv[1])
    p, size = PARAMS[bits]
    vecs = [l.split() for l in open(sys.argv[2]) if l.strip()]
    outs = [l.strip() for l in open(sys.argv[3]) if l.strip()]
    if len(vecs) != len(outs):
        print("count mismatch")
        return 1
    spec_eq = ctrl_eq = 0
    for v, c in zip(vecs, outs):
        nbits = int(v[0])
        msg = bytes.fromhex(v[1]) if len(v) > 1 else b""
        msg = msg + bytes(8)
        spec = champ(nbits, msg, p, size, False).hex()
        ctrl = champ(nbits, msg, p, size, True).hex()
        spec_eq += spec == c
        ctrl_eq += ctrl == c
        print("nbits=%d c=%s... spec=%s... c==spec:%d c==entries_le:%d" % (nbits, c[:16], spec[:16], spec == c, ctrl == c))
    print("CHAMP-%d: %d vectors, C equals Section 6 listing: %d, C equals listing with little-endian entries: %d"
          % (bits, len(vecs), spec_eq, ctrl_eq))
    return 0


if __name__ == "__main__":
    sys.exit(main())
