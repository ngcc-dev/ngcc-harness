#!/usr/bin/env python3
"""Recover the SDitH cat1_fast witness under two unhedged signing-RNG failure modes:
  1. Two-signature signing-entropy reuse (resetting the 48-byte DRBG before two
     signatures on distinct messages, recovering wit from the union of two public
     openings alone).
  2. Single-signature per-call duplicated-half (root_seed == global_salt) or
     partial second-half RNG fault (root_seed == 0^lambda), recovering wit from
     one public signature alone. (A continuous lambda_bytes-periodic stream is
     not this model: it would also repeat global_salt on later calls, which is
     mode 1.)

Both modes lie outside EUF-CMA and model external RNG malfunctions (stuck/forked
RNG, VM snapshot restore, or per-call duplicated/partial-buffer faults). Distinct-DRBG-seed
and independent-halves controls verify that healthy signing entropy does not leak
the witness.
"""

import ctypes as C
import hashlib
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LIBRARY = ROOT / "SDitH/lib/cat1_fast.so"
LAM, KAPPA, TAU, TOPEN, DEGREE, EXTRA = 128, 7, 18, 107, 4, 16
LB = LAM // 8
N = 1 << KAPPA
TOTAL = TAU * N
WITNESS_BITS = 616
WITNESS_BYTES = (WITNESS_BITS + 7) // 8
VOLE_BITS = (LAM + EXTRA) + WITNESS_BITS + (DEGREE - 1) * LAM
VOLE_BYTES = (VOLE_BITS + 7) // 8
VOLE_SLICE = ((VOLE_BITS >> 3) + 31) & ~31
PK_BYTES, SK_BYTES, SIG_BYTES = 70, 147, 4914


def xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def main() -> int:
    lib = C.CDLL(str(LIBRARY))
    lib.nist_sig_seed.argtypes = [C.c_char_p]
    lib.nist_sig_seed.restype = C.c_int
    lib.nist_sig_keypair.argtypes = [C.c_char_p, C.c_char_p]
    lib.nist_sig_keypair.restype = C.c_int
    lib.nist_sig_sign.argtypes = [
        C.c_char_p, C.POINTER(C.c_uint64), C.c_char_p, C.c_uint64, C.c_char_p,
    ]
    lib.nist_sig_sign.restype = C.c_int
    lib.nist_sig_open.argtypes = [
        C.c_char_p, C.POINTER(C.c_uint64), C.c_char_p, C.c_uint64, C.c_char_p,
    ]
    lib.nist_sig_open.restype = C.c_int
    lib.hidden_leaves_indexes2.argtypes = [
        C.c_uint64, C.c_uint64, C.POINTER(C.c_uint32), C.c_char_p,
    ]
    lib.extend_leaf_seed_cat1_aes128_ref.argtypes = [C.c_char_p, C.c_char_p]
    lib.ggm_seed_rng_lr_ext_cat1_aes128_ref.argtypes = [
        C.c_char_p, C.c_char_p, C.c_char_p, C.c_uint64, C.c_uint32,
    ]
    lib.ggm_commit_rng_ext_cat1_aes128_ref.argtypes = [
        C.c_char_p, C.c_char_p, C.c_char_p, C.c_uint64,
    ]
    lib.vole_rng_ext_cat1_aes128_ctrle_ref.argtypes = [
        C.c_char_p, C.c_uint64, C.c_char_p, C.c_char_p, C.c_uint64,
    ]
    lib.sdith_signature_tmp_bytes.argtypes = [C.c_void_p]
    lib.sdith_signature_tmp_bytes.restype = C.c_uint64
    lib.sdith_sign.argtypes = [
        C.c_void_p, C.c_char_p, C.c_char_p, C.c_uint64,
        C.c_char_p, C.c_char_p, C.c_void_p,
    ]
    sig_params_ptr = C.c_void_p(C.addressof(C.c_char.in_dll(lib, "CAT1_FAST_PARAMETERS")))

    def keypair(seed: bytes) -> tuple[bytes, bytes]:
        pk, sk = C.create_string_buffer(PK_BYTES), C.create_string_buffer(SK_BYTES)
        require(lib.nist_sig_seed(seed) == 0, "nist_sig_seed failed in keypair")
        require(lib.nist_sig_keypair(pk, sk) == 0, "nist_sig_keypair failed")
        return pk.raw, sk.raw

    def sign(seed: bytes, message: bytes, sk: bytes) -> bytes:
        signed = C.create_string_buffer(len(message) + SIG_BYTES)
        length = C.c_uint64()
        require(lib.nist_sig_seed(seed) == 0, "nist_sig_seed failed in sign")
        require(
            lib.nist_sig_sign(signed, C.byref(length), message, len(message), sk) == 0,
            "nist_sig_sign failed",
        )
        return signed.raw[:length.value]

    def sign_with_raw_entropy(entropy32: bytes, message: bytes, sk: bytes) -> bytes:
        require(len(entropy32) == 2 * LB, "entropy32 must be 2 * lambda_bytes")
        tmp_bytes = int(lib.sdith_signature_tmp_bytes(sig_params_ptr))
        raw_tmp = (C.c_uint8 * (tmp_bytes + 64))()
        base = C.addressof(raw_tmp)
        aligned_ptr = C.c_void_p((base + 63) & ~63)
        raw_sig = C.create_string_buffer(SIG_BYTES)
        lib.sdith_sign(
            sig_params_ptr, raw_sig, message, len(message), sk, entropy32, aligned_ptr,
        )
        C.memset(aligned_ptr, 0, tmp_bytes)
        return message + raw_sig.raw

    def opened(signed: bytes, pk: bytes) -> bool:
        message = C.create_string_buffer(len(signed))
        length = C.c_uint64()
        return lib.nist_sig_open(message, C.byref(length), signed, len(signed), pk) == 0

    def parse(signature: bytes) -> dict[str, bytes]:
        offset, fields = 0, {}
        layout = [
            ("salt", LB), ("path", TOPEN * LB), ("hcmt", TAU * 2 * LB),
            ("corr", VOLE_BYTES * (TAU - 1)), ("cchk", (LAM + EXTRA) // 8),
            ("inpub", WITNESS_BYTES), ("cz", (DEGREE - 1) * LB),
            ("hpiop", 2 * LB), ("ctr", 4),
        ]
        for name, length in layout:
            fields[name] = signature[offset:offset + length]
            offset += length
        require(offset == SIG_BYTES, "signature layout size mismatch")
        return fields

    def hidden_leaves(fields: dict[str, bytes]) -> list[int]:
        count = (TAU * KAPPA + 4 + 7) // 8
        challenge = hashlib.shake_128(fields["hpiop"] + fields["ctr"]).digest(count)
        challenge = challenge[:(TAU * KAPPA + 7) // 8] + bytes(8)
        output = (C.c_uint32 * TAU)()
        lib.hidden_leaves_indexes2(KAPPA, TAU, output, challenge)
        return sorted(output)

    def siblings(hidden: list[int]) -> list[int]:
        queue, output, index = sorted(hidden, reverse=True), [], 0
        while len(queue) - index >= 2:
            left, right = queue[index], queue[index + 1]
            if left ^ right == 1:
                index += 2
            else:
                output.append(left ^ 1)
                index += 1
            queue.append(left >> 1)
        while queue[index] != 1:
            output.append(queue[index] ^ 1)
            queue.append(queue[index] >> 1)
            index += 1
        return output

    def tweak_salt(salt: bytes, ggm: bool) -> bytes:
        low = int.from_bytes(salt[:8], "little") & ~((1 << 24) - 1)
        high = int.from_bytes(salt[8:], "little")
        high = high | (1 << 63) if ggm else high & ~(1 << 63)
        return low.to_bytes(8, "little") + high.to_bytes(8, "little")

    def extended(seed: bytes) -> bytes:
        output = C.create_string_buffer(16 * 11)
        lib.extend_leaf_seed_cat1_aes128_ref(output, seed)
        return output.raw

    def children(salt: bytes, seed: bytes, node: int) -> tuple[bytes, bytes]:
        output = C.create_string_buffer(32)
        lib.ggm_seed_rng_lr_ext_cat1_aes128_ref(output, salt, extended(seed), 2 * node, 24)
        return output.raw[:16], output.raw[16:]

    def leaf_commit(ggm_salt: bytes, seed: bytes, node: int) -> bytes:
        output = C.create_string_buffer(2 * LB)
        lib.ggm_commit_rng_ext_cat1_aes128_ref(output, ggm_salt, extended(seed), node)
        return output.raw

    def vole(salt: bytes, seed: bytes, repetition: int) -> bytes:
        output = C.create_string_buffer(VOLE_SLICE)
        lib.vole_rng_ext_cat1_aes128_ctrle_ref(
            output, VOLE_SLICE, salt, extended(seed), repetition,
        )
        return output.raw[:VOLE_BYTES]

    def revealed(fields: dict[str, bytes]) -> dict[int, bytes]:
        hidden = hidden_leaves(fields)
        sibling_nodes = siblings(hidden)
        known = {
            node: fields["path"][i * LB:(i + 1) * LB]
            for i, node in enumerate(sibling_nodes)
        }
        require(
            all(byte == 0 for byte in fields["path"][len(sibling_nodes) * LB:]),
            "non-zero sibling-path padding",
        )
        stack, leaves = list(known.items()), {}
        salt = tweak_salt(fields["salt"], True)
        while stack:
            node, seed = stack.pop()
            if node >= TOTAL:
                leaves[node] = seed
                continue
            left, right = children(salt, seed, node)
            stack.extend(((2 * node, left), (2 * node + 1, right)))
        return leaves

    def recover_two_sig(first_fields: dict[str, bytes], second_fields: dict[str, bytes]):
        first_leaves, second_leaves = revealed(first_fields), revealed(second_fields)
        all_leaves = dict(first_leaves)
        all_leaves.update(second_leaves)
        selected = None
        for repetition in range(TAU):
            nodes = [TOTAL + i * TAU + repetition for i in range(N)]
            if all(node in all_leaves for node in nodes):
                selected = repetition, nodes
                break
        if selected is None:
            return None, None, 0
        repetition, nodes = selected
        aggregate = bytes(VOLE_BYTES)
        salt = tweak_salt(first_fields["salt"], False)
        for node in nodes:
            aggregate = xor(aggregate, vole(salt, all_leaves[node], repetition))
        if repetition:
            start = (repetition - 1) * VOLE_BYTES
            aggregate = xor(aggregate, first_fields["corr"][start:start + VOLE_BYTES])
        offset = (LAM + EXTRA) // 8
        recovered = xor(first_fields["inpub"], aggregate[offset:offset + WITNESS_BYTES])
        return recovered, repetition, len(nodes)

    def recover_single_from_candidate_rseed(
        fields: dict[str, bytes], candidate_rseed: bytes,
    ) -> tuple[bytes | None, bool]:
        """Recover wit from ONE public signature given a candidate root_seed (e.g.
        candidate_rseed == fields['salt'] under a per-call duplicated-half fault).
        Verifies candidate_rseed purely against the signature's public hidden-leaf
        commitments before unmasking circuit_in_pub.
        """
        ggm_salt = tweak_salt(fields["salt"], True)
        vole_salt = tweak_salt(fields["salt"], False)
        tree: list[bytes] = [b""] * (2 * TOTAL)
        tree[1] = candidate_rseed
        for node in range(1, TOTAL):
            left, right = children(ggm_salt, tree[node], node)
            tree[2 * node] = left
            tree[2 * node + 1] = right
        hidden = hidden_leaves(fields)
        expected_hcmt = b"".join(leaf_commit(ggm_salt, tree[node], node) for node in hidden)
        if expected_hcmt != fields["hcmt"]:
            return None, False
        u0 = bytes(VOLE_BYTES)
        for i in range(N):
            u0 = xor(u0, vole(vole_salt, tree[TOTAL + i * TAU], 0))
        offset = (LAM + EXTRA) // 8
        recovered_wit = xor(fields["inpub"], u0[offset:offset + WITNESS_BYTES])
        return recovered_wit, True

    # ------------------------------------------------------------------
    # Mode 1: Two-signature signing-entropy repetition
    # ------------------------------------------------------------------
    pk, sk = keypair(bytes(range(48)))
    actual = sk[LB + 54:]

    repeated = bytes([0xA5] * 48)
    first_message, second_message = b"message one", b"message two (different)"
    first = sign(repeated, first_message, sk)
    second = sign(repeated, second_message, sk)
    require(opened(first, pk) and opened(second, pk), "honest repeated-RNG signatures failed open")
    first_fields = parse(first[len(first_message):])
    second_fields = parse(second[len(second_message):])
    recovered_two, repetition, leaf_count = recover_two_sig(first_fields, second_fields)
    if recovered_two is None:
        print("FAIL: no repetition was fully opened in two-signature test")
        return 1
    replacement_two = pk + recovered_two
    fresh_message = b"fresh message never signed by the key owner"
    forgery_two = sign(bytes([0x3C] * 48), fresh_message, replacement_two)
    forged_two = opened(forgery_two, pk)

    distinct = sign(bytes([0x5A] * 48), second_message, sk)
    require(opened(distinct, pk), "distinct-seed control signature failed open")
    distinct_fields = parse(distinct[len(second_message):])
    control_two_recovered, _, _ = recover_two_sig(first_fields, distinct_fields)
    control_two_passed = (
        tweak_salt(first_fields["salt"], True) != tweak_salt(distinct_fields["salt"], True)
        and control_two_recovered != actual
    )

    # ------------------------------------------------------------------
    # Mode 2a: Single-signature per-call duplicated-half fault (root_seed == global_salt)
    # ------------------------------------------------------------------
    # Legacy deterministic label retained so the witnessed input stays byte-identical.
    # The modeled fault is one per-call duplicated half, not a continuous periodic stream.
    duplicated_half = hashlib.sha256(b"SDitH-3 periodic 16-byte RNG draw").digest()[:LB]
    duplicated_entropy = duplicated_half + duplicated_half
    single_message = b"single signature under duplicated-half 16B RNG output"
    single_signed = sign_with_raw_entropy(duplicated_entropy, single_message, sk)
    require(opened(single_signed, pk), "single duplicated-half signature failed open")
    single_fields = parse(single_signed[len(single_message):])
    require(
        single_fields["salt"] == duplicated_half and single_fields["salt"] != first_fields["salt"],
        "single duplicated-half signature did not carry the faulted first half as salt",
    )
    recovered_single, single_cmt_match = recover_single_from_candidate_rseed(
        single_fields, single_fields["salt"],
    )
    single_wit_exact = (single_cmt_match and recovered_single == actual)
    forged_single = False
    if recovered_single is not None:
        replacement_single = pk + recovered_single
        fresh_message_2 = b"second fresh message forged from one duplicated-half signature"
        forgery_single = sign(bytes([0x7E] * 48), fresh_message_2, replacement_single)
        forged_single = opened(forgery_single, pk)

    # Mode 2b: Single-signature partial second-half fault (root_seed == 0^lambda)
    zero_entropy = hashlib.sha256(b"SDitH-3 partial first-half draw").digest()[:LB] + bytes(LB)
    zero_message = b"single signature under zero second-half RNG output"
    zero_signed = sign_with_raw_entropy(zero_entropy, zero_message, sk)
    require(opened(zero_signed, pk), "single zero-second-half signature failed open")
    zero_fields = parse(zero_signed[len(zero_message):])
    recovered_zero, zero_cmt_match = recover_single_from_candidate_rseed(zero_fields, bytes(LB))
    zero_wit_exact = (zero_cmt_match and recovered_zero == actual)

    healthy_entropy = hashlib.sha256(b"SDitH-3 healthy full 32-byte RNG draw").digest()[:2 * LB]
    require(healthy_entropy[:LB] != healthy_entropy[LB:], "healthy control halves unexpectedly equal")
    healthy_signed = sign_with_raw_entropy(healthy_entropy, single_message, sk)
    require(opened(healthy_signed, pk), "healthy-entropy control signature failed open")
    healthy_fields = parse(healthy_signed[len(single_message):])
    ctrl_single_rec, ctrl_single_cmt = recover_single_from_candidate_rseed(
        healthy_fields, healthy_fields["salt"],
    )
    control_single_passed = (not ctrl_single_cmt and ctrl_single_rec is None)

    print(f"two-sig salt equal: {first_fields['salt'] == second_fields['salt']}")
    print(f"two-sig fully opened repetition: {repetition}; leaves: {leaf_count}")
    print(f"two-sig recovered witness equals secret-key witness: {recovered_two == actual}")
    print(f"two-sig reconstructed-key fresh-message signature verifies: {forged_two}")
    print(f"two-sig distinct-seed control does not recover witness: {control_two_passed}")
    print(f"one-sig duplicated-half (rseed == salt) commitment check matched: {single_cmt_match}")
    print(f"one-sig duplicated-half recovered witness equals secret-key witness: {single_wit_exact}")
    print(f"one-sig duplicated-half fresh-message forgery verifies: {forged_single}")
    print(f"one-sig zero-second-half (rseed == 0) recovered witness exact: {zero_wit_exact}")
    print(f"one-sig independent-halves control rejected: {control_single_passed}")

    print("PASS" if (recovered_two == actual and forged_two and control_two_passed
                     and single_wit_exact and forged_single and zero_wit_exact
                     and control_single_passed) else "FAIL")
    ok = (
        recovered_two == actual
        and forged_two
        and control_two_passed
        and single_wit_exact
        and forged_single
        and zero_wit_exact
        and control_single_passed
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
