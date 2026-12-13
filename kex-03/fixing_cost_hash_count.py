#!/usr/bin/env python3
"""Hash-work count for the kex-03 fixing-cost note (stdlib only, no scheme code).

Counts the bytes hashed and the SM3 compression calls of the CreTAKE-S2K
initiator's Der step before and after the repairs of kex-03-2 (signature
bytes in the KDF) and kex-03-4 (bit length of the G input).  For kex-03-9 it
prints the BiT public-key and signature sizes that the BiT team states for its
revision (2026-10-12 forum post for BiT-128; specification v2.1 of 2026-11-06,
Tables 1 and 9, for all three levels), the CreTAKE messages that carry a BiT
signature (BW column of Tables 6-8, physical pp. 30-31), the Der-step counts
with the revised sizes, and the ratio of the revision's stated SM3-build
reference signing, key-generation and verification cycles to the BiT
submission's (as costed in sign-02/fixing_cost.md); for kex-03-19 the bound on
the added XOF and DRBG bytes of a 2-kappa-bit mask seed (sign-02-3, same note).
The share of signing in the K2S responder step is read off Tables 6-8 as the
difference from the K2K responder step (judgment).  All other lengths are
transcribed from the submitted headers named below; nothing is executed.

Sources (under Implementations/Reference_Implementation/):
  Common/primitives/sig/BiT-*/params.h          BIT_PUBLICKEYBYTES, BIT_SECRETKEYBYTES, BIT_SIGNBYTES
  Common/primitives/kem/POLARLAC-*/params.h     PKE_PUBLIC_KEY_BYTES, PKE_CIPHERTEXT_BYTES, SS_KEY_BYTES
  Common/primitives/kem/ZEN_*/params.h          ZEN_INDCPA_PUBLICKEY_LEN_BYTES, ..._CIPHERTEXT_LEN_BYTES
  CreTAKE*/CreTAKE-S2K-*/KEX_AlgorithmInstance.c:27-48 (KDF), :124-125 and :201-204 (G), :188-216 (Der step)
  auxfunc.c:122-161 (sm3_bit), :187-222 (hmac), :224-279 (pseudohash_512), :482-530 (pseudoXOF)
"""

def sm3(nbytes):
    """SM3 compression calls for an nbytes message (auxfunc.c sm3_bit)."""
    return nbytes // 64 + (1 if nbytes % 64 <= 55 else 2)

def pseudohash512(m):
    """pseudohash_512: HMAC over 0x0200||msg, SM3 over msg||0x0200, SM3 over 64 bytes."""
    return sm3(64 + 2 + m) + sm3(64 + 32) + sm3(m + 2) + sm3(64)

def pseudoxof(out, m):
    """pseudoXOF: one SM3 over msg||counter per 32 output bytes."""
    return -(-out // 32) * sm3(m + 4)

# BiT: (public key, secret key, signature) bytes, from the params.h formulas.
def bit_sizes(n, seed, ch, tr, b1bits, b0bits, z0bits, z1bits, hbytes):
    pk = seed + 3 * (n * b1bits // 8)
    sk = seed + 3 * (n * b1bits // 8) + seed + tr + 6 * n // 4 + 3 * (n * b0bits // 8)
    sig = ch + n * z0bits // 8 + 3 * (n * z1bits // 8) + hbytes
    return pk, sk, sig

BIT = {
    # BiT-128: BIT_POLY_B1_BYTES is the literal 344 (= 256 * 10.75 / 8), so pk and sk are set directly.
    128: (16 + 3 * 344, 16 + 3 * 344 + 16 + 32 + 6 * 256 // 4 + 3 * (256 * 4 // 8),
          32 + 256 * 4 // 8 + 3 * (256 * 11 // 8) + 3 * ((256 * 3 + 7) // 8)),
    256: bit_sizes(512, 32, 64, 64, 11, 6, 5, 13, 3 * ((512 * 3 + 7) // 8)),
    512: bit_sizes(1024, 64, 64, 64, 13, 6, 5, 14, 3 * ((1024 + 4) // 5)),
}

# wKEM: (public key, CPA ciphertext, KEM ciphertext, shared-key bytes, minimum SM3 calls in wGen,
#        XOF output bytes drawn in wGen)
def plac(n, pkseed, sel, mlen, tern_out):
    pk = pkseed + 2 * (n + sel)
    ct = 2 * n + n * 4 // 8
    wgen = (pseudoxof(pkseed + 64, 64)                    # pke.c:114 seed expansion
            + 4 * pseudoxof(n, pkseed + 2 + 5)            # sample.c poly_generate_uniformQ, 2x2 polys
            + 4 * pseudoxof(tern_out, 64 + 5))            # sample.c poly_generate_tenary, s and e, no resampling
    return pk, ct, ct, mlen, wgen, (pkseed + 64) + 4 * n + 4 * tern_out

def zen(pk, ct, mlen, f_out, g_out):
    wgen = pseudoxof(f_out, 65) + pseudoxof(g_out, 65)    # poly.c poly_generate_f/g (gf), no resampling
    return pk, ct, ct, mlen, wgen, f_out + g_out

KEM = {
    ("PLAC", 128): plac(256, 16, 1, 16, 32 * 4),
    ("PLAC", 256): plac(512, 32, 2, 32, 64 * 3),
    ("PLAC", 512): plac(1024, 64, 2, 64, 128 * 7),
    ("ZEN", 128): zen(615, 512, 16, 512 * 2 // 8, 512 * 5 // 8),
    ("ZEN", 256): zen(1229, 1024, 32, 1024 * 3 // 8, 1024 * 4 // 8),
    ("ZEN", 512): zen(2458, 2048, 64, 2048 * 5 // 8, 2048 * 5 // 8),
}

print("Controls against the specification (Table 2-4, physical pp. 27-28):")
for lvl in (128, 256, 512):
    print("  BiT-%d pk %d sig %d (sk %d)" % (lvl, BIT[lvl][0], BIT[lvl][2], BIT[lvl][1]))
for key in sorted(KEM):
    print("  %s-%d pk %d ct %d" % (key[0], key[1], KEM[key][0], KEM[key][1]))

print()
print("S2K initiator Der step = G(r||sk_i), wGen, wDecaps, KDF  (no signature operation)")
print("%-22s %13s %15s %21s %8s %22s %7s" % ("instance", "G bytes", "KDF bytes", "SM3 calls (G+wGen+KDF)",
                                             "change", "bytes, one-pass hash", "change"))
for (fam, lvl) in sorted(KEM, key=lambda t: (t[1], t[0])):
    bpk, bsk, bsig = BIT[lvl]
    pk, cpa_ct, kem_ct, klen, wgen, wgen_out = KEM[(fam, lvl)]
    g_before = (64 + bsk) // 8        # byte count passed as a bit count
    g_after = 64 + bsk
    kdf_before = pk + bpk + pk + cpa_ct + kem_ct + 2 * klen
    kdf_after = kdf_before + bsig
    out = 2 * klen                    # K_LEN
    before = pseudohash512(g_before) + wgen + pseudoxof(out, kdf_before)
    after = pseudohash512(g_after) + wgen + pseudoxof(out, kdf_after)
    # With an ideal hash that absorbs each input once: bytes absorbed by G and the KDF
    # plus bytes squeezed in wGen.
    ideal_before = g_before + kdf_before + wgen_out
    ideal_after = g_after + kdf_after + wgen_out
    print("%-22s %5d -> %5d %6d -> %6d %9d -> %5d %+10.0f%% %10d -> %6d %+6.0f%%" % (
        "S2K-BiT%d-%s%d" % (lvl, fam, lvl), g_before, g_after, kdf_before, kdf_after,
        before, after, 100.0 * (after - before) / before,
        ideal_before, ideal_after, 100.0 * (ideal_after - ideal_before) / ideal_before))

print()
print("wGen SM3 calls with each sampler run once, and the change in the step if every wGen call is made twice:")
for (fam, lvl) in sorted(KEM, key=lambda t: (t[1], t[0])):
    bpk, bsk, bsig = BIT[lvl]
    pk, cpa_ct, kem_ct, klen, wgen, wgen_out = KEM[(fam, lvl)]
    kdf_before = pk + bpk + pk + cpa_ct + kem_ct + 2 * klen
    fixed_before = pseudohash512((64 + bsk) // 8) + pseudoxof(2 * klen, kdf_before)
    fixed_after = pseudohash512(64 + bsk) + pseudoxof(2 * klen, kdf_before + bsig)
    print("  S2K-BiT%d-%s%d: wGen %d; %d -> %d (%+.0f%%)" % (
        lvl, fam, lvl, wgen, fixed_before + 2 * wgen, fixed_after + 2 * wgen,
        100.0 * (fixed_after - fixed_before) / (fixed_before + 2 * wgen)))

print()
print("KDF input bytes, all signature-bearing frameworks (kex-03-2 adds each transmitted signature):")
for (fam, lvl) in sorted(KEM, key=lambda t: (t[1], t[0])):
    bpk, bsk, bsig = BIT[lvl]
    pk, cpa_ct, kem_ct, klen, wgen, wgen_out = KEM[(fam, lvl)]
    k2s = pk + pk + bpk + cpa_ct + kem_ct + 2 * klen
    s2k = pk + bpk + pk + cpa_ct + kem_ct + 2 * klen
    s2s = pk + bpk + bpk + cpa_ct + klen
    print("  %s%d: K2S %d -> %d (%+.0f%%), S2K %d -> %d (%+.0f%%), S2S %d -> %d (%+.0f%%)" % (
        fam, lvl, k2s, k2s + bsig, 100.0 * bsig / k2s, s2k, s2k + bsig, 100.0 * bsig / s2k,
        s2s, s2s + 2 * bsig, 200.0 * bsig / s2s))

print()
for mlen in (16, 32, 64):               # MSG_LEN_BYTES at 128, 256, 512; SEED_BYTES = 64
    print("Responder expansion (kex-03-1), %d-byte message: SM3 calls %d -> %d" % (
        mlen, pseudoxof(mlen + 64, 8), pseudoxof(mlen + 64, 64)))
print("K2K-PLAC512 seed expansion (kex-03-7): SM3 calls %d -> %d per 2Encaps or 2Decaps" % (
    pseudoxof(3 * 64, 16), pseudoxof(3 * 64, 128)))

print()
print("kex-03-9 with the BiT team's revised sizes (as reported, not evaluated):")
# Revised BiT sizes: BiT-128 from the 2026-10-12 post and v2.1 Table 1; BiT-256 and BiT-512 from v2.1 Tables 1 and 9.
REV = {128: (1264, 1440), 256: (2528, 2976), 512: (5824, 7474)}
for lvl in (128, 256, 512):
    bpk, bsk, bsig = BIT[lvl]
    rpk, rsig = REV[lvl]
    print("  BiT-%d public key %d -> %d (%+.1f%%), signature %d -> %d (%+.1f%%, %+d bytes)" % (
        lvl, bpk, rpk, 100.0 * (rpk - bpk) / bpk, bsig, rsig, 100.0 * (rsig - bsig) / bsig, rsig - bsig))

# Messages that carry one BiT signature: (instance, party, BW bytes) from Tables 6-8.
SIGMSG = {
    128: [("K2S-PolarLAC-BiT", "R", 2784), ("K2S-ZEN-BiT", "R", 2528), ("S2K-BiT-PolarLAC", "I", 2674),
          ("S2K-BiT-ZEN", "I", 2631), ("S2S-BiT-ePolarLAC", "I", 2034), ("S2S-BiT-ePolarLAC", "R", 2144),
          ("S2S-BiT-eZEN", "I", 2119), ("S2S-BiT-eZEN", "R", 2016)],
    256: [("K2S-PolarLAC-BiT", "R", 6016), ("K2S-ZEN-BiT", "R", 5504), ("S2K-BiT-PolarLAC", "I", 5796),
          ("S2K-BiT-ZEN", "I", 5709), ("S2S-BiT-ePolarLAC", "I", 4516), ("S2S-BiT-ePolarLAC", "R", 4736),
          ("S2S-BiT-eZEN", "I", 4685), ("S2S-BiT-eZEN", "R", 4480)],
    512: [("K2S-PolarLAC-BiT", "R", 11815), ("K2S-ZEN-BiT", "R", 10791), ("S2K-BiT-PolarLAC", "I", 11371),
          ("S2K-BiT-ZEN", "I", 11201), ("S2S-BiT-ePolarLAC", "I", 8811), ("S2S-BiT-ePolarLAC", "R", 9255),
          ("S2S-BiT-eZEN", "I", 9153), ("S2S-BiT-eZEN", "R", 8743)],
}
# Controls: S2S messages are one ephemeral public key or ciphertext plus one signature.
assert 530 + BIT[128][2] == 2034 and 640 + BIT[128][2] == 2144 and 1060 + BIT[256][2] == 4516
assert 2116 + BIT[512][2] == 8811 and 2560 + BIT[512][2] == 9255 and 2458 + BIT[512][2] == 9153
assert 2048 + BIT[512][2] == 8743
print("  Messages carrying a BiT signature, with the revised signature size:")
for lvl in (128, 256, 512):
    d = REV[lvl][1] - BIT[lvl][2]
    row = ", ".join("%s-%d %s %d -> %d (%+.1f%%)" % (n, lvl, p, bw, bw + d, 100.0 * d / bw) for n, p, bw in SIGMSG[lvl])
    print("    " + row)

print("  S2K initiator Der step with kex-03-2, -4 and the revised sizes (secret key length kept):")
for lvl in (128, 256, 512):
    bpk, bsk, bsig = BIT[lvl]
    rpk, rsig = REV[lvl]
    for fam in ("PLAC", "ZEN"):
        pk, cpa_ct, kem_ct, klen, wgen, wgen_out = KEM[(fam, lvl)]
        out = 2 * klen
        kdf_before = pk + bpk + pk + cpa_ct + kem_ct + 2 * klen
        before = pseudohash512((64 + bsk) // 8) + wgen + pseudoxof(out, kdf_before)
        kdf_rev = pk + rpk + pk + cpa_ct + kem_ct + 2 * klen + rsig
        after = pseudohash512(64 + bsk) + wgen + pseudoxof(out, kdf_rev)
        print("    S2K-BiT%d-%s%d: KDF %d -> %d bytes; SM3 calls %d -> %d (%+.0f%%)" % (
            lvl, fam, lvl, kdf_before, kdf_rev, before, after, 100.0 * (after - before) / before))

# BiT reference cycles, SM3 build: submission Table 7 and revision v2.1 Table 9 (as costed in sign-02).
SIGN = {128: (2903445, 4858681), 256: (3899580, 10889171), 512: (16052002, 29133219)}
KEYG = {128: (579986, 827208), 256: (1600281, 1822733), 512: (4653932, 5574446)}
VERF = {128: (586399, 614801), 256: (1696159, 1412218), 512: (4630660, 4210340)}
# kex-03-19: at most this share added to the XOF and DRBG bytes of signing by a 2-kappa-bit seed_y and rnd (sign-02-3).
SEED = {128: (272, 5524), 256: (544, 11732), 512: (1088, 27796)}
print("  BiT revision, SM3-build reference cycles (as reported for the BiT submission, not evaluated):")
for lvl in (128, 256, 512):
    s = SIGN[lvl][1] / SIGN[lvl][0]
    k = KEYG[lvl][1] / KEYG[lvl][0]
    v = VERF[lvl][1] / VERF[lvl][0]
    sd = 1.0 + SEED[lvl][0] / SEED[lvl][1]
    print("    BiT-%d: signing x%.3f (%+.1f%%), with the wider mask seed x%.3f (%+.1f%%); key generation %+.1f%%; verification %+.1f%%" % (
        lvl, s, 100 * (s - 1), s * sd, 100 * (s * sd - 1), 100 * (k - 1), 100 * (v - 1)))

# K2S responder online step (Tables 6-8, reference, microseconds) against the K2K responder step of the same KEM family,
# which makes the same kind of KEM calls and does not sign (judgment).
K2S_R = {(128, "PLAC"): (648.52, 173.18), (128, "ZEN"): (605.27, 127.91),
         (256, "PLAC"): (891.53, 407.02), (256, "ZEN"): (808.85, 260.23),
         (512, "PLAC"): (3389.21, 1086.68), (512, "ZEN"): (2630.68, 663.72)}
print("  K2S responder step: signing share judged from the K2K responder step, and the step's growth:")
for (lvl, fam), (k2s, k2k) in sorted(K2S_R.items()):
    share = (k2s - k2k) / k2s
    s = SIGN[lvl][1] / SIGN[lvl][0] * (1.0 + SEED[lvl][0] / SEED[lvl][1])
    print("    K2S-%s-BiT-%d: share %.2f; step %+.0f%% (revised signer and wider seed)" % (
        fam, lvl, share, 100 * share * (s - 1)))
