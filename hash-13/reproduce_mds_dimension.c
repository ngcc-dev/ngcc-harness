/* hash-13-3: Section 3.3 of the JuziHash specification applies the MDS layer of round i along
 * dimension (3 - i) mod 4 of T[a][b][c][d] = X_(64a+16b+4c+d) (Appendix A.1); Appendix A.3 and the
 * code mix S0..S3 and S4..S7 at equal byte offsets.  This driver includes the submitted reference
 * source (REF_SRC), either unchanged or with its MDS call replaced by the Section 3.3 reading
 * (TEXT_MDS), and prints: the code's MDS response to one nonzero byte, the JuziHash initial state
 * H(0) against Appendix B, and the digest of "abc". */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint8_t text_xt(uint8_t x) { return (uint8_t)((uint8_t)(x << 1) ^ (uint8_t)((x >> 7) * 0x1bu)); }
/* Section 3.3: in round i the 4x4 MDS matrix acts on the length-4 lines along dimension (3-i) mod 4;
 * dimension 0..3 is a, b, c, d, with byte index 64a + 16b + 4c + d. */
static void juzi_text_mds(uint8_t *s, unsigned int round)
{
    static const unsigned stride[4] = {64u, 16u, 4u, 1u};
    const unsigned dim = (3u - (round % 4u)) % 4u, st = stride[dim];
    uint8_t out[256];
    unsigned base, k;
    for (base = 0; base < 256u; base++) {
        if ((base / st) % 4u != 0u) continue;          /* first element of each line */
        uint8_t x[4], x2[4], x3[4];
        for (k = 0; k < 4u; k++) { x[k] = s[base + k * st]; x2[k] = text_xt(x[k]); x3[k] = (uint8_t)(x2[k] ^ x[k]); }
        out[base + 0 * st] = (uint8_t)(x2[0] ^ x3[1] ^ x[2] ^ x[3]);
        out[base + 1 * st] = (uint8_t)(x[0] ^ x2[1] ^ x3[2] ^ x[3]);
        out[base + 2 * st] = (uint8_t)(x[0] ^ x[1] ^ x2[2] ^ x3[3]);
        out[base + 3 * st] = (uint8_t)(x3[0] ^ x[1] ^ x[2] ^ x2[3]);
    }
    memcpy(s, out, 256u);
}

#include REF_SRC

/* Appendix B.1 and B.2: initial states, serialized S0 || ... || S7, big-endian 32-bit words. */
static const char *B1 =
 "da67341bc43d1f97c385e99bae65d59ecf1d960ddae77906a6f4f96b4a8d26c3f6f3a1b21344279d68f1a22f031e7702"
 "e503ea25cbf5de3045b447ac973299c415b574d6cbc33ac2a9b87cc493982423723b518e2f48478ce904fc5c908e99d8"
 "20e4c645662371789d26650d2e8cf4cc7bb83765ec06e09cee897edb581804d3f56cefad4827374ae8b8365c0c874289"
 "0a131c0f8b60a42742f9810ac9a00813db3122544422ca4b6d1376c3c45080bd43445c2312d1584c228b8b11d4bc6d2f"
 "efb96f8bfb01cb43de71b14d2bbe43329306ef5f4b77a9c1f5ecfff16852d7eeab6ff3fe5c5b1080fe597713aa717cf5"
 "d3a033228de22e6ba05ec0a10db1abf0";
static const char *B2 =
 "66fa3243c9c144bfdceecfd1e789432d4a102929d5670e9f1d130a72e67dcdad40d7b941d1927a1d281654e2c4418b03"
 "f8b7d044b896e5305a383e09e22a4435049e741c2a29383974645e2d1c1d18bb7b3980b4ef511feec630f5a642b38045"
 "efefadd77dc32ed7bdd6fe8c3cfbe65d68490d25b61aff368fa4a61deb35c1a39d1ca813520fe0f3708965bdd1a06806"
 "20d17ba3c76d8b98175082f4fe9ab41ffb85ba3f752cccdc3342a7a2f7fc5f79c970531329404dd9c79137d7e3bdf05a"
 "00dd6a3533a85a3071d042dd9820293434f34658f40d9676bf068d2484717e22a5a1df28b0c28afed04adfd0dcc4e8d7"
 "661ae040920585b3ba1fe24d907111fc";

int main(void)
{
    uint8_t s[JUZI_STATE_BYTES], blk[JUZI_BLOCK_BYTES], d[128];
    char hex[2 * JUZI_STATE_BYTES + 1];
    unsigned i, n = 0;
    /* 1. the code's MDS layer on a single nonzero byte X_0 = 1 */
    memset(s, 0, sizeof s); s[0] = 1;
    juzi_ref_mds(s);
    printf("code MDS of X_0=1: nonzero at");
    for (i = 0; i < 256u; i++) if (s[i]) { printf(" %u(%u)", i, s[i]); n++; }
    printf("\n");
    /* 2. initial state H(0): zero state with the instance prefix, one all-zero block */
    memset(s, 0, sizeof s);
#if DIGEST_BIT_LENGTH == 512
    s[0] = 0x02u; juzi_make_zero_block(blk); juzi_update_sp(s, blk);
    const char *B = B1;
#else
    s[0] = 0x04u; juzi_make_zero_block(blk); juzi_update_dm(s, blk);
    const char *B = B2;
#endif
    for (i = 0; i < JUZI_STATE_BYTES; i++) sprintf(hex + 2 * i, "%02x", s[i]);
    printf("H(0) %s Appendix B (%.16s...)\n", strcmp(hex, B) == 0 ? "matches" : "differs from", hex);
    /* 3. digest of "abc" */
    if (CryptHash(DIGEST_BIT_LENGTH, (const unsigned char *)"abc", 24, d) != 0) return 2;
    printf("abc: ");
    for (i = 0; i < 8u; i++) printf("%02x", d[i]);
    printf("...\n");
    return 0;
}
