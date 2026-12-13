/* MoFang-768-XOF requests shorter than 768 bits (Algorithm 6, line 16).
 *
 * Usage: reproduce_xof_short_output KATFILE
 * Checks that the 768-bit output reproduces the first KAT_2_12 vectors
 * (control), then hashes "abc" at 768 bits and at shorter even lengths l.
 * Algorithm 6 line 16 returns MSB_{l/2}(L) || MSB_{l/2}(R); the 768-bit
 * output is MSB_384(L) || MSB_384(R) (48 + 48 bytes), so the specified
 * l-bit value is out768[0 .. l/16) || out768[48 .. 48 + l/16).
 * Prints one line per length: "l=<l> code=<hex> spec=<hex> code_is_L_prefix=<0|1> equal=<0|1>".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int CryptHash(int digest_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest);

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t parsehex(const char *s, unsigned char *out, size_t cap)
{
    size_t n = 0;
    while (n < cap && hexval((unsigned char)s[0]) >= 0 && hexval((unsigned char)s[1]) >= 0) {
        out[n++] = (unsigned char)(hexval((unsigned char)s[0]) * 16 + hexval((unsigned char)s[1]));
        s += 2;
    }
    return n;
}

static void hex(const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

int main(int argc, char **argv)
{
    static char line[1 << 16];
    static unsigned char msg[8192], want[256], got[256];
    long mlen = -1, total = 0, match = 0;
    int dlen = 0;
    FILE *f;
    if (argc != 2 || (f = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: %s KATFILE\n", argv[0]);
        return 2;
    }
    while (total < 64 && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!strncmp(line, "Msg_Len = ", 10)) { mlen = atol(line + 10); memset(msg, 0, sizeof msg); }
        else if (!strncmp(line, "Msg = ", 6)) parsehex(line + 6, msg, sizeof msg);
        else if (!strncmp(line, "Dst_Len = ", 10)) dlen = atoi(line + 10);
        else if (!strncmp(line, "Dst = ", 6)) {
            size_t nb = (size_t)(dlen + 7) / 8;
            parsehex(line + 6, want, sizeof want);
            memset(got, 0, sizeof got);
            if (dlen == 768 && CryptHash(dlen, msg, (unsigned long long)mlen, got) == 0 && !memcmp(got, want, nb)) match++;
            total++;
        }
    }
    fclose(f);
    printf("control: first %ld KAT_2_12 vectors at 768 bits, %ld match\n", total, match);
    if (total == 0 || match != total) return 1;

    static const int lens[] = { 256, 512, 640 };
    unsigned char out768[96], out[96], spec[96];
    memset(out768, 0, sizeof out768);
    if (CryptHash(768, (const unsigned char *)"abc", 24, out768) != 0) return 1;
    printf("l=768 code=");
    hex(out768, 96);
    printf("\n");
    for (unsigned k = 0; k < sizeof lens / sizeof lens[0]; k++) {
        int l = lens[k], h = l / 16;
        memset(out, 0, sizeof out);
        if (CryptHash(l, (const unsigned char *)"abc", 24, out) != 0) return 1;
        memcpy(spec, out768, (size_t)h);
        memcpy(spec + h, out768 + 48, (size_t)h);
        printf("l=%d code=", l);
        hex(out, (size_t)l / 8);
        printf(" spec=");
        hex(spec, (size_t)l / 8);
        printf(" code_is_L_prefix=%d equal=%d\n",
               (l <= 384 ? memcmp(out, out768, (size_t)l / 8) == 0
                         : memcmp(out, out768, 48) == 0 && memcmp(out + 48, out768 + 48, (size_t)l / 8 - 48) == 0),
               memcmp(out, spec, (size_t)l / 8) == 0);
    }
    return 0;
}
