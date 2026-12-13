/* CHAMP digest serialisation against the Julia listing of Section 6.
 *
 * Usage: reproduce_digest_byte_order DIGEST_BITS < lines
 * Each input line is "<nbits> <hex message>"; prints "<hex digest>" from the
 * submitted CryptHash() for each line.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int CryptHash(int digest_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest);

int main(int argc, char **argv)
{
    static unsigned char msg[4096], dig[128];
    char line[9000], hexs[8500];
    int dbits;
    if (argc != 2) return 2;
    dbits = atoi(argv[1]);
    while (fgets(line, sizeof line, stdin)) {
        unsigned long long nbits;
        size_t n = 0;
        hexs[0] = 0;
        if (sscanf(line, "%llu %8400s", &nbits, hexs) < 1) continue;
        memset(msg, 0, sizeof msg);
        for (const char *s = hexs; s[0] && s[1] && n < sizeof msg; s += 2) {
            unsigned v;
            if (sscanf(s, "%2x", &v) != 1) break;
            msg[n++] = (unsigned char)v;
        }
        memset(dig, 0, sizeof dig);
        if (CryptHash(dbits, msg, nbits, dig) != 0) return 1;
        for (int i = 0; i < dbits / 8; i++) printf("%02x", dig[i]);
        printf("\n");
    }
    return 0;
}
