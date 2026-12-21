/*
 * hash-19-9: MoFang XOF output request near INT_MAX bits.  Usage: prog OUTBITS.
 * Fills a (OUTBITS + 7) / 8-byte output buffer with 0xA5, hashes "abc" with
 * CryptHash(OUTBITS, ...), and prints the return code and how many output
 * bytes the call changed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int CryptHash(int digest_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest);

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    long long ob = strtoll(argv[1], NULL, 0);
    if (ob <= 0 || ob > 0x7fffffffLL) return 2;
    size_t nb = (size_t)((ob + 7) / 8), changed = 0;
    unsigned char *d = malloc(nb);
    if (!d) return 2;
    memset(d, 0xA5, nb);
    int rc = CryptHash((int)ob, (const unsigned char *)"abc", 24, d);
    for (size_t i = 0; i < nb; i++) changed += (d[i] != 0xA5);
    printf("out_bits=%lld rc=%d bytes=%zu changed=%zu first8=", ob, rc, nb, changed);
    for (int i = 0; i < 8 && (size_t)i < nb; i++) printf("%02x", d[i]);
    printf(" last4=");
    for (size_t i = (nb > 4 ? nb - 4 : 0); i < nb; i++) printf("%02x", d[i]);
    printf("\n");
    free(d);
    return 0;
}
