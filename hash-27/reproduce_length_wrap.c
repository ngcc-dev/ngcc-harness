/*
 * hash-27: call CryptHash on a 4 KiB zero buffer, either with a declared
 * length LEN near 2^64 bits ("wrap LEN") or with an honest length ("ok LEN").
 * Usage: prog DIGEST_BITS wrap|ok LEN.  The caller does not hold a 2^64-bit
 * message; the point is where the implementation writes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int CryptHash(int digest_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest);

int main(int argc, char **argv)
{
    if (argc != 4) return 2;
    int bits = atoi(argv[1]);
    unsigned long long len = strtoull(argv[3], NULL, 0);
    unsigned char *m = calloc(1, 4096), d[128];
    if (!m) return 2;
    memset(d, 0, sizeof d);
    if (strcmp(argv[2], "ok") == 0 && len > 4096ull * 8) return 2;
    printf("declared msg_len_bits = %llu\n", len);
    fflush(stdout);
    int rc = CryptHash(bits, m, len, d);
    printf("rc=%d\n", rc);
    printf("digest=");
    for (int i = 0; i < 8; i++) printf("%02x", d[i]);
    printf("\n");
    return 0;
}
