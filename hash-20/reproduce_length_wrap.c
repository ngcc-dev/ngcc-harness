/*
 * Call CryptHash on a 4 KiB buffer, either with a declared length of 2^64 - 8
 * bits ("wrap") or on "abc" ("abc"). Usage: prog DIGEST_BITS wrap|abc.
 * The caller does not hold a 2^64-bit message; the point is where the
 * implementation writes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int CryptHash(int digest_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest);

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int bits = atoi(argv[1]);
    unsigned char *m = calloc(1, 4096), d[256];
    if (!m) return 2;
    int rc;
    if (strcmp(argv[2], "abc") == 0) {
        memcpy(m, "abc", 3);
        rc = CryptHash(bits, m, 24, d);
    } else {
        printf("declared msg_len_bits = 2^64 - 8\n");
        fflush(stdout);
        rc = CryptHash(bits, m, 0ULL - 8, d);
    }
    printf("rc=%d\n", rc);
    return 0;
}
