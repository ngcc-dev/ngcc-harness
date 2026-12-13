/*
 * hash-17: call CryptHash on a 4 KiB zero buffer with a declared length LEN
 * ("wrap LEN", for lengths near 2^64 bits) or hash "abc" ("abc").
 * Usage: prog DIGEST_BITS wrap LEN | prog DIGEST_BITS abc.  The caller does
 * not hold a 2^64-bit message; the point is where the implementation writes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int CryptHash(int digest_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest);

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    int bits = atoi(argv[1]), rc;
    unsigned char *m = calloc(1, 4096), d[128];
    if (!m) return 2;
    memset(d, 0, sizeof d);
    if (strcmp(argv[2], "abc") == 0) {
        memcpy(m, "abc", 3);
        rc = CryptHash(bits, m, 24, d);
    } else {
        if (argc != 4) return 2;
        unsigned long long len = strtoull(argv[3], NULL, 0);
        printf("declared msg_len_bits = 2^64 - %llu\n", 0ULL - len);
        fflush(stdout);
        rc = CryptHash(bits, m, len, d);
    }
    printf("rc=%d\ndigest=", rc);
    for (int i = 0; i < 8; i++) printf("%02x", d[i]);
    printf("\n");
    return 0;
}
