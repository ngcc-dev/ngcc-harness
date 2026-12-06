/*
 * Declare a message of 2^64 - K bits on a 4 KiB buffer and call CryptHash.
 * Usage: prog DIGEST_BITS K. The caller does not hold such a message; any
 * read past 4 KiB is the declared-length over-read that every implementation
 * would make. The point is where the implementation writes.
 */
#include <stdio.h>
#include <stdlib.h>

int CryptHash(int digest_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest);

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int bits = atoi(argv[1]);
    unsigned long long k = strtoull(argv[2], 0, 0);
    unsigned char *m = calloc(1, 4096), d[256];
    if (!m) return 2;
    printf("declared msg_len_bits = 2^64 - %llu\n", k);
    fflush(stdout);
    int rc = CryptHash(bits, m, 0ULL - k, d);
    printf("rc=%d\n", rc);
    return 0;
}
