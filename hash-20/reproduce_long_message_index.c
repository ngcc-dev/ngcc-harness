/*
 * Hash an all-zero message of N bytes through the linked CryptHash().
 * The message is an untouched read-only anonymous mapping, so reading it
 * costs no memory; the reference implementation's own padded copy does.
 * Usage: prog DIGEST_BITS N_BYTES
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

int CryptHash(int digest_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest);

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int bits = atoi(argv[1]);
    unsigned long long n = strtoull(argv[2], 0, 0);
    const unsigned char *m = mmap(0, n + 4096, PROT_READ,
                                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (m == MAP_FAILED) { perror("mmap"); return 2; }
    unsigned char d[256];
    memset(d, 0, sizeof d);
    int rc = CryptHash(bits, m, n * 8ULL, d);
    printf("rc=%d digest=", rc);
    for (int i = 0; i < bits / 8 && i < 256; i++) printf("%02x", d[i]);
    printf("\n");
    return rc != 0;
}
