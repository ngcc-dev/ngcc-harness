/*
 * hash-24: declared message lengths near 2^64 bits.  Usage:
 *   prog BITS top    L in [2^64 - m, 2^64 - 1]: the message is m/8 readable
 *                    bytes directly before an inaccessible page, so any read
 *                    past the first block faults.  Prints rc and digest for
 *                    three lengths in the range, for the same lengths with the
 *                    first or the last byte flipped, for the honest m-bit
 *                    message, and for L = 2^64 - 2m - 1 (below both ranges).
 *   prog BITS zero   L = 2^64 - 2m: the padded length wraps to 0.
 * m = 1024 bits for QSH-512 and 2048 bits for QSH-768 and QSH-1024.  The
 * caller does not hold a 2^64-bit message; the point is what the code does.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int CryptHash(int digest_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest);

static void show(const char *tag, unsigned long long L, int rc, const unsigned char *d, int n)
{
    printf("%s L=2^64-%llu rc=%d digest=", tag, 0ULL - L, rc);
    for (int i = 0; i < n; i++) printf("%02x", d[i]);
    printf("\n");
}

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int bits = atoi(argv[1]), nb = bits / 8, rc;
    unsigned long long m = bits == 512 ? 1024 : 2048, mb = m / 8;
    unsigned char d[128];
    long pg = sysconf(_SC_PAGESIZE);
    unsigned char *p = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || mprotect(p + pg, pg, PROT_NONE)) return 2;
    unsigned char *msg = p + pg - mb;
    for (unsigned i = 0; i < mb; i++) msg[i] = (unsigned char)(0x5a ^ i);
    if (strcmp(argv[2], "zero") == 0) {
        unsigned long long L = 0ULL - 2 * m;
        printf("zero L=2^64-%llu: calling CryptHash\n", 2 * m);
        fflush(stdout);
        rc = CryptHash(bits, msg, L, d);
        show("zero", L, rc, d, 8);
        return 0;
    }
    unsigned long long Ls[3] = { 0ULL - m, 0ULL - m / 2 - 3, 0ULL - 1 };
    for (int k = 0; k < 3; k++) {
        memset(d, 0, sizeof d);
        rc = CryptHash(bits, msg, Ls[k], d);
        show("top", Ls[k], rc, d, nb);
    }
    msg[0] ^= 1;
    rc = CryptHash(bits, msg, Ls[2], d);
    show("flipfirst", Ls[2], rc, d, nb);
    msg[0] ^= 1;
    msg[mb - 1] ^= 1;
    rc = CryptHash(bits, msg, Ls[2], d);
    show("fliplast", Ls[2], rc, d, nb);
    msg[mb - 1] ^= 1;
    rc = CryptHash(bits, msg, m, d);
    printf("honest L=%llu rc=%d digest=", m, rc);
    for (int i = 0; i < nb; i++) printf("%02x", d[i]);
    printf("\n");
    rc = CryptHash(bits, msg, 0ULL - 2 * m - 1, d);
    printf("below L=2^64-%llu rc=%d\n", 2 * m + 1, rc);
    return 0;
}
