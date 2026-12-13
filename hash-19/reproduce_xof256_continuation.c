/* MoFang-256-XOF: print the 768-bit output for "abc" and for the empty
 * message as two hex lines. */
#include <stdio.h>
#include <string.h>

int CryptHash(int digest_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest);

int main(void)
{
    unsigned char out[96];
    const unsigned char *m[2] = { (const unsigned char *)"abc", (const unsigned char *)"" };
    const unsigned long long ml[2] = { 24, 0 };
    for (int k = 0; k < 2; k++) {
        memset(out, 0, sizeof out);
        if (CryptHash(768, m[k], ml[k], out) != 0) return 1;
        for (int i = 0; i < 96; i++) printf("%02x", out[i]);
        printf("\n");
    }
    return 0;
}
