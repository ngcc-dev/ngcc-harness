// sign-12 witness driver: Galas optimized implementation, unmodified C++ API.
//   drv <Galas-NNN[S|F]> sign [sigfile]  : derive a key, sign, verify, verify a tampered copy;
//                                          optionally write the signature to sigfile
//   drv <Galas-NNN[S|F]> verify sigfile  : derive the same key, verify the stored signature only
// Prints one result line; exit 0 on the expected accept/reject pattern.
#include "faest.hpp"
#include "faest_keys.hpp"
#include "parameters.hpp"

#include <array>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace faest;

template <typename P>
static int run(const char* name, const char* mode, const char* file)
{
    constexpr size_t SK = FAEST_SECRET_KEY_BYTES<P>, PK = FAEST_PUBLIC_KEY_BYTES<P>,
                     SIG = FAEST_SIGNATURE_BYTES<P>;
    std::array<uint8_t, SK> sk;
    std::array<uint8_t, PK> pk;
    secret_key<P> sku;
    bool ok = false;
    for (unsigned t = 0; t < 1000 && !ok; ++t) {  // fixed key: first valid one in a byte pattern
        for (size_t i = 0; i < SK; ++i) sk[i] = (uint8_t)(0x5a ^ (i * 29) ^ (t * 131) ^ (t >> 8));
        ok = faest_unpack_sk_and_get_pubkey<P>(pk.data(), sk.data(), &sku);
    }
    if (!ok) { printf("%s: no valid key\n", name); return 3; }
    std::vector<uint8_t> sig(SIG);
    const uint8_t msg[] = "sign-12 stack frame witness";
    const size_t ml = sizeof msg - 1;
    printf("%s: key ok, %s\n", name, mode);
    fflush(stdout);
    if (!strcmp(mode, "sign")) {
        if (!faest_sign<P>(sig.data(), msg, ml, sk.data(), nullptr, 0)) { printf("%s: sign failed\n", name); return 4; }
        bool v = faest_verify<P>(sig.data(), msg, ml, pk.data());
        if (file) { FILE* f = fopen(file, "wb"); if (!f) return 6; fwrite(sig.data(), 1, SIG, f); fclose(f); }
        sig[SIG / 2] ^= 1;
        bool t = faest_verify<P>(sig.data(), msg, ml, pk.data());
        printf("%s: sign ok, verify=%s, tampered=%s\n", name, v ? "accept" : "reject", t ? "accept" : "reject");
        return (v && !t) ? 0 : 5;
    }
    FILE* f = file ? fopen(file, "rb") : nullptr;
    if (!f || fread(sig.data(), 1, SIG, f) != SIG) { printf("%s: no signature file\n", name); return 6; }
    fclose(f);
    bool v = faest_verify<P>(sig.data(), msg, ml, pk.data());
    printf("%s: verify=%s\n", name, v ? "accept" : "reject");
    return v ? 0 : 5;
}

int main(int argc, char** argv)
{
    if (argc < 3) return 2;
    const char* n = argv[1];
    const char* f = argc > 3 ? argv[3] : nullptr;
    if (!strcmp(n, "Galas-256F")) return run<galas::galas_ngcc_256f>(n, argv[2], f);
    if (!strcmp(n, "Galas-384F")) return run<galas::galas_ngcc_384f>(n, argv[2], f);
    if (!strcmp(n, "Galas-512F")) return run<galas::galas_ngcc_512f>(n, argv[2], f);
    if (!strcmp(n, "Galas-512S")) return run<galas::galas_ngcc_512s>(n, argv[2], f);
    return 2;
}
