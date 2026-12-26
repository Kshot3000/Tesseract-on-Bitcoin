// How long the node's SHRINCS check takes, beside libsecp256k1's Schnorr check.
// Built and run by fork/bench.py. Prints one JSON object, times in microseconds.
#include <crypto/sha256.h>
#include <crypto/shrincs.h>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#include <algorithm>
#include <chrono>
#include <iostream>
#include <string>
#include <vector>

using Bytes = std::vector<unsigned char>;

static Bytes Hex(const std::string& s)
{
    Bytes out;
    for (size_t i{0}; i + 1 < s.size(); i += 2) out.push_back(std::stoi(s.substr(i, 2), nullptr, 16));
    return out;
}

//! The median of 31 rounds.
template <typename F>
static double Time(size_t loops, F check)
{
    std::vector<double> rounds;
    for (int r{0}; r < 31; ++r) {
        const auto start{std::chrono::steady_clock::now()};
        for (size_t i{0}; i < loops; ++i) {
            if (!check()) std::abort();
        }
        rounds.push_back(std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - start).count() / loops);
    }
    std::nth_element(rounds.begin(), rounds.begin() + 15, rounds.end());
    return rounds[15];
}

int main()
{
    std::cout << "{\"sha256\": \"" << SHA256AutoDetect() << "\"";
    std::string name, key, message, signature;
    while (std::cin >> name >> key >> message >> signature) {
        const Bytes k{Hex(key)}, m{Hex(message)}, s{Hex(signature)};
        std::cout << ", \"" << name << "\": " << Time(300, [&] { return shrincs::Verify(k, m, s); });
    }
    auto* ctx{secp256k1_context_create(SECP256K1_CONTEXT_NONE)};
    unsigned char secret[32]{1}, msg[32]{2}, sig[64];
    secp256k1_keypair pair;
    secp256k1_xonly_pubkey pub;
    unsigned char raw[32];
    if (!secp256k1_keypair_create(ctx, &pair, secret) || !secp256k1_keypair_xonly_pub(ctx, &pub, nullptr, &pair) ||
        !secp256k1_schnorrsig_sign32(ctx, sig, msg, &pair, nullptr) || !secp256k1_xonly_pubkey_serialize(ctx, raw, &pub)) return 1;
    std::cout << ", \"schnorr\": " << Time(300, [&] {
        secp256k1_xonly_pubkey p; // a node parses the key for every check
        return secp256k1_xonly_pubkey_parse(ctx, &p, raw) && secp256k1_schnorrsig_verify(ctx, sig, msg, 32, &p);
    }) << "}\n";
}
