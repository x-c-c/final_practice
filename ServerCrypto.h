#pragma once
#include <string>
#include <vector>
#include <cstdint>

namespace ServerCrypto
{
    std::string make_hash(const std::string& message);
    std::string make_private_key();
    std::string make_public_key(const std::string& privateKeyHex);
    std::string make_signature(const std::string& hashHex, const std::string& privateKeyHex);
    bool verify_signature(const std::string& hashHex,
                          const std::string& signatureHex,
                          const std::string& publicKeyHex);
    std::vector<uint8_t> generate_nonce(size_t size = 64);
}
