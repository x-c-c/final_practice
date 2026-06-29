#include "ServerCrypto.h"
#include "ALL.h"          // единственное место включения
#include <random>

namespace ServerCrypto
{
    std::string make_hash(const std::string& message)
    {
        return GOST::make_hash(message);
    }

    std::string make_private_key()
    {
        return GOST::make_private_key();
    }

    std::string make_public_key(const std::string& privateKeyHex)
    {
        return GOST::make_public_key(privateKeyHex);
    }

    std::string make_signature(const std::string& hashHex, const std::string& privateKeyHex)
    {
        return GOST::make_signature(hashHex, privateKeyHex);
    }

    bool verify_signature(const std::string& hashHex,
                          const std::string& signatureHex,
                          const std::string& publicKeyHex)
    {
        return GOST::verify_signature(hashHex, signatureHex, publicKeyHex);
    }

    std::vector<uint8_t> generate_nonce(size_t size)
    {
        std::vector<uint8_t> nonce(size);
        std::random_device randomDevice;
        std::mt19937 generator(randomDevice());
        std::uniform_int_distribution<uint8_t> distribution(0, 255);
        for (size_t index = 0; index < size; ++index)
        {
            nonce[index] = distribution(generator);
        }
        return nonce;
    }
}
