#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <sstream> 
#include <iomanip>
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
    
    inline std::string bytes_to_hex(const std::vector<uint8_t>& bytes)
    {
			std::ostringstream oss;
			oss << std::hex << std::setfill('0');
			for (uint8_t b : bytes)
			{
				oss << std::setw(2) << static_cast<int>(b);
			}
		return oss.str();
	}
}
