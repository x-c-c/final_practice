#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <atomic>
#include <memory>
#include "PacketReader.h"
#include "magma_core.h"

class ClientSession
{
public:
	ClientSession(int socket, const std::string& serverPrivateKey, const std::string& serverPublicKey);
	~ClientSession();

	void run();

private:
	int socket_;
	std::string serverPrivateKey_;
	std::string serverPublicKey_;

	bool handshakeDone_ = false;
	std::atomic<bool> stopRequested_{false};

	uint32_t sessionKey_[8];
	std::unique_ptr<PacketReader> reader_;

	void processPacket(const std::vector<uint8_t>& packet);
	std::vector<uint8_t> encryptMessage(const std::vector<uint8_t>& plaintext);
	std::vector<uint8_t> decryptMessage(const std::vector<uint8_t>& ciphertext);
	bool sendExact(const std::vector<uint8_t>& data);

	void generateSessionKey(const std::vector<uint8_t>& clientNonce, const std::vector<uint8_t>& serverNonce);
};
