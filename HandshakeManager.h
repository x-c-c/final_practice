#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include "PacketReader.h"

class HandshakeManager
{
public:
	HandshakeManager(int socket, const std::string& serverPrivateKey, const std::string& serverPublicKey);

	bool perform();

	std::string getClientPublicKey() const { return clientPublicKeyHex_; }
	std::vector<uint8_t> getClientNonce() const { return clientNonce_; }
	std::vector<uint8_t> getServerNonce() const { return serverNonce_; }

private:
	int socket_;
	std::string serverPrivateKey_;
	std::string serverPublicKey_;
	std::string clientPublicKeyHex_;

	std::vector<uint8_t> clientNonce_;
	std::vector<uint8_t> serverNonce_;

	enum class State
	{
		ExpectClientKey,
		ExpectClientNonce,
		ExpectClientSignature
	};
	State state_ = State::ExpectClientKey;
	bool handshakeDone_ = false;

	bool sendExact(const std::vector<uint8_t>& data);
	void onPacket(const std::vector<uint8_t>& packet);

	bool sendPublicKey();
	bool sendSignature(const std::vector<uint8_t>& nonce);
	bool sendNonce();
	bool verifyClientSignature(const std::vector<uint8_t>& signature);
};
