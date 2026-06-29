#include "ClientSession.h"
#include "HandshakeManager.h"
#include "ServerCrypto.h"
#include <iostream>
#include <unistd.h>
#include <sys/socket.h>

ClientSession::ClientSession(int socket, const std::string& serverPrivateKey, const std::string& serverPublicKey):
						 socket_(socket), serverPrivateKey_(serverPrivateKey),  serverPublicKey_(serverPublicKey)
{
	for (int index = 0; index < 8; ++index)
	{
		sessionKey_[index] = 0;
	}
	reader_ = std::make_unique<PacketReader>([this](const std::vector<uint8_t>& packet) { processPacket(packet); });
}

ClientSession::~ClientSession()
{
	if (socket_ >= 0)
	{
		close(socket_);
	}
}

bool ClientSession::sendExact(const std::vector<uint8_t>& data)
{
	ssize_t sent = send(socket_, data.data(), data.size(), MSG_NOSIGNAL);
	return (sent == static_cast<ssize_t>(data.size()));
}

void ClientSession::generateSessionKey(const std::vector<uint8_t>& clientNonce, const std::vector<uint8_t>& serverNonce)
{
	std::vector<uint8_t> keyMaterial = clientNonce;
	keyMaterial.insert(keyMaterial.end(), serverNonce.begin(), serverNonce.end());
	std::string hashHex = ServerCrypto::make_hash(std::string(keyMaterial.begin(), keyMaterial.end()));
	for (int wordIndex = 0; wordIndex < 8; ++wordIndex)
	{
		uint32_t word = 0;
		for (int byteIndex = 0; byteIndex < 4; ++byteIndex)
		{
			std::string byteString = hashHex.substr((wordIndex * 4 + byteIndex) * 2, 2);
			uint8_t byte = static_cast<uint8_t>(std::stoi(byteString, nullptr, 16));
			word |= static_cast<uint32_t>(byte) << (8 * byteIndex);
		}
		sessionKey_[wordIndex] = word;
	}
}

std::vector<uint8_t> ClientSession::encryptMessage(const std::vector<uint8_t>& plaintext)
{
	std::vector<uint8_t> padded = plaintext;
	padded.push_back(0x80);
	while (padded.size() % 8 != 0)
	{
		padded.push_back(0x00);
	}

	volatile uint32_t roundKeys[32];
	generate_round_keys(sessionKey_, roundKeys);

	std::vector<uint8_t> ciphertext;
	for (size_t blockStart = 0; blockStart < padded.size(); blockStart += 8)
	{
		uint64_t block = 0;
		for (size_t byteOffset = 0; byteOffset < 8; ++byteOffset)
		{
			block |= static_cast<uint64_t>(padded[blockStart + byteOffset]) << (8 * byteOffset);
		}
		uint32_t a1 = static_cast<uint32_t>(block >> 32);
		uint32_t a0 = static_cast<uint32_t>(block & 0xFFFFFFFFULL);
		encrypt_block(a1, a0, roundKeys);
		uint64_t encrypted = (static_cast<uint64_t>(a0) << 32) | a1;
		for (size_t byteOffset = 0; byteOffset < 8; ++byteOffset)
		{
			ciphertext.push_back(static_cast<uint8_t>((encrypted >> (8 * byteOffset)) & 0xFF));
		}
	}
	return ciphertext;
}

std::vector<uint8_t> ClientSession::decryptMessage(const std::vector<uint8_t>& ciphertext)
{
	if (ciphertext.size() % 8 != 0)
	{
		std::cerr << "Ciphertext size not multiple of 8" << std::endl;
		stopRequested_ = true;
		return {};
	}

	volatile uint32_t roundKeys[32];
	generate_round_keys(sessionKey_, roundKeys);

	std::vector<uint8_t> plaintext;
	for (size_t blockStart = 0; blockStart < ciphertext.size(); blockStart += 8)
	{
		uint64_t block = 0;
		for (size_t byteOffset = 0; byteOffset < 8; ++byteOffset)
		{
			block |= static_cast<uint64_t>(ciphertext[blockStart + byteOffset]) << (8 * byteOffset);
		}
		uint32_t a1 = static_cast<uint32_t>(block >> 32);
		uint32_t a0 = static_cast<uint32_t>(block & 0xFFFFFFFFULL);
		decrypt_block(a1, a0, roundKeys);
		uint64_t decrypted = (static_cast<uint64_t>(a0) << 32) | a1;
		for (size_t byteOffset = 0; byteOffset < 8; ++byteOffset)
		{
			plaintext.push_back(static_cast<uint8_t>((decrypted >> (8 * byteOffset)) & 0xFF));
		}
	}

	if (plaintext.empty())
	{
		return plaintext;
	}
	int paddingIndex = static_cast<int>(plaintext.size()) - 1;
	while (paddingIndex >= 0 && plaintext[paddingIndex] == 0x00)
	{
		--paddingIndex;
	}
	if (paddingIndex >= 0 && plaintext[paddingIndex] == 0x80)
	{
		plaintext.resize(paddingIndex);
	}
	else
	{
		std::cerr << "Error: padding byte 0x80 not found" << std::endl;
		stopRequested_ = true;
		return {};
	}
	return plaintext;
}

void ClientSession::processPacket(const std::vector<uint8_t>& packet)
{
	if (!handshakeDone_)
	{
		return;
	}
	try
	{
		Protocol::PacketType type = Protocol::Serializer::peekType(packet);

		if (type == Protocol::PacketType::Disconnect)
		{
			std::cout << "Client requested disconnect" << std::endl;
			stopRequested_ = true;
			return;
		}
		else if (type == Protocol::PacketType::Plaintext)
		{
			Protocol::PlaintextPacket plaintextPacket;
			Protocol::Serializer::deserialize(packet, plaintextPacket);
			std::vector<uint8_t> ciphertext = encryptMessage(plaintextPacket.payload);
			Protocol::CiphertextPacket responsePacket;
			responsePacket.payload = std::move(ciphertext);
			sendExact(Protocol::Serializer::serialize(responsePacket));
		}
		else if (type == Protocol::PacketType::Ciphertext)
		{
			Protocol::CiphertextPacket ciphertextPacket;
			Protocol::Serializer::deserialize(packet, ciphertextPacket);
			std::vector<uint8_t> plaintext = decryptMessage(ciphertextPacket.payload);
			if (stopRequested_)
			{
				return;
			}
			Protocol::PlaintextPacket responsePacket;
			responsePacket.payload = std::move(plaintext);
			sendExact(Protocol::Serializer::serialize(responsePacket));
		}
		else
		{
			std::cerr << "Unexpected packet type: " << static_cast<int>(type) << std::endl;
			stopRequested_ = true;
		}
	}
	catch (const std::exception& exception)
	{
		std::cerr << "Packet processing error: " << exception.what() << std::endl;
		stopRequested_ = true;
	}
}

void ClientSession::run()
{
	HandshakeManager handshakeManager(socket_, serverPrivateKey_, serverPublicKey_);
	if (!handshakeManager.perform())
	{
		std::cerr << "Handshake failed, closing connection" << std::endl;
		return;
	}
	handshakeDone_ = true;
	std::cout << "Handshake successful. Client public key: " << handshakeManager.getClientPublicKey() << std::endl;

	generateSessionKey(handshakeManager.getClientNonce(), handshakeManager.getServerNonce());
	std::cout << "Session key generated from nonces" << std::endl;

	while (!stopRequested_)
	{
		std::vector<uint8_t> chunk(4096);
		ssize_t received = recv(socket_, chunk.data(), chunk.size(), 0);
		if (received <= 0)
		{
			if (received == 0)
			{
				std::cout << "Client disconnected" << std::endl;
			}
			else
			{
				perror("recv");
			}
			break;
		}
		chunk.resize(received);
		reader_->feed(chunk);
	}
}
