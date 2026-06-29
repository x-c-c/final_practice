#include "HandshakeManager.h"
#include "ServerCrypto.h"
#include <iostream>
#include <cstdio>
#include <unistd.h>
#include <sys/socket.h>

HandshakeManager::HandshakeManager(int socket, const std::string& serverPrivateKey, const std::string& serverPublicKey):
                               socket_(socket), serverPrivateKey_(serverPrivateKey),  serverPublicKey_(serverPublicKey){}

bool HandshakeManager::sendExact(const std::vector<uint8_t>& data)
{
    ssize_t sent = send(socket_, data.data(), data.size(), MSG_NOSIGNAL);
    return (sent == static_cast<ssize_t>(data.size()));
}

void HandshakeManager::onPacket(const std::vector<uint8_t>& packet)
{
    if (handshakeDone_)
    {
        return;
    }
    try
    {
        Protocol::PacketType type = Protocol::Serializer::peekType(packet);
        switch (state_)
        {
            case State::ExpectClientKey:
            {
                if (type != Protocol::PacketType::PublicKey)
                {
                    std::cerr << "Handshake: expected PublicKey" << std::endl;
                    return;
                }
                Protocol::PublicKeyPacket publicKeyPacket;
                Protocol::Serializer::deserialize(packet, publicKeyPacket);
                clientPublicKeyHex_.clear();
                for (uint8_t byte : publicKeyPacket.key)
                {
                    char hex[3];
                    snprintf(hex, sizeof(hex), "%02x", byte);
                    clientPublicKeyHex_ += hex;
                }
                if (!sendPublicKey())
                {
                    std::cerr << "Handshake: failed to send server public key" << std::endl;
                    return;
                }
                state_ = State::ExpectClientNonce;
                break;
            }
            case State::ExpectClientNonce:
            {
                if (type != Protocol::PacketType::Nonce)
                {
                    std::cerr << "Handshake: expected Nonce" << std::endl;
                    return;
                }
                Protocol::NoncePacket noncePacket;
                Protocol::Serializer::deserialize(packet, noncePacket);
                clientNonce_ = noncePacket.nonce;
                if (!sendSignature(clientNonce_))
                {
                    std::cerr << "Handshake: failed to send server signature" << std::endl;
                    return;
                }
                if (!sendNonce())
                {
                    std::cerr << "Handshake: failed to send server nonce" << std::endl;
                    return;
                }
                state_ = State::ExpectClientSignature;
                break;
            }
            case State::ExpectClientSignature:
            {
                if (type != Protocol::PacketType::Signature)
                {
                    std::cerr << "Handshake: expected Signature" << std::endl;
                    return;
                }
                Protocol::SignaturePacket signaturePacket;
                Protocol::Serializer::deserialize(packet, signaturePacket);
                if (!verifyClientSignature(signaturePacket.signature))
                {
                    std::cerr << "Handshake: client signature verification failed" << std::endl;
                    return;
                }
                handshakeDone_ = true;
                break;
            }
        }
    }
    catch (const std::exception& exception)
    {
        std::cerr << "Handshake exception: " << exception.what() << std::endl;
    }
}

bool HandshakeManager::sendPublicKey()
{
    std::vector<uint8_t> keyBytes;
    for (size_t index = 0; index < serverPublicKey_.size(); index += 2)
    {
        std::string byteString = serverPublicKey_.substr(index, 2);
        uint8_t byte = static_cast<uint8_t>(std::stoi(byteString, nullptr, 16));
        keyBytes.push_back(byte);
    }
    Protocol::PublicKeyPacket publicKeyPacket;
    publicKeyPacket.key = keyBytes;
    return sendExact(Protocol::Serializer::serialize(publicKeyPacket));
}

bool HandshakeManager::sendSignature(const std::vector<uint8_t>& nonce)
{
    std::string nonceHex = ServerCrypto::bytes_to_hex(nonce);
    std::string hash = ServerCrypto::make_hash(nonceHex);
    std::string signatureHex = ServerCrypto::make_signature(hash, serverPrivateKey_);
    if (signatureHex.size() != 128)
    {
        std::cerr << "Handshake: invalid signature length from crypto" << std::endl;
        return false;
    }
    std::vector<uint8_t> signatureBytes;
    for (size_t index = 0; index < 128; index += 2)
    {
        uint8_t byte = static_cast<uint8_t>(std::stoi(signatureHex.substr(index, 2), nullptr, 16));
        signatureBytes.push_back(byte);
    }
    Protocol::SignaturePacket signaturePacket;
    signaturePacket.signature = signatureBytes;
    return sendExact(Protocol::Serializer::serialize(signaturePacket));
}

bool HandshakeManager::sendNonce()
{
    serverNonce_ = ServerCrypto::generate_nonce(64);
    Protocol::NoncePacket noncePacket;
    noncePacket.nonce = serverNonce_;
    return sendExact(Protocol::Serializer::serialize(noncePacket));
}

bool HandshakeManager::verifyClientSignature(const std::vector<uint8_t>& signature)
{
    std::string signatureHex;
    for (uint8_t byte : signature)
    {
        char hex[3];
        snprintf(hex, sizeof(hex), "%02x", byte);
        signatureHex += hex;
    }
    std::string nonceHex = ServerCrypto::bytes_to_hex(serverNonce_);
    std::string hash = ServerCrypto::make_hash(nonceHex);
    return ServerCrypto::verify_signature(hash, signatureHex, clientPublicKeyHex_);
}

bool HandshakeManager::perform()
{
    PacketReader reader([this](const std::vector<uint8_t>& packet){ onPacket(packet); });

    while (!handshakeDone_)
    {
        std::vector<uint8_t> chunk(4096);
        ssize_t received = recv(socket_, chunk.data(), chunk.size(), 0);
        if (received <= 0)
        {
            if (received == 0)
            {
                std::cerr << "Handshake: connection closed" << std::endl;
            }
            else
            {
                perror("recv");
            }
            return false;
        }
        chunk.resize(received);
        reader.feed(chunk);
    }
    return true;
}
