#include "PacketReader.h"

PacketReader::PacketReader(Callback callback): callback_(std::move(callback)){}

void PacketReader::feed(const std::vector<uint8_t>& data)
{
	buffer_.insert(buffer_.end(), data.begin(), data.end());
	tryExtract();
}

void PacketReader::reset()
{
	buffer_.clear();
}

void PacketReader::tryExtract()
{
	while (true)
	{
		int needed = expectedSize(buffer_);
		// needed < 0 - expectedSize вернула -1. Это значит, что в буфере лежит недостаточно байт даже для определения размера пакета
		// static_cast<size_t>(needed) > buffer_.size() - размер буфера меньше, чем требуется для полного пакета.
		// Например, заголовок уже прочитан и expectedSize вернула 103, но в буфере пока только 50 байт. Извлекать рано, выходим и ждём. 
		if (needed < 0 || static_cast<size_t>(needed) > buffer_.size())
		{
			break;
		}
		std::vector<uint8_t> packet(buffer_.begin(), buffer_.begin() + needed);
		buffer_.erase(buffer_.begin(), buffer_.begin() + needed);
		callback_(packet);
	}
}

int PacketReader::expectedSize(const std::vector<uint8_t>& data) const
{
	if (data.empty())
	{
		return -1;
	}
	uint8_t type = data[0];
	switch (static_cast<Protocol::PacketType>(type))
	{
		case Protocol::PacketType::PublicKey:
			return 1 + 64;
			
		case Protocol::PacketType::Nonce:
			return 1 + 64;
		
		case Protocol::PacketType::Signature:
			return 1 + 64;
		
		case Protocol::PacketType::Ciphertext:
		case Protocol::PacketType::Plaintext:
		{
			if (data.size() < 1 + 2)	// 1 байт - тип пакета, 2 байта - длина payload
			{
				return -1;
			}
			uint16_t length = (static_cast<uint16_t>(data[1]) << 8) | data[2];
			const size_t MAX_PAYLOAD = 65535;	// 64 kB
			if (length > MAX_PAYLOAD)
			{
				return -1;
			}
			return 1 + 2 + length;
		}
		case Protocol::PacketType::Disconnect:
			return 1;
		default:
			return -1;
	}
}
