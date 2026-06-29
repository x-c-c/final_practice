#pragma once
#include <vector>
#include <cstdint>
#include <functional>
#include "ProtocolPackets.h"
#include "ProtocolSerializer.h"

class PacketReader
{
public:
	using Callback = std::function<void(const std::vector<uint8_t>&)>;
	explicit PacketReader(Callback callback);
	void feed(const std::vector<uint8_t>& data);
	void reset();

private:
	Callback callback_;
	std::vector<uint8_t> buffer_;
	
	void tryExtract();
	int expectedSize(const std::vector<uint8_t>& data) const;
};
