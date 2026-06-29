#pragma once
#include "ServerConfig.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <stdexcept>
#include <cstring>
class Server
{
private:
	int serverSocketFileDescriptor_ = -1;
public:
	Server();
	~Server();
	void start(const ServerConfig& config);
	void stop();
	int acceptConnection();
};
