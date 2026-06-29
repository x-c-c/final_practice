#include "Server.h"
Server::Server(){}
Server::~Server()
{
	stop();
}

void Server::start(const ServerConfig& config)
{
	if (serverSocketFileDescriptor_ >= 0)
	{
		stop();
	}

	serverSocketFileDescriptor_ = socket(config.getDomain(), config.getType(), config.getProtocol());
	
	if (serverSocketFileDescriptor_ < 0)
	{
		throw std::runtime_error(std::string("[ERROR] socket(): ") + strerror(errno));
	}
	
	int opt = 1;
	if (setsockopt(serverSocketFileDescriptor_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0)	// cause dying port every time after stop()
	{
		throw std::runtime_error(std::string("[ERROR] setsockopt: ") + strerror(errno));
	}

	sockaddr_in serverAddr;
	serverAddr.sin_family		= config.getDomain();
	serverAddr.sin_addr.s_addr	= config.getAddr();
	serverAddr.sin_port			= htons(config.getPort());
	
	sockaddr* addrPtr	= reinterpret_cast<sockaddr*>(&serverAddr);
	socklen_t addrLen	= sizeof(serverAddr);
	int bindResult		= bind(serverSocketFileDescriptor_, addrPtr, addrLen);
	if (bindResult < 0)
	{
		throw std::runtime_error(std::string("[ERROR] bind: ") + strerror(errno));
	}
	
	int listenResult	= listen(serverSocketFileDescriptor_, SOMAXCONN);	// SOMAXCONN - system's constant
	if (listenResult < 0)
	{
		throw std::runtime_error(std::string("[ERROR] listen: ") + strerror(errno));
	}	
}

void Server::stop()
{
	if (serverSocketFileDescriptor_ >= 0)
	{
		close(serverSocketFileDescriptor_);
		serverSocketFileDescriptor_ = -1;
	}
}

int Server::acceptConnection()
{
	if (serverSocketFileDescriptor_ < 0)
	{
		throw std::runtime_error("[ERROR] acceptConnection() called but listening socket is invalid");
	}
	
	sockaddr_in clientAddr{};
	sockaddr* addrPtr	= reinterpret_cast<sockaddr*>(&clientAddr);
	socklen_t addrLen	= sizeof(clientAddr);
	int clientSocketFileDescriptor = accept(serverSocketFileDescriptor_, addrPtr, &addrLen);
	if (clientSocketFileDescriptor < 0)
	{
		throw std::runtime_error(std::string("[ERROR] accept: ") + strerror(errno));
	}
	return clientSocketFileDescriptor;
}
