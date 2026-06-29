// main.cpp
#include "ServerConfig.h"
#include "Server.h"
#include "ClientSession.h"
#include <iostream>
#include <cstdlib>
#include <signal.h>

const std::string SERVER_PRIVATE_KEY = "6760c529aaf25c1202d06d6c48080d06a3f90be1c2eb656e63aee80c787f7d8f";
const std::string SERVER_PUBLIC_KEY = "3ae19c089fbfdf4ec733a13274aabad4ef0331777e762d0798ac2f21bf5e1b32e62b4d12eb5cadd4f3224b2c0d71f477ecf462b676dcbb421c45cea3b12f549e";

int main(int argc, char* argv[])
{
	signal(SIGPIPE, SIG_IGN);

	ServerConfig config;
	if (argc >= 2)
	{
		int port = std::atoi(argv[1]);
		if (port > 0 && port <= 65535)
		{
			config.setPort(port);
		}
	}

	Server server;
	try
	{
		server.start(config);
	}
	catch (const std::exception& exception)
	{
		std::cerr << "Server start failed: " << exception.what() << std::endl;
		return 1;
	}
	std::cout << "Server started on port " << config.getPort() << std::endl;

	while (true)
	{
		int clientFileDescriptor = server.acceptConnection();
		if (clientFileDescriptor < 0)
		{
			std::cerr << "Accept failed" << std::endl;
			continue;
		}
		std::cout << "New client connected, fd=" << clientFileDescriptor << std::endl;

		ClientSession session(clientFileDescriptor, SERVER_PRIVATE_KEY, SERVER_PUBLIC_KEY);
		session.run();
		std::cout << "Client session finished" << std::endl;
	}

	return 0;
}
