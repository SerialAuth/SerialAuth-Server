// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Service.hpp"

#include <algorithm>
#include <cstdlib>
#include <memory>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <signal.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.HTTP/Server.hpp"
#include "SerialAuth.Logging/Level.hpp"
#include "SerialAuth.Logging/Log.hpp"
#include "SerialAuth.System/Descriptor.hpp"

namespace SerialAuth::HTTP
{
    namespace
    {
        constexpr int SystemdSocket = 3;
    }

    int Service::Run(Factory createHandler)
    {
        const char* const targetPID = std::getenv("LISTEN_PID");
        const bool isTarget = targetPID != nullptr && std::strtol(targetPID, nullptr, 10) == getpid();

        int isListening = 0;
        socklen_t size = sizeof(isListening);
        getsockopt(SystemdSocket, SOL_SOCKET, SO_ACCEPTCONN, &isListening, &size);

        if (!isTarget || isListening == 0 || fcntl(SystemdSocket, F_SETFL, O_NONBLOCK) != 0)
        {
            Logging::Log::Write(Logging::Level::Error, "no listening socket provided");
            return EXIT_FAILURE;
        }

        const unsigned workerCount = std::max(1U, std::thread::hardware_concurrency());
        std::vector<std::unique_ptr<Handler>> handlers;

        while (handlers.size() < workerCount)
        {
            std::unique_ptr<Handler> handler = createHandler();

            if (handler == nullptr)
            {
                return EXIT_FAILURE;
            }

            handlers.push_back(std::move(handler));
        }

        sigset_t stopSignals{};
        sigemptyset(&stopSignals);

        sigaddset(&stopSignals, SIGINT);
        sigaddset(&stopSignals, SIGTERM);
        pthread_sigmask(SIG_BLOCK, &stopSignals, nullptr);

        const System::Descriptor listener(SystemdSocket);
        const System::Descriptor shutdown(signalfd(-1, &stopSignals, SFD_CLOEXEC));

        Logging::Log::Write(Logging::Level::Info, "server started");
        Server::Run(listener, shutdown, handlers);
        Logging::Log::Write(Logging::Level::Info, "server stopped");

        return EXIT_SUCCESS;
    }
}