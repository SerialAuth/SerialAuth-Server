// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Service.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <signal.h>
#include <sys/epoll.h>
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

        sigset_t stopSignals{};
        sigemptyset(&stopSignals);

        sigaddset(&stopSignals, SIGINT);
        sigaddset(&stopSignals, SIGTERM);
        pthread_sigmask(SIG_BLOCK, &stopSignals, nullptr);

        const System::Descriptor listener(SystemdSocket);
        const System::Descriptor shutdown(signalfd(-1, &stopSignals, SFD_CLOEXEC));

        const unsigned workerCount = std::max(1U, std::thread::hardware_concurrency());

        std::vector<System::Descriptor> polls;
        std::vector<std::unique_ptr<Handler>> handlers;

        while (polls.size() < workerCount)
        {
            const int descriptor = epoll_create1(EPOLL_CLOEXEC);

            if (descriptor < 0)
            {
                const std::string reason = std::generic_category().message(errno);
                Logging::Log::Write(Logging::Level::Error, "failed to start worker thread: " + reason);
                return EXIT_FAILURE;
            }

            polls.emplace_back(descriptor);
        }

        for (const System::Descriptor& poll : polls)
        {
            std::unique_ptr<Handler> handler = createHandler(poll);

            if (handler == nullptr)
            {
                return EXIT_FAILURE;
            }

            handlers.push_back(std::move(handler));
        }

        Logging::Log::Write(Logging::Level::Info, "server started");
        Server::Run(listener, shutdown, polls, handlers);
        Logging::Log::Write(Logging::Level::Info, "server stopped");

        return EXIT_SUCCESS;
    }
}