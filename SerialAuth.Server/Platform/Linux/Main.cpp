// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include <algorithm>
#include <cstdlib>
#include <memory>
#include <optional>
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
#include "SerialAuth.Server/Credentials.hpp"
#include "SerialAuth.Server/Endpoints.hpp"
#include "SerialAuth.System/Descriptor.hpp"

namespace
{
    constexpr int SystemdSocket = 3;
}

int main()
{
    using namespace SerialAuth;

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
    std::vector<std::unique_ptr<HTTP::Handler>> handlers;

    while (handlers.size() < workerCount)
    {
        std::optional<Server::Credentials> credentials = Server::Credentials::Load();

        if (!credentials)
        {
            Logging::Log::Write(Logging::Level::Error, "failed to read license credentials");
            return EXIT_FAILURE;
        }

        handlers.push_back(std::make_unique<Server::Endpoints>(std::move(*credentials)));
    }

    sigset_t stopSignals{};
    sigemptyset(&stopSignals);

    sigaddset(&stopSignals, SIGINT);
    sigaddset(&stopSignals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &stopSignals, nullptr);

    const System::Descriptor listener(SystemdSocket);
    const System::Descriptor shutdown(signalfd(-1, &stopSignals, SFD_CLOEXEC));

    Logging::Log::Write(Logging::Level::Info, "server started");
    HTTP::Server::Run(listener, shutdown, handlers);
    Logging::Log::Write(Logging::Level::Info, "server stopped");
}