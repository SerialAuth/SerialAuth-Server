// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

#include <signal.h>
#include <unistd.h>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.HTTP/Server.hpp"
#include "SerialAuth.Licensing/Checker.hpp"
#include "SerialAuth.Logging/Level.hpp"
#include "SerialAuth.Logging/Log.hpp"
#include "SerialAuth.Server/Credentials.hpp"
#include "SerialAuth.Server/Endpoints.hpp"

namespace
{
    constexpr int SystemdSocket = 3;
}

int main()
{
    using SerialAuth::HTTP::Handler;
    using SerialAuth::Licensing::Checker;
    using SerialAuth::Logging::Level;
    using SerialAuth::Logging::Log;
    using SerialAuth::Server::Credentials;
    using SerialAuth::Server::Endpoints;

    const char* const targetPID = std::getenv("LISTEN_PID");
    const char* const socketCount = std::getenv("LISTEN_FDS");

    if (
        targetPID == nullptr
        || socketCount == nullptr
        || std::strtol(targetPID, nullptr, 10) != getpid()
        || std::strtol(socketCount, nullptr, 10) < 1
       )
    {
        Log::Write(Level::Error, "no listening socket provided");
        return EXIT_FAILURE;
    }

    const std::optional<std::array<std::uint8_t, 32>> hmacSecret = Credentials::Read("hmac-key");
    const std::optional<std::array<std::uint8_t, 32>> signerSecret = Credentials::Read("signing-key");

    if (!hmacSecret || !signerSecret)
    {
        Log::Write(Level::Error, "failed to read license credentials");
        return EXIT_FAILURE;
    }

    const unsigned count = std::max(1U, std::thread::hardware_concurrency());
    std::vector<std::unique_ptr<Handler>> handlers;

    for (unsigned index = 0; index < count; ++index)
    {
        std::optional<Checker> checker = Checker::Create(*hmacSecret, *signerSecret);

        if (!checker)
        {
            Log::Write(Level::Error, "failed to initialize license checker");
            return EXIT_FAILURE;
        }

        handlers.push_back(std::make_unique<Endpoints>(std::move(*checker)));
    }

    sigset_t stopSignals{};
    sigemptyset(&stopSignals);
    sigaddset(&stopSignals, SIGINT);
    sigaddset(&stopSignals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &stopSignals, nullptr);
    const SerialAuth::HTTP::Server server(SystemdSocket, std::move(handlers));
    Log::Write(Level::Info, "server started");

    int receivedSignal = 0;
    sigwait(&stopSignals, &receivedSignal);
    Log::Write(Level::Info, "shutdown signal received");
}