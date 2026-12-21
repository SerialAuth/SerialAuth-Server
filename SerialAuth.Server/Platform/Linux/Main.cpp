// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include <cstdlib>

#include <signal.h>
#include <unistd.h>

#include "SerialAuth.HTTP/Server.hpp"
#include "SerialAuth.Logging/Level.hpp"
#include "SerialAuth.Logging/Log.hpp"

namespace
{
    constexpr int SystemdSocket = 3;
}

int main()
{
    using SerialAuth::Logging::Level;
    using SerialAuth::Logging::Log;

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

    sigset_t stopSignals{};
    sigemptyset(&stopSignals);
    sigaddset(&stopSignals, SIGINT);
    sigaddset(&stopSignals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &stopSignals, nullptr);
    const SerialAuth::HTTP::Server server(SystemdSocket);
    Log::Write(Level::Info, "server started");

    int receivedSignal = 0;
    sigwait(&stopSignals, &receivedSignal);
    Log::Write(Level::Info, "shutdown signal received");
}