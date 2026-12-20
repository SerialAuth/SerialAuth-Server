// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include <signal.h>

#include "SerialAuth.Logging/Level.hpp"
#include "SerialAuth.Logging/Log.hpp"

int main()
{
    using SerialAuth::Logging::Level;
    using SerialAuth::Logging::Log;

    sigset_t stopSignals{};
    sigemptyset(&stopSignals);
    sigaddset(&stopSignals, SIGINT);
    sigaddset(&stopSignals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &stopSignals, nullptr);
    Log::Write(Level::Info, "server started");

    int receivedSignal = 0;
    sigwait(&stopSignals, &receivedSignal);
    Log::Write(Level::Info, "shutdown signal received");
}