// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstddef>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.System/Descriptor.hpp"

namespace SerialAuth::HTTP::Network
{
    class Worker
    {
    public:
        static void Run
        (
            const System::Descriptor& listener,
            const System::Descriptor& shutdown,
            const System::Descriptor& poll,
            Handler& handler,
            std::size_t workerCount
        );
    };
}