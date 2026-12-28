// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <memory>
#include <span>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.System/Descriptor.hpp"

namespace SerialAuth::HTTP
{
    class Server
    {
    public:
        static void Run
        (
            const System::Descriptor& listener,
            const System::Descriptor& shutdown,
            std::span<const System::Descriptor> polls,
            std::span<const std::unique_ptr<Handler>> handlers
        );
    };
}