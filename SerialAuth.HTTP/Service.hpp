// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <memory>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.System/Descriptor.hpp"

namespace SerialAuth::HTTP
{
    class Service
    {
    public:
        using Factory = std::unique_ptr<Handler> (*)(const System::Descriptor& poll);

        static int Run(Factory createHandler);
    };
}