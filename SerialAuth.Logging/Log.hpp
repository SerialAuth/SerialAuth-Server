// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <string_view>

#include "SerialAuth.Logging/Level.hpp"

namespace SerialAuth::Logging
{
    class Log
    {
    public:
        static void Write(Level level, std::string_view message);
    };
}