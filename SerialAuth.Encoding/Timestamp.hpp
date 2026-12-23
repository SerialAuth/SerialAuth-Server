// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <chrono>
#include <string>

namespace SerialAuth::Encoding
{
    class Timestamp
    {
    public:
        static std::string Format(std::chrono::sys_seconds time);
    };
}