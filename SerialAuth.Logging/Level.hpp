// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstdint>

namespace SerialAuth::Logging
{
    enum class Level : std::uint8_t
    {
        Error = 3,
        Warning = 4,
        Info = 6,
        Debug = 7
    };
}