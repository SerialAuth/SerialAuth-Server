// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstdint>

namespace SerialAuth::Accounts
{
    enum class Outcome : std::uint8_t
    {
        Unavailable,
        Invalid,
        Limited,
        Taken,
        Refused,
        Success
    };
}