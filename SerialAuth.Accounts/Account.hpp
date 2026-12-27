// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstdint>
#include <string>

namespace SerialAuth::Accounts
{
    struct Account
    {
        using ID = std::array<std::uint8_t, 16>;

        ID id{};
        std::string passwordHash;
    };
}