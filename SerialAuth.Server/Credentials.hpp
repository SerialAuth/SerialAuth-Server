// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

namespace SerialAuth::Server
{
    class Credentials
    {
    public:
        static std::optional<std::array<std::uint8_t, 32>> Read(std::string_view name);
    };
}