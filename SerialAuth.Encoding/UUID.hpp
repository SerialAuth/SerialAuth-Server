// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

namespace SerialAuth::Encoding
{
    class UUID
    {
    public:
        using Bytes = std::array<std::uint8_t, 16>;

        static std::optional<Bytes> Parse(std::string_view text);
    };
}