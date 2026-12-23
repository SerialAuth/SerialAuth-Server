// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Database/Protocol/Number.hpp"

#include <cstddef>
#include <cstdint>
#include <ranges>
#include <string>
#include <string_view>

namespace SerialAuth::Database::Protocol
{
    std::string Number::Encode(std::uint64_t value, std::size_t size)
    {
        std::string bytes(size, '\0');

        for (char& byte : std::views::reverse(bytes))
        {
            byte = static_cast<char>(value);
            value >>= 8U;
        }

        return bytes;
    }

    std::uint64_t Number::Decode(std::string_view bytes)
    {
        std::uint64_t value = 0;

        for (const char byte : bytes)
        {
            value = (value << 8U) | static_cast<std::uint8_t>(byte);
        }

        return value;
    }
}