// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Encoding/Hex.hpp"

#include <cstdint>
#include <span>
#include <string>

namespace SerialAuth::Encoding
{
    namespace
    {
        char Digit(int value)
        {
            return static_cast<char>(value < 10 ? '0' + value : 'a' + value - 10);
        }
    }

    std::string Hex::Encode(std::span<const std::uint8_t> bytes)
    {
        std::string text(bytes.size() * 2, '\0');
        std::string::iterator target = text.begin();

        for (const std::uint8_t byte : bytes)
        {
            *target++ = Digit(byte / 16);
            *target++ = Digit(byte % 16);
        }

        return text;
    }
}