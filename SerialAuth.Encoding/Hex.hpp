// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstdint>
#include <span>
#include <string>

namespace SerialAuth::Encoding
{
    class Hex
    {
    public:
        static std::string Encode(std::span<const std::uint8_t> bytes);
    };
}