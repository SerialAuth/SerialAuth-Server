// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstdint>
#include <span>

namespace SerialAuth::Crypto
{
    class Random
    {
    public:
        static bool Fill(std::span<std::uint8_t> bytes);
    };
}