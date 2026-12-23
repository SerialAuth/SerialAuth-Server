// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace SerialAuth::Database::Protocol
{
    class Number
    {
    public:
        static std::string Encode(std::uint64_t value, std::size_t size);
        static std::uint64_t Decode(std::string_view bytes);
    };
}