// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace SerialAuth::Encoding
{
    class Hex
    {
    public:
        static void Append(std::string& output, std::span<const std::uint8_t> bytes);
        static std::optional<std::vector<std::uint8_t>> Decode(std::string_view text);
    };
}