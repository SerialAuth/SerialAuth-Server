// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace SerialAuth::JSON
{
    class Escape
    {
    public:
        static std::size_t Find(std::string_view text);
        static std::string Encode(char character);
        static std::optional<char32_t> Decode(std::string_view& text);
    };
}