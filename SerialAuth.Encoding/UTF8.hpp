// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <string>
#include <string_view>

namespace SerialAuth::Encoding
{
    class UTF8
    {
    public:
        static bool IsValid(std::string_view text);
        static std::string Encode(char32_t symbol);
    };
}