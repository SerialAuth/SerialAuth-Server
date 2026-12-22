// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <optional>
#include <string>
#include <string_view>

namespace SerialAuth::Licensing
{
    class Key
    {
    public:
        static std::optional<std::string> Generate(std::string_view prefix);
        static std::optional<std::array<char, 25>> Normalize(std::string_view input);
    };
}