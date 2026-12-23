// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <optional>
#include <string_view>

namespace SerialAuth::HTTP::Messages
{
    struct Field
    {
        static std::optional<Field> Parse(std::string_view& input);

        bool Is(std::string_view lowercaseName) const;

        std::string_view name;
        std::string_view value;
    };
}