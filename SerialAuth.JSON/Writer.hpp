// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace SerialAuth::JSON
{
    class Writer
    {
    public:
        using Field = std::pair<std::string_view, std::optional<std::string_view>>;

        static std::string WriteObject(std::initializer_list<Field> fields);
    };
}