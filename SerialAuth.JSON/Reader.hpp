// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstddef>
#include <initializer_list>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

namespace SerialAuth::JSON
{
    class Reader
    {
    public:
        using Field = std::pair<std::string_view, std::string_view&>;

        explicit Reader(std::span<char> text);

        bool ReadObject(std::initializer_list<Field> fields);

    private:
        std::optional<std::string_view> ReadString();
        std::optional<std::string_view> ReadEscaped(std::size_t size);
        bool Skip(char expected);

        std::span<char> m_text;
    };
}