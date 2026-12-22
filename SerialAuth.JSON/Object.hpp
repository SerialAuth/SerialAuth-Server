// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstddef>
#include <optional>
#include <span>
#include <string_view>

namespace SerialAuth::JSON
{
    class Object
    {
    public:
        static std::optional<Object> Parse(std::span<char> text);

        std::optional<std::string_view> String(std::string_view name) const;

    private:
        static constexpr std::size_t FieldLimit = 8;

        std::array<std::string_view, FieldLimit> m_names;
        std::array<std::string_view, FieldLimit> m_values;
        std::size_t m_count = 0;
    };
}