// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace SerialAuth::Database::Queries
{
    struct Parameters
    {
        using UUID = std::array<std::uint8_t, 16>;

        void Add(std::string_view text);
        void Add(std::span<const std::uint8_t> bytes);

        void Add(std::span<const std::uint64_t> numbers);
        void Add(std::span<const UUID> values);

        std::string data;
        std::size_t count = 0;
    };
}