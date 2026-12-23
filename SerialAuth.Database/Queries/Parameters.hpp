// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace SerialAuth::Database::Queries
{
    struct Parameters
    {
        using UUID = std::array<std::uint8_t, 16>;

        void Add(std::uint64_t number);
        void Add(const UUID& value);
        void Add(std::span<const UUID> values);

        std::string data;
        std::size_t count = 0;
    };
}