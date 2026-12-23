// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace SerialAuth::Database::Queries
{
    struct Result
    {
        using Row = std::array<std::optional<std::uint64_t>, 4>;

        bool Add(std::string_view row);

        std::vector<Row> rows;
    };
}