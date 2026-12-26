// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace SerialAuth::Database::Queries
{
    struct Result
    {
        using Cell = std::optional<std::pair<std::size_t, std::size_t>>;
        using Row = std::array<Cell, 4>;

        bool Add(std::size_t offset, std::size_t size);

        std::array<std::optional<std::uint64_t>, 4> Numbers(const Row& row) const;
        std::optional<std::string_view> Value(const Cell& cell) const;

        std::vector<Row> rows;
        std::string data;
    };
}