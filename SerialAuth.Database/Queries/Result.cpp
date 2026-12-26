// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Database/Queries/Result.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include "SerialAuth.Database/Protocol/Number.hpp"

namespace SerialAuth::Database::Queries
{
    namespace
    {
        constexpr std::size_t CountSize = 2;
        constexpr std::size_t LengthSize = 4;
        constexpr std::uint64_t Null = 0xFFFFFFFF;
    }

    bool Result::Add(std::size_t offset, std::size_t size)
    {
        const std::string_view whole = std::string_view(data).substr(offset, size);
        std::string_view row = whole;

        if (row.size() < CountSize)
        {
            return false;
        }

        Row cells;
        const std::uint64_t count = Protocol::Number::Decode(row.substr(0, CountSize));
        row.remove_prefix(CountSize);

        if (count > cells.size())
        {
            return false;
        }

        for (Cell& cell : std::span(cells).first(count))
        {
            if (row.size() < LengthSize)
            {
                return false;
            }

            const std::uint64_t length = Protocol::Number::Decode(row.substr(0, LengthSize));
            row.remove_prefix(LengthSize);

            if (length == Null)
            {
                continue;
            }

            if (length > row.size())
            {
                return false;
            }

            cell.emplace(offset + whole.size() - row.size(), length);
            row.remove_prefix(length);
        }

        rows.push_back(cells);
        return true;
    }

    std::array<std::optional<std::uint64_t>, 4> Result::Numbers(const Row& row) const
    {
        std::array<std::optional<std::uint64_t>, 4> numbers;

        for (std::size_t column = 0; column < row.size(); ++column)
        {
            const std::optional<std::string_view> value = Value(row[column]);

            if (value && value->size() <= sizeof(std::uint64_t))
            {
                numbers[column] = Protocol::Number::Decode(*value);
            }
        }

        return numbers;
    }

    std::optional<std::string_view> Result::Value(const Cell& cell) const
    {
        if (!cell)
        {
            return std::nullopt;
        }

        const auto [offset, size] = *cell;
        return std::string_view(data).substr(offset, size);
    }
}