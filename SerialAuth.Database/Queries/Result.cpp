// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Database/Queries/Result.hpp"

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

    bool Result::Add(std::string_view row)
    {
        if (row.size() < CountSize)
        {
            return false;
        }

        Row values;
        const std::uint64_t count = Protocol::Number::Decode(row.substr(0, CountSize));
        row.remove_prefix(CountSize);

        if (count > values.size())
        {
            return false;
        }

        for (std::optional<std::uint64_t>& value : std::span(values).first(count))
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

            if (length > sizeof(*value) || length > row.size())
            {
                return false;
            }

            value = Protocol::Number::Decode(row.substr(0, length));
            row.remove_prefix(length);
        }

        rows.push_back(values);
        return true;
    }
}