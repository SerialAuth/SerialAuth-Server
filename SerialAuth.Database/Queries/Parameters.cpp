// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Database/Queries/Parameters.hpp"

#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

#include "SerialAuth.Database/Protocol/Number.hpp"

namespace SerialAuth::Database::Queries
{
    namespace
    {
        constexpr std::size_t LengthSize = 4;
        constexpr std::size_t HeaderSize = 5 * LengthSize;

        constexpr std::uint64_t DimensionCount = 1;
        constexpr std::uint64_t HasNulls = 0;
        constexpr std::uint64_t UUIDType = 2950;
        constexpr std::uint64_t FirstIndex = 1;
    }

    void Parameters::Add(std::uint64_t number)
    {
        data += Protocol::Number::Encode(sizeof(number), LengthSize) + Protocol::Number::Encode(number, sizeof(number));
        ++count;
    }

    void Parameters::Add(const UUID& value)
    {
        data += Protocol::Number::Encode(value.size(), LengthSize);
        data.append(std::bit_cast<const char*>(value.data()), value.size());
        ++count;
    }

    void Parameters::Add(std::span<const UUID> values)
    {
        const std::string valueSize = Protocol::Number::Encode(sizeof(UUID), LengthSize);
        const std::size_t size = HeaderSize + (values.size() * (LengthSize + sizeof(UUID)));
        data.reserve(data.size() + LengthSize + size);

        for (const std::uint64_t number : {size, DimensionCount, HasNulls, UUIDType, values.size(), FirstIndex})
        {
            data += Protocol::Number::Encode(number, LengthSize);
        }

        for (const UUID& value : values)
        {
            data += valueSize;
            data.append(std::bit_cast<const char*>(value.data()), value.size());
        }

        ++count;
    }
}