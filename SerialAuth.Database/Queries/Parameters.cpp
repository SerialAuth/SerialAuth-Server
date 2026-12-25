// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Database/Queries/Parameters.hpp"

#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "SerialAuth.Database/Protocol/Number.hpp"

namespace SerialAuth::Database::Queries
{
    namespace
    {
        constexpr std::size_t LengthSize = 4;
        constexpr std::size_t HeaderSize = 5 * LengthSize;

        constexpr std::uint64_t DimensionCount = 1;
        constexpr std::uint64_t HasNulls = 0;
        constexpr std::uint64_t FirstIndex = 1;

        constexpr std::uint64_t NumberType = 20;
        constexpr std::uint64_t UUIDType = 2950;

        void StartArray(std::string& data, std::uint64_t type, std::size_t count, std::size_t valueSize)
        {
            const std::size_t size = HeaderSize + (count * (LengthSize + valueSize));
            data.reserve(data.size() + LengthSize + size);

            for (const std::uint64_t number : {size, DimensionCount, HasNulls, type, count, FirstIndex})
            {
                data += Protocol::Number::Encode(number, LengthSize);
            }
        }
    }

    void Parameters::Add(std::string_view text)
    {
        data.reserve(data.size() + LengthSize + text.size());

        data += Protocol::Number::Encode(text.size(), LengthSize);
        data += text;
        ++count;
    }

    void Parameters::Add(std::span<const std::uint8_t> bytes)
    {
        Add(std::string_view(std::bit_cast<const char*>(bytes.data()), bytes.size()));
    }

    void Parameters::Add(std::span<const std::uint64_t> numbers)
    {
        const std::string valueSize = Protocol::Number::Encode(sizeof(std::uint64_t), LengthSize);
        StartArray(data, NumberType, numbers.size(), sizeof(std::uint64_t));

        for (const std::uint64_t number : numbers)
        {
            data += valueSize;
            data += Protocol::Number::Encode(number, sizeof(number));
        }

        ++count;
    }

    void Parameters::Add(std::span<const UUID> values)
    {
        const std::string valueSize = Protocol::Number::Encode(sizeof(UUID), LengthSize);
        StartArray(data, UUIDType, values.size(), sizeof(UUID));

        for (const UUID& value : values)
        {
            data += valueSize;
            data.append(std::bit_cast<const char*>(value.data()), value.size());
        }

        ++count;
    }
}