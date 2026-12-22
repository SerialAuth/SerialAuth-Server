// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Encoding/Hex.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace SerialAuth::Encoding
{
    namespace
    {
        constexpr std::string_view Digits = "0123456789abcdef";

        constexpr std::array<std::array<char, 2>, 256> Pairs = []
        {
            std::array<std::array<char, 2>, 256> pairs{};

            for (std::size_t value = 0; value < pairs.size(); ++value)
            {
                pairs[value] = {Digits[value >> 4U], Digits[value & 0x0FU]};
            }

            return pairs;
        }();

        constexpr std::array<std::int8_t, 256> Values = []
        {
            std::array<std::int8_t, 256> values{};
            values.fill(-1);

            for (std::size_t digit = 0; digit < Digits.size(); ++digit)
            {
                values[static_cast<std::uint8_t>(Digits[digit])] = static_cast<std::int8_t>(digit);
            }

            for (char letter = 'A'; letter <= 'F'; ++letter)
            {
                values[static_cast<std::uint8_t>(letter)] = static_cast<std::int8_t>(letter - 'A' + 10);
            }

            return values;
        }();
    }

    void Hex::Append(std::string& output, std::span<const std::uint8_t> bytes)
    {
        const std::size_t start = output.size();
        output.resize(start + (bytes.size() * 2));
        std::string::iterator target = output.begin() + static_cast<std::ptrdiff_t>(start);

        for (const std::uint8_t byte : bytes)
        {
            target = std::ranges::copy(Pairs[byte], target).out;
        }
    }

    std::optional<std::vector<std::uint8_t>> Hex::Decode(std::string_view text)
    {
        if (text.size() % 2 != 0)
        {
            return std::nullopt;
        }

        std::vector<std::uint8_t> bytes(text.size() / 2);
        std::size_t position = 0;

        for (std::uint8_t& byte : bytes)
        {
            const std::int8_t high = Values[static_cast<std::uint8_t>(text[position++])];
            const std::int8_t low = Values[static_cast<std::uint8_t>(text[position++])];

            if (high < 0 || low < 0)
            {
                return std::nullopt;
            }

            byte = static_cast<std::uint8_t>((high << 4) | low);
        }

        return bytes;
    }
}