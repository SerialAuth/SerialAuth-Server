// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.JSON/Escape.hpp"

#include <bit>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

#include "SerialAuth.Encoding/Hex.hpp"

namespace SerialAuth::JSON
{
    namespace
    {
        constexpr std::string_view Letters = "\"\\/bfnrt";
        constexpr std::string_view Characters = "\"\\/\b\f\n\r\t";

        constexpr char32_t FirstHighSurrogate = 0xD800;
        constexpr char32_t FirstLowSurrogate = 0xDC00;
        constexpr char32_t LastLowSurrogate = 0xDFFF;

        constexpr std::uint64_t EveryByte = 0x0101010101010101;

        std::uint64_t MarkBelow(std::uint64_t word, std::uint64_t limit)
        {
            return (word - (EveryByte * limit)) & ~word & (EveryByte * 0x80);
        }

        std::optional<char32_t> ReadUnit(std::string_view& text)
        {
            const std::string_view digits = text.substr(0, 4);
            std::uint32_t unit = 0;
            const auto [end, error] = std::from_chars(digits.begin(), digits.end(), unit, 16);

            if (digits.size() != 4 || error != std::errc() || end != digits.end())
            {
                return std::nullopt;
            }

            text.remove_prefix(digits.size());
            return unit;
        }
    }

    std::size_t Escape::Find(std::string_view text)
    {
        static_assert(std::endian::native == std::endian::little);
        std::size_t position = 0;

        while (text.size() - position >= sizeof(std::uint64_t))
        {
            std::uint64_t word = 0;
            std::memcpy(&word, &text[position], sizeof(word));

            const std::uint64_t special = MarkBelow(word, ' ')
                                          | MarkBelow(word ^ (EveryByte * '"'), 1)
                                          | MarkBelow(word ^ (EveryByte * '\\'), 1);

            if (special != 0)
            {
                return position + static_cast<std::size_t>(std::countr_zero(special) / 8);
            }

            position += sizeof(word);
        }

        while (
            position < text.size()
            && static_cast<std::uint8_t>(text[position]) >= ' '
            && text[position] != '"'
            && text[position] != '\\'
           )
        {
            ++position;
        }

        return position;
    }

    std::string Escape::Encode(char character)
    {
        const std::size_t index = Characters.find(character);

        if (index != std::string_view::npos)
        {
            return { '\\', Letters[index] };
        }

        const auto code = static_cast<std::uint8_t>(character);
        return "\\u00" + Encoding::Hex::Encode(std::span(&code, 1));
    }

    std::optional<char32_t> Escape::Decode(std::string_view& text)
    {
        if (text.size() < 2)
        {
            return std::nullopt;
        }

        const char letter = text[1];
        const std::size_t index = Letters.find(letter);
        text.remove_prefix(2);

        if (index != std::string_view::npos)
        {
            return Characters[index];
        }

        const std::optional<char32_t> unit = letter == 'u' ? ReadUnit(text) : std::nullopt;

        if (!unit || *unit < FirstHighSurrogate || *unit > LastLowSurrogate)
        {
            return unit;
        }

        if (*unit >= FirstLowSurrogate || !text.starts_with("\\u"))
        {
            return std::nullopt;
        }

        text.remove_prefix(2);
        const std::optional<char32_t> low = ReadUnit(text);

        if (!low || *low < FirstLowSurrogate || *low > LastLowSurrogate)
        {
            return std::nullopt;
        }

        return 0x10000 + ((*unit - FirstHighSurrogate) << 10U) + (*low - FirstLowSurrogate);
    }
}