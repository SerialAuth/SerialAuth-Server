// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Encoding/UTF8.hpp"

#include <bit>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace SerialAuth::Encoding
{
    namespace
    {
        constexpr char32_t FirstSurrogate = 0xD800;
        constexpr char32_t LastSurrogate = 0xDFFF;
        constexpr char32_t LastSymbol = 0x10FFFF;

        char Follow(char32_t bits)
        {
            return static_cast<char>(0x80U | (bits & 0x3FU));
        }
    }

    bool UTF8::IsValid(std::string_view text)
    {
        std::uint8_t bits = 0;

        for (const char character : text)
        {
            bits |= static_cast<std::uint8_t>(character);
        }

        if (bits < 0x80)
        {
            return true;
        }

        while (!text.empty())
        {
            const auto first = static_cast<std::uint8_t>(text.front());

            if (first < 0x80)
            {
                text.remove_prefix(1);
                continue;
            }

            const auto size = static_cast<std::size_t>(std::countl_one(first));
            char32_t symbol = first & (0xFFU >> size);

            for (const char next : text.substr(1, size - 1))
            {
                symbol = (symbol << 6U) | (static_cast<std::uint8_t>(next) & 0x3FU);
            }

            const bool isSurrogate = symbol >= FirstSurrogate && symbol <= LastSurrogate;

            if (isSurrogate || symbol > LastSymbol || !text.starts_with(Encode(symbol)))
            {
                return false;
            }

            text.remove_prefix(size);
        }

        return true;
    }

    std::string UTF8::Encode(char32_t symbol)
    {
        if (symbol < 0x80)
        {
            return { static_cast<char>(symbol) };
        }

        if (symbol < 0x800)
        {
            return { static_cast<char>(0xC0U | (symbol >> 6U)), Follow(symbol) };
        }

        if (symbol < 0x10000)
        {
            return { static_cast<char>(0xE0U | (symbol >> 12U)), Follow(symbol >> 6U), Follow(symbol) };
        }

        return
        {
            static_cast<char>(0xF0U | (symbol >> 18U)),
            Follow(symbol >> 12U),
            Follow(symbol >> 6U),
            Follow(symbol)
        };
    }
}