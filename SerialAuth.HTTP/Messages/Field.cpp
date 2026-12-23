// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Messages/Field.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace SerialAuth::HTTP::Messages
{
    namespace
    {
        constexpr std::array<char, 256> NameSymbols = []
        {
            std::array<char, 256> symbols{};

            for (const char symbol : std::string_view("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyz"))
            {
                symbols[static_cast<std::uint8_t>(symbol)] = symbol;
            }

            for (char letter = 'A'; letter <= 'Z'; ++letter)
            {
                symbols[static_cast<std::uint8_t>(letter)] = static_cast<char>(letter + ('a' - 'A'));
            }

            return symbols;
        }();

        constexpr std::array<bool, 256> ValueSymbols = []
        {
            std::array<bool, 256> symbols{};

            for (std::size_t symbol = ' '; symbol < symbols.size(); ++symbol)
            {
                symbols[symbol] = symbol != '\x7F';
            }

            symbols['\t'] = true;
            return symbols;
        }();

        char Lowercase(char symbol)
        {
            return NameSymbols[static_cast<std::uint8_t>(symbol)];
        }
    }

    std::optional<Field> Field::Parse(std::string_view& input)
    {
        const std::string_view name(input.begin(), std::ranges::find(input, '\0', Lowercase));
        input.remove_prefix(name.size());

        if (name.empty() || !input.starts_with(':'))
        {
            return std::nullopt;
        }

        input.remove_prefix(1);

        const auto isAllowed = [](char symbol) { return ValueSymbols[static_cast<std::uint8_t>(symbol)]; };
        std::string_view value(input.begin(), std::ranges::find_if_not(input, isAllowed));
        input.remove_prefix(value.size());

        if (!input.starts_with("\r\n"))
        {
            return std::nullopt;
        }

        input.remove_prefix(2);

        while (value.starts_with(' ') || value.starts_with('\t'))
        {
            value.remove_prefix(1);
        }

        while (value.ends_with(' ') || value.ends_with('\t'))
        {
            value.remove_suffix(1);
        }

        return Field{.name = name, .value = value};
    }

    bool Field::Is(std::string_view lowercaseName) const
    {
        return std::ranges::equal(name, lowercaseName, {}, Lowercase);
    }
}