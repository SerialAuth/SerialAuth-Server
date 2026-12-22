// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Licensing/Key.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <sys/random.h>
#include <sys/types.h>

namespace SerialAuth::Licensing
{
    namespace
    {
        constexpr std::string_view Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        constexpr std::string_view Separators = "- \t\r\n";
        constexpr std::size_t GroupSize = 5;
        constexpr char Invalid = '\0';
        constexpr char Separator = '-';

        constexpr std::array<char, 256> Symbols = []
        {
            std::array<char, 256> symbols{};

            for (const char symbol : Alphabet)
            {
                symbols[static_cast<std::uint8_t>(symbol)] = symbol;
            }

            symbols['O'] = '0';
            symbols['I'] = '1';
            symbols['L'] = '1';

            for (char letter = 'a'; letter <= 'z'; ++letter)
            {
                symbols[static_cast<std::uint8_t>(letter)] = symbols[static_cast<std::uint8_t>(letter - 'a' + 'A')];
            }

            for (const char separator : Separators)
            {
                symbols[static_cast<std::uint8_t>(separator)] = Separator;
            }

            return symbols;
        }();
    }

    std::optional<std::string> Key::Generate(std::string_view prefix)
    {
        std::array<std::uint8_t, 25> random{};

        if (getrandom(random.data(), random.size(), 0) != static_cast<ssize_t>(random.size()))
        {
            return std::nullopt;
        }

        std::string key(prefix);

        for (std::size_t index = 0; index < random.size(); ++index)
        {
            if (!key.empty() && index % GroupSize == 0)
            {
                key.push_back('-');
            }

            key.push_back(Alphabet[random[index] % Alphabet.size()]);
        }

        return key;
    }

    std::optional<std::array<char, 25>> Key::Normalize(std::string_view input)
    {
        std::array<char, 25> key{};
        std::size_t position = key.size();

        for (auto character = input.rbegin(); character != input.rend() && position > 0; ++character)
        {
            const char symbol = Symbols[static_cast<std::uint8_t>(*character)];

            if (symbol == Invalid)
            {
                return std::nullopt;
            }

            if (symbol != Separator)
            {
                key[--position] = symbol;
            }
        }

        if (position > 0)
        {
            return std::nullopt;
        }

        return key;
    }
}