// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Licensing/Licenses/Key.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace SerialAuth::Licensing::Licenses
{
    namespace
    {
        constexpr std::size_t Length = 25;

        constexpr std::string_view Typed = "0123456789ABCDEFGHJKMNPQRSTVWXYZabcdefghjkmnpqrstvwxyzOoIiLl";
        constexpr std::string_view Meant = "0123456789ABCDEFGHJKMNPQRSTVWXYZABCDEFGHJKMNPQRSTVWXYZ001111";

        constexpr std::array<char, 256> Symbols = []
        {
            std::array<char, 256> symbols{};

            for (std::size_t index = 0; index < Typed.size(); ++index)
            {
                symbols[static_cast<std::uint8_t>(Typed[index])] = Meant[index];
            }

            return symbols;
        }();
    }

    std::string Key::Normalize(std::string_view input)
    {
        std::string key(Length, '\0');
        std::size_t missing = Length;

        while (!input.empty() && missing > 0)
        {
            const char symbol = Symbols[static_cast<std::uint8_t>(input.back())];
            input.remove_suffix(1);

            if (symbol != '\0')
            {
                --missing;
                key[missing] = symbol;
            }
        }

        return key;
    }
}