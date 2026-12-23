// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Encoding/UUID.hpp"

#include <array>
#include <charconv>
#include <cstddef>
#include <optional>
#include <string_view>
#include <system_error>

namespace SerialAuth::Encoding
{
    namespace
    {
        constexpr std::array<std::size_t, 16> Positions{0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34};
    }

    std::optional<UUID::Bytes> UUID::Parse(std::string_view text)
    {
        if (text.size() != 36 || text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-')
        {
            return std::nullopt;
        }

        Bytes bytes{};

        for (std::size_t index = 0; index < bytes.size(); ++index)
        {
            const std::string_view digits = text.substr(Positions[index], 2);
            const auto [end, error] = std::from_chars(digits.begin(), digits.end(), bytes[index], 16);

            if (error != std::errc() || end != digits.end())
            {
                return std::nullopt;
            }
        }

        return bytes;
    }
}