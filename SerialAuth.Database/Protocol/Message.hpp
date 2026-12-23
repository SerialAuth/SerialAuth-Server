// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace SerialAuth::Database::Protocol
{
    struct Message
    {
        static std::string Encode(char type, std::string_view body);
        static std::optional<Message> Decode(std::string_view& input);

        char type;
        std::string_view body;
    };
}