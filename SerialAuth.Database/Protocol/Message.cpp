// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Database/Protocol/Message.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "SerialAuth.Database/Protocol/Number.hpp"

namespace SerialAuth::Database::Protocol
{
    namespace
    {
        constexpr std::size_t TypeSize = 1;
        constexpr std::size_t LengthSize = 4;
    }

    std::string Message::Encode(char type, std::string_view body)
    {
        std::string message = type + Number::Encode(LengthSize + body.size(), LengthSize);
        message += body;
        return message;
    }

    std::optional<Message> Message::Decode(std::string_view& input)
    {
        if (input.size() < TypeSize + LengthSize)
        {
            return std::nullopt;
        }

        const std::uint64_t length = Number::Decode(input.substr(TypeSize, LengthSize));

        if (length < LengthSize || length > input.size() - TypeSize)
        {
            return std::nullopt;
        }

        const std::string_view body = input.substr(TypeSize + LengthSize, length - LengthSize);
        const Message message{.type = input.front(), .body = body};

        input.remove_prefix(TypeSize + length);
        return message;
    }
}