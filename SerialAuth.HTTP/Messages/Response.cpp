// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Messages/Response.hpp"

#include <cstddef>
#include <string>

namespace SerialAuth::HTTP::Messages
{
    namespace
    {
        constexpr std::size_t TypicalSize = 512;
    }

    std::string Response::Format(bool isKeptAlive) const
    {
        std::string text = "HTTP/1.1 ";
        text.reserve(TypicalSize);
        text.append(status).append("\r\n");

        for (const auto& [name, value] : headers)
        {
            text.append(name).append(": ").append(value).append("\r\n");
        }

        if (!isKeptAlive)
        {
            text.append("Connection: close\r\n");
        }

        const std::string length = std::to_string(body.size());
        text.append("Content-Length: ").append(length).append("\r\n\r\n").append(body);
        return text;
    }
}