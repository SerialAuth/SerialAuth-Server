// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstddef>
#include <optional>
#include <span>
#include <string_view>

namespace SerialAuth::HTTP::Messages
{
    struct Request
    {
        static std::optional<Request> Parse(std::string_view& input);

        std::string_view method;
        std::string_view target;

        std::span<char> body;
        std::size_t contentLength = 0;

        bool hasTransferEncoding = false;
        bool isKeptAlive = false;
    };
}