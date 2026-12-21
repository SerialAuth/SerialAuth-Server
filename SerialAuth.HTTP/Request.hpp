// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstddef>
#include <optional>
#include <string_view>

namespace SerialAuth::HTTP
{
    struct Request
    {
        static std::optional<Request> Parse(std::string_view head);

        std::string_view method;
        std::string_view target;
        std::size_t contentLength = 0;
        bool hasTransferEncoding = false;
        bool isKeptAlive = true;
    };
}