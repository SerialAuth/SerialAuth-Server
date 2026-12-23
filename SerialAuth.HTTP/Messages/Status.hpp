// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <string_view>

namespace SerialAuth::HTTP::Messages
{
    struct Status
    {
        static constexpr std::string_view Success = "200 OK";
        static constexpr std::string_view BadRequest = "400 Bad Request";
        static constexpr std::string_view NotFound = "404 Not Found";
        static constexpr std::string_view LengthRequired = "411 Length Required";
        static constexpr std::string_view ContentTooLarge = "413 Content Too Large";
        static constexpr std::string_view HeadTooLarge = "431 Request Header Fields Too Large";
        static constexpr std::string_view InternalError = "500 Internal Server Error";
    };
}