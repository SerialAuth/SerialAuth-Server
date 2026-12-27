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
        static constexpr std::string_view Unauthorized = "401 Unauthorized";
        static constexpr std::string_view Forbidden = "403 Forbidden";
        static constexpr std::string_view NotFound = "404 Not Found";
        static constexpr std::string_view Conflict = "409 Conflict";
        static constexpr std::string_view LengthRequired = "411 Length Required";
        static constexpr std::string_view ContentTooLarge = "413 Content Too Large";
        static constexpr std::string_view TooManyRequests = "429 Too Many Requests";
        static constexpr std::string_view HeadTooLarge = "431 Request Header Fields Too Large";

        static constexpr std::string_view InternalError = "500 Internal Server Error";
        static constexpr std::string_view Unavailable = "503 Service Unavailable";
    };
}