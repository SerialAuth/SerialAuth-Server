// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <optional>
#include <span>

#include "SerialAuth.HTTP/Messages/Request.hpp"
#include "SerialAuth.HTTP/Messages/Response.hpp"

namespace SerialAuth::HTTP::Messages
{
    struct Exchange
    {
        static std::optional<Exchange> Read(std::span<char>& input);

        Request request;
        Response response;
    };
}