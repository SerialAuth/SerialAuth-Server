// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "SerialAuth.HTTP/Messages/Status.hpp"

namespace SerialAuth::HTTP::Messages
{
    struct Response
    {
        using Header = std::pair<std::string_view, std::string>;

        std::string Format(bool isKeptAlive) const;

        std::string_view status = Status::NotFound;
        std::vector<Header> headers;
        std::string body;
    };
}