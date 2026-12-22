// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <string_view>

namespace SerialAuth::HTTP
{
    struct Response
    {
        std::string_view status;
        std::string_view headers;
        std::string_view body;
    };
}