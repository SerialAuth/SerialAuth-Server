// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <string_view>

namespace SerialAuth::Database::Queries
{
    struct Statement
    {
        std::string_view name;
        std::string_view text;
    };
}