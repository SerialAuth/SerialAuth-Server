// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <string>
#include <string_view>

namespace SerialAuth::Licensing::Licenses
{
    class Key
    {
    public:
        static std::string Normalize(std::string_view input);
    };
}