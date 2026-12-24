// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <chrono>
#include <optional>
#include <string>
#include <string_view>

namespace SerialAuth::Licensing::Checks
{
    struct Response
    {
        std::string Format() const;

        std::string_view status;
        std::optional<std::chrono::sys_seconds> expires;
    };
}