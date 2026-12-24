// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace SerialAuth::Licensing::Licenses
{
    struct License
    {
        std::size_t position = 0;
        std::uint64_t id = 0;

        bool isBound = false;
        std::optional<std::chrono::sys_seconds> expires;
    };
}