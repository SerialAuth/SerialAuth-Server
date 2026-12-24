// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <string_view>

namespace SerialAuth::Licensing::Checks
{
    struct Status
    {
        static constexpr std::string_view Valid = "valid";
        static constexpr std::string_view Invalid = "invalid";
        static constexpr std::string_view Expired = "expired";
        static constexpr std::string_view DeviceLimit = "device_limit";
        static constexpr std::string_view Unavailable = "unavailable";
    };
}