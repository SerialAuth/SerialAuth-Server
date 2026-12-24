// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <optional>
#include <span>
#include <string_view>

#include "SerialAuth.Encoding/UUID.hpp"

namespace SerialAuth::Licensing::Checks
{
    struct Request
    {
        static std::optional<Request> Parse(std::span<char> json);

        Encoding::UUID::Bytes app;
        std::string_view key;

        std::string_view hardwareID;
        std::string_view nonce;
    };
}