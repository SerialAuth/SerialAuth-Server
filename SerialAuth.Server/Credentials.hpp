// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <optional>

#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Crypto/Signer.hpp"

namespace SerialAuth::Server
{
    struct Credentials
    {
        static std::optional<Credentials> Load();

        Crypto::Hmac hmac;
        Crypto::Signer signer;
    };
}