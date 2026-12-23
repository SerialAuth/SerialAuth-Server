// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <openssl/evp.h>
#include <openssl/types.h>

#include "SerialAuth.Crypto/Pointer.hpp"

namespace SerialAuth::Crypto
{
    class Hmac
    {
    public:
        using Hash = std::array<std::uint8_t, 16>;

        static std::optional<Hmac> Load(const std::string& path);

        std::optional<Hash> Compute(std::string_view message);

    private:
        explicit Hmac(EVP_MAC_CTX* context);

        Pointer<EVP_MAC_CTX, EVP_MAC_CTX_free> m_context;
    };
}