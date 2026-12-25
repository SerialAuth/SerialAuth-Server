// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <openssl/evp.h>
#include <openssl/types.h>

#include "SerialAuth.Crypto/Pointer.hpp"

namespace SerialAuth::Crypto
{
    class Signer
    {
    public:
        using Signature = std::array<std::uint8_t, 64>;

        static std::optional<Signer> Load(const std::string& path);

        std::optional<Signature> Sign(std::string_view message);
        std::span<const std::uint8_t> KeyID() const;

    private:
        explicit Signer(EVP_PKEY_CTX* context);

        Pointer<EVP_PKEY_CTX, EVP_PKEY_CTX_free> m_context;
        std::array<std::uint8_t, 65> m_publicKey{};
    };
}