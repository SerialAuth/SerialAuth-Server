// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <openssl/types.h>

namespace SerialAuth::Crypto
{
    class Signer
    {
    public:
        static std::optional<Signer> Create(std::span<const std::uint8_t, 32> secret);

        Signer(const Signer&) = delete;
        Signer(Signer&& other) noexcept;
        Signer& operator=(const Signer&) = delete;
        Signer& operator=(Signer&&) = delete;
        ~Signer();

        std::optional<std::array<std::uint8_t, 64>> Sign(std::string_view message);

    private:
        explicit Signer(EVP_PKEY_CTX* context);

        EVP_PKEY_CTX* m_context = nullptr;
    };
}