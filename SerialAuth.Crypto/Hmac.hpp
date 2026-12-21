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
    class Hmac
    {
    public:
        static std::optional<Hmac> Create(std::span<const std::uint8_t, 32> secret);

        Hmac(const Hmac&) = delete;
        Hmac(Hmac&& other) noexcept;
        Hmac& operator=(const Hmac&) = delete;
        Hmac& operator=(Hmac&&) = delete;
        ~Hmac();

        std::optional<std::array<std::uint8_t, 16>> Compute(std::string_view message);

    private:
        explicit Hmac(EVP_MAC_CTX* context);

        EVP_MAC_CTX* m_context = nullptr;
    };
}