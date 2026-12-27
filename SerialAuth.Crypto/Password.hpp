// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "SerialAuth.Crypto/Argon2id.hpp"

namespace SerialAuth::Crypto
{
    class Password
    {
    public:
        Password();

        std::optional<std::string> Hash(std::string_view password);
        bool Verify(std::string_view password, std::string_view hash);

    private:
        std::optional<std::string> Compute
        (
            std::string_view password,
            std::span<const std::uint8_t> salt,
            std::uint32_t memory,
            std::uint32_t passes
        );

        Argon2id m_hasher;
    };
}