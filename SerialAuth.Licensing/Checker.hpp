// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Crypto/Signer.hpp"
#include "SerialAuth.Database/Connection.hpp"

namespace SerialAuth::Licensing
{
    class Checker
    {
    public:
        static std::optional<Checker> Create
        (
            std::span<const std::uint8_t, 32> hmacSecret,
            std::span<const std::uint8_t, 32> signerSecret
        );

        std::optional<std::array<std::uint8_t, 64>> Check(std::span<char> request, std::string& response);

    private:
        Checker(Database::Connection connection, Crypto::Hmac hmac, Crypto::Signer signer);

        Database::Connection m_connection;
        Crypto::Hmac m_hmac;
        Crypto::Signer m_signer;
    };
}