// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Server/Credentials.hpp"

#include <cstdlib>
#include <optional>
#include <string>
#include <utility>

#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Crypto/Signer.hpp"

namespace SerialAuth::Server
{
    std::optional<Credentials> Credentials::Load()
    {
        const char* const directory = std::getenv("CREDENTIALS_DIRECTORY");

        if (directory == nullptr)
        {
            return std::nullopt;
        }

        std::optional<Crypto::Hmac> hmac = Crypto::Hmac::Load(std::string(directory) + "/hmac-key");
        std::optional<Crypto::Signer> signer = Crypto::Signer::Load(std::string(directory) + "/signing-key");

        if (!hmac || !signer)
        {
            return std::nullopt;
        }

        return Credentials{.hmac = std::move(*hmac), .signer = std::move(*signer)};
    }
}