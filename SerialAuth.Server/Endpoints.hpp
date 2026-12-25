// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <span>
#include <string>

#include "SerialAuth.Crypto/Signer.hpp"
#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.HTTP/Messages/Exchange.hpp"
#include "SerialAuth.Licensing/Checker.hpp"
#include "SerialAuth.Server/Credentials.hpp"

namespace SerialAuth::Server
{
    class Endpoints final : public HTTP::Handler
    {
    public:
        explicit Endpoints(Credentials credentials);

        void Handle(std::span<HTTP::Messages::Exchange> exchanges) override;

    private:
        Licensing::Checker m_checker;
        Crypto::Signer m_signer;
        std::string m_keyID;
    };
}