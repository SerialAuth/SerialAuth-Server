// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <span>
#include <string>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.HTTP/Request.hpp"
#include "SerialAuth.HTTP/Response.hpp"
#include "SerialAuth.Licensing/Checker.hpp"

namespace SerialAuth::Server
{
    class Endpoints final : public HTTP::Handler
    {
    public:
        explicit Endpoints(Licensing::Checker checker);

        HTTP::Response Handle(const HTTP::Request& request, std::span<char> body) override;

    private:
        Licensing::Checker m_checker;
        std::string m_headers;
        std::string m_body;
    };
}