// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <span>
#include <vector>

#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Licensing/Checks/Request.hpp"
#include "SerialAuth.Licensing/Checks/Response.hpp"
#include "SerialAuth.Licensing/Licenses/Store.hpp"

namespace SerialAuth::Licensing
{
    class Checker
    {
    public:
        explicit Checker(Crypto::Hmac hmac);

        std::vector<Checks::Response> Check(std::span<const Checks::Request> requests);

    private:
        Licenses::Store m_store;
    };
}