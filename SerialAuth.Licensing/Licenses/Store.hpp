// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <optional>
#include <span>
#include <vector>

#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Database/Connection.hpp"
#include "SerialAuth.Licensing/Checks/Request.hpp"
#include "SerialAuth.Licensing/Licenses/License.hpp"

namespace SerialAuth::Licensing::Licenses
{
    class Store
    {
    public:
        explicit Store(Crypto::Hmac hmac);

        std::optional<std::vector<License>> Find(std::span<const Checks::Request> requests);
        bool Activate(std::span<License> licenses, std::span<const Checks::Request> requests);

    private:
        Crypto::Hmac m_hmac;
        Database::Connection m_connection;
    };
}