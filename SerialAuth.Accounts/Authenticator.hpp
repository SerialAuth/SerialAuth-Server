// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "SerialAuth.Accounts/Account.hpp"
#include "SerialAuth.Accounts/Outcome.hpp"
#include "SerialAuth.Accounts/Store.hpp"
#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Crypto/Password.hpp"

namespace SerialAuth::Accounts
{
    class Authenticator
    {
    public:
        explicit Authenticator(Crypto::Hmac hmac);

        Outcome Register(std::string_view email, std::string_view password, std::string_view address);

        std::pair<Outcome, std::string> SignIn
        (
            std::string_view email,
            std::string_view password,
            std::string_view address
        );

        std::optional<Account::ID> Authenticate(std::string_view token);
        bool SignOut(std::string_view token);

    private:
        Outcome Count(std::string_view subject, std::uint64_t limit);

        Store m_store;
        Crypto::Password m_password;
        std::string m_decoy;
    };
}