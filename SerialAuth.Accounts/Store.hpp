// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

#include "SerialAuth.Accounts/Account.hpp"
#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Database/Connection.hpp"
#include "SerialAuth.Database/Queries/Parameters.hpp"
#include "SerialAuth.Database/Queries/Result.hpp"
#include "SerialAuth.Database/Queries/Statement.hpp"

namespace SerialAuth::Accounts
{
    class Store
    {
    public:
        explicit Store(Crypto::Hmac hmac);

        std::optional<Account::ID> CreateAccount(std::string_view email, std::string_view passwordHash);
        std::optional<Account> FindAccount(std::string_view email);

        bool OpenSession(std::string_view token, const Account::ID& accountID);
        std::optional<Account::ID> FindSession(std::string_view token);
        bool CloseSession(std::string_view token);

        std::optional<std::uint64_t> CountAttempt(std::string_view subject);
        bool ResetAttempts(std::string_view subject);

    private:
        std::optional<Database::Queries::Result> Execute
        (
            const Database::Queries::Statement& statement,
            Database::Queries::Parameters parameters,
            std::string_view secret
        );

        Crypto::Hmac m_hmac;
        Database::Connection m_connection;
    };
}