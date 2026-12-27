// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Accounts/Store.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string_view>
#include <utility>

#include "SerialAuth.Accounts/Account.hpp"
#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Database/Queries/Parameters.hpp"
#include "SerialAuth.Database/Queries/Result.hpp"
#include "SerialAuth.Database/Queries/Statement.hpp"

namespace SerialAuth::Accounts
{
    namespace
    {
        constexpr Database::Queries::Statement AccountInsert
        {
            .name = "create",
            .text = "INSERT INTO accounts (email, password_hash) VALUES (lower($1), $2) "
                    "ON CONFLICT (email) DO NOTHING RETURNING id"
        };

        constexpr Database::Queries::Statement AccountSelect
        {
            .name = "find",
            .text = "SELECT id, password_hash FROM accounts WHERE email = lower($1)"
        };

        constexpr Database::Queries::Statement SessionInsert
        {
            .name = "open",
            .text = "INSERT INTO sessions (account_id, token_hash) VALUES ($1, $2)"
        };

        constexpr Database::Queries::Statement SessionSelect
        {
            .name = "session",
            .text = "SELECT account_id FROM sessions WHERE token_hash = $1 AND expires_at > now()"
        };

        constexpr Database::Queries::Statement SessionDelete
        {
            .name = "close",
            .text = "DELETE FROM sessions WHERE token_hash = $1"
        };

        constexpr Database::Queries::Statement AttemptCount
        {
            .name = "count",
            .text = "SELECT count_attempt($1)"
        };

        constexpr Database::Queries::Statement AttemptDelete
        {
            .name = "reset",
            .text = "DELETE FROM attempts WHERE subject_hash = $1"
        };

        constexpr std::string_view Role = "serialauth_management";

        constexpr std::array Statements
        {
            AccountInsert,
            AccountSelect,
            SessionInsert,
            SessionSelect,
            SessionDelete,
            AttemptCount,
            AttemptDelete
        };

        std::optional<Account::ID> ReadID(const Database::Queries::Result& result)
        {
            Account::ID accountID{};

            if (result.rows.empty())
            {
                return accountID;
            }

            const std::string_view value = result.Value(result.rows.front()[0]).value_or("");

            if (value.size() != accountID.size())
            {
                return std::nullopt;
            }

            std::ranges::copy(value, accountID.begin());
            return accountID;
        }
    }

    Store::Store(Crypto::Hmac hmac)
        : m_hmac(std::move(hmac))
        , m_connection(Role, Statements)
    {}

    std::optional<Account::ID> Store::CreateAccount(std::string_view email, std::string_view passwordHash)
    {
        Database::Queries::Parameters parameters;

        parameters.Add(email);
        parameters.Add(passwordHash);

        const std::optional<Database::Queries::Result> result = m_connection.Execute(AccountInsert, parameters);
        return result ? ReadID(*result) : std::nullopt;
    }

    std::optional<Account> Store::FindAccount(std::string_view email)
    {
        Database::Queries::Parameters parameters;
        parameters.Add(email);

        const std::optional<Database::Queries::Result> result = m_connection.Execute(AccountSelect, parameters);
        const std::optional<Account::ID> accountID = result ? ReadID(*result) : std::nullopt;

        if (!accountID)
        {
            return std::nullopt;
        }

        Account account;
        account.id = *accountID;

        if (!result->rows.empty())
        {
            account.passwordHash = result->Value(result->rows.front()[1]).value_or("");
        }

        return account;
    }

    bool Store::OpenSession(std::string_view token, const Account::ID& accountID)
    {
        Database::Queries::Parameters parameters;
        parameters.Add(accountID);

        return Execute(SessionInsert, std::move(parameters), token).has_value();
    }

    std::optional<Account::ID> Store::FindSession(std::string_view token)
    {
        const std::optional<Database::Queries::Result> result = Execute(SessionSelect, {}, token);
        return result ? ReadID(*result) : std::nullopt;
    }

    bool Store::CloseSession(std::string_view token)
    {
        return Execute(SessionDelete, {}, token).has_value();
    }

    std::optional<std::uint64_t> Store::CountAttempt(std::string_view subject)
    {
        const std::optional<Database::Queries::Result> result = Execute(AttemptCount, {}, subject);

        if (!result || result->rows.empty())
        {
            return std::nullopt;
        }

        return result->Numbers(result->rows.front())[0];
    }

    bool Store::ResetAttempts(std::string_view subject)
    {
        return Execute(AttemptDelete, {}, subject).has_value();
    }

    std::optional<Database::Queries::Result> Store::Execute
    (
        const Database::Queries::Statement& statement,
        Database::Queries::Parameters parameters,
        std::string_view secret
    )
    {
        const std::optional<Crypto::Hmac::Hash> hash = m_hmac.Compute(secret);

        if (!hash)
        {
            return std::nullopt;
        }

        parameters.Add(*hash);
        return m_connection.Execute(statement, parameters);
    }
}