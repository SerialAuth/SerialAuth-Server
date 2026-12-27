// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Accounts/Authenticator.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "SerialAuth.Accounts/Account.hpp"
#include "SerialAuth.Accounts/Outcome.hpp"
#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Crypto/Random.hpp"
#include "SerialAuth.Encoding/Hex.hpp"

namespace SerialAuth::Accounts
{
    namespace
    {
        constexpr std::size_t EmailLimit = 254;
        constexpr std::size_t PasswordMinimum = 12;
        constexpr std::size_t PasswordLimit = 256;
        constexpr std::size_t TokenSize = 32;

        constexpr std::uint64_t RegistrationLimit = 3;
        constexpr std::uint64_t AddressLimit = 15;
        constexpr std::uint64_t AccountLimit = 5;

        constexpr std::array<std::string_view, 12> Providers
        {
            "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "icloud.com", "yahoo.com",
            "gmx.de", "gmx.net", "web.de", "t-online.de", "freenet.de"
        };

        bool IsEmail(std::string_view email)
        {
            const auto isPlain = [](char symbol) { return symbol > ' ' && symbol <= '~'; };

            return std::ranges::all_of(email, isPlain)
                && std::ranges::count(email, '@') == 1
                && !email.starts_with('@')
                && !email.ends_with('@')
                && email.size() <= EmailLimit;
        }

        std::size_t Length(std::string_view password)
        {
            const auto isStart = [](char byte) { return (static_cast<std::uint8_t>(byte) & 0xC0U) != 0x80U; };
            return static_cast<std::size_t>(std::ranges::count_if(password, isStart));
        }

        std::string Lower(std::string_view text)
        {
            std::string lowered(text);

            for (char& symbol : lowered)
            {
                symbol = symbol >= 'A' && symbol <= 'Z' ? static_cast<char>(symbol - 'A' + 'a') : symbol;
            }

            return lowered;
        }

        std::string Secret()
        {
            std::array<std::uint8_t, TokenSize> bytes{};
            return Crypto::Random::Fill(bytes) ? Encoding::Hex::Encode(bytes) : std::string();
        }
    }

    Authenticator::Authenticator(Crypto::Hmac hmac)
        : m_store(std::move(hmac))
        , m_decoy(m_password.Hash(Secret()).value_or(""))
    {}

    Outcome Authenticator::Register(std::string_view email, std::string_view password, std::string_view address)
    {
        const std::size_t length = Length(password);
        const std::string_view provider = email.substr(email.find('@') + 1);

        const bool isAllowed = IsEmail(email)
                            && email.find('+') == std::string_view::npos
                            && std::ranges::find(Providers, Lower(provider)) != Providers.end();

        if (!isAllowed || length < PasswordMinimum || length > PasswordLimit)
        {
            return Outcome::Invalid;
        }

        const Outcome attempt = Count("register " + std::string(address), RegistrationLimit);

        if (attempt != Outcome::Success)
        {
            return attempt;
        }

        const std::optional<std::string> hash = m_password.Hash(password);
        const std::optional<Account::ID> accountID = hash ? m_store.CreateAccount(email, *hash) : std::nullopt;

        if (!accountID)
        {
            return Outcome::Unavailable;
        }

        return *accountID == Account::ID{} ? Outcome::Taken : Outcome::Success;
    }

    std::pair<Outcome, std::string> Authenticator::SignIn
    (
        std::string_view email,
        std::string_view password,
        std::string_view address
    )
    {
        if (!IsEmail(email) || Length(password) > PasswordLimit)
        {
            return { Outcome::Refused, {} };
        }

        const std::string subject = "account " + Lower(email);
        Outcome attempt = Count("address " + std::string(address), AddressLimit);

        if (attempt == Outcome::Success)
        {
            attempt = Count(subject, AccountLimit);
        }

        if (attempt != Outcome::Success)
        {
            return { attempt, {} };
        }

        const std::optional<Account> account = m_store.FindAccount(email);

        if (!account)
        {
            return { Outcome::Unavailable, {} };
        }

        const bool isKnown = account->id != Account::ID{};
        const bool isRight = m_password.Verify(password, isKnown ? account->passwordHash : m_decoy);

        if (!isKnown || !isRight)
        {
            return { Outcome::Refused, {} };
        }

        std::string token = Secret();
        const bool isOpen = !token.empty() && m_store.ResetAttempts(subject) && m_store.OpenSession(token, account->id);

        if (!isOpen)
        {
            return { Outcome::Unavailable, {} };
        }

        return { Outcome::Success, std::move(token) };
    }

    std::optional<Account::ID> Authenticator::Authenticate(std::string_view token)
    {
        return m_store.FindSession(token);
    }

    bool Authenticator::SignOut(std::string_view token)
    {
        return m_store.CloseSession(token);
    }

    Outcome Authenticator::Count(std::string_view subject, std::uint64_t limit)
    {
        const std::optional<std::uint64_t> tries = m_store.CountAttempt(subject);

        if (!tries)
        {
            return Outcome::Unavailable;
        }

        return *tries > limit ? Outcome::Limited : Outcome::Success;
    }
}