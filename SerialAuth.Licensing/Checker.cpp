// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Licensing/Checker.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Crypto/Signer.hpp"
#include "SerialAuth.Database/Connection.hpp"
#include "SerialAuth.Database/Result.hpp"
#include "SerialAuth.Encoding/Hex.hpp"
#include "SerialAuth.JSON/Object.hpp"
#include "SerialAuth.Licensing/Key.hpp"

namespace SerialAuth::Licensing
{
    namespace
    {
        constexpr std::string_view Lookup =
            "SELECT l.id, l.max_devices IS NULL OR d.license_id IS NOT NULL, l.activated_at IS NULL, "
            "coalesce(l.activated_at + l.duration > now(), true), "
            "to_char((l.activated_at + l.duration) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') "
            "FROM licenses l LEFT JOIN devices d ON d.license_id = l.id AND d.hwid_hash = $3 "
            "WHERE l.app_id = CASE WHEN $1 ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' THEN $1::uuid END "
            "AND l.key_hash = $2";

        constexpr std::string_view Lock = "SELECT 1 FROM licenses WHERE id = $1 FOR UPDATE";

        constexpr std::string_view Bind =
            "INSERT INTO devices (license_id, hwid_hash) SELECT $1, $2 FROM licenses "
            "WHERE id = $1 AND max_devices > (SELECT count(*) FROM devices WHERE license_id = $1) "
            "ON CONFLICT DO NOTHING";

        constexpr std::string_view Activate =
            "UPDATE licenses SET activated_at = coalesce(activated_at, now()) WHERE id = $1 "
            "AND (max_devices IS NULL OR EXISTS (SELECT 1 FROM devices WHERE license_id = $1 AND hwid_hash = $2)) "
            "RETURNING to_char((activated_at + duration) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";

        constexpr std::string_view Algorithm = "ES256";
        constexpr std::string_view KeyID = "1";
        constexpr std::size_t HardwareLimit = 256;
        constexpr std::size_t NonceLimit = 64;
    }

    Checker::Checker(Database::Connection connection, Crypto::Hmac hmac, Crypto::Signer signer)
        : m_connection(std::move(connection))
        , m_hmac(std::move(hmac))
        , m_signer(std::move(signer))
    {}

    std::optional<Checker> Checker::Create
    (
        std::span<const std::uint8_t, 32> hmacSecret,
        std::span<const std::uint8_t, 32> signerSecret
    )
    {
        std::optional<Database::Connection> connection = Database::Connection::Open();
        std::optional<Crypto::Hmac> hmac = Crypto::Hmac::Create(hmacSecret);
        std::optional<Crypto::Signer> signer = Crypto::Signer::Create(signerSecret);

        if (!connection || !hmac || !signer)
        {
            return std::nullopt;
        }

        return Checker(std::move(*connection), std::move(*hmac), std::move(*signer));
    }

    std::optional<std::array<std::uint8_t, 64>> Checker::Check(std::span<char> request, std::string& response)
    {
        const std::optional<JSON::Object> object = JSON::Object::Parse(request);

        if (!object)
        {
            return std::nullopt;
        }

        const std::optional<std::string_view> app = object->String("app");
        const std::optional<std::string_view> key = object->String("key");
        const std::optional<std::string_view> hardwareID = object->String("hwid");
        const std::optional<std::string_view> nonce = object->String("nonce");

        if (
            !app
            || !key
            || !hardwareID
            || !nonce
            || hardwareID->empty()
            || hardwareID->size() > HardwareLimit
            || nonce->empty()
            || nonce->size() > NonceLimit
           )
        {
            return std::nullopt;
        }

        const std::optional<std::array<char, 25>> symbols = Key::Normalize(*key);
        std::string keyHash = "\\x";
        std::string hardwareHash = "\\x";
        std::optional<Database::Result> found;

        if (symbols)
        {
            const std::string_view symbolText{symbols->data(), symbols->size()};
            std::string hardwareInput(symbolText);
            hardwareInput.append(*hardwareID);
            const std::optional<std::array<std::uint8_t, 16>> keyDigest = m_hmac.Compute(symbolText);
            const std::optional<std::array<std::uint8_t, 16>> hardwareDigest = m_hmac.Compute(hardwareInput);

            if (keyDigest && hardwareDigest)
            {
                Encoding::Hex::Append(keyHash, *keyDigest);
                Encoding::Hex::Append(hardwareHash, *hardwareDigest);
                found = m_connection.Execute(Lookup, {*app, keyHash, hardwareHash});
            }
        }

        std::string_view status = "invalid";
        std::optional<std::string_view> expires;
        std::optional<Database::Result> activated;

        if (symbols && !found)
        {
            status = "unavailable";
        }
        else if (found && found->RowCount() == 1)
        {
            const std::string_view licenseID = found->Value(0, 0).value_or("");
            const bool isKnown = found->Value(0, 1) == "t";
            const bool isNew = found->Value(0, 2) == "t";
            const bool isRunning = found->Value(0, 3) == "t";

            if (!isRunning)
            {
                status = "expired";
            }
            else if (isKnown && !isNew)
            {
                status = "valid";
                expires = found->Value(0, 4);
            }
            else
            {
                if (isKnown)
                {
                    activated = m_connection.Execute(Activate, {licenseID, hardwareHash});
                }
                else
                {
                    const bool isLocked = m_connection.Execute("BEGIN", {})
                                          && m_connection.Execute(Lock, {licenseID})
                                          && m_connection.Execute(Bind, {licenseID, hardwareHash});
                    activated = isLocked ? m_connection.Execute(Activate, {licenseID, hardwareHash}) : std::nullopt;

                    if (!activated || !m_connection.Execute("COMMIT", {}))
                    {
                        m_connection.Execute("ROLLBACK", {});
                        activated.reset();
                    }
                }

                if (!activated)
                {
                    status = "unavailable";
                }
                else if (activated->RowCount() == 1)
                {
                    status = "valid";
                    expires = activated->Value(0, 0);
                }
                else
                {
                    status = "limit";
                }
            }
        }

        const std::size_t start = response.size();

        if (expires)
        {
            JSON::Object::Append
            (
                response,
                {{"status", status}, {"expires", *expires}, {"nonce", *nonce}, {"alg", Algorithm}, {"kid", KeyID}}
            );
        }
        else
        {
            JSON::Object::Append(response, {{"status", status}, {"nonce", *nonce}, {"alg", Algorithm}, {"kid", KeyID}});
        }

        return m_signer.Sign(std::string_view{response}.substr(start));
    }
}