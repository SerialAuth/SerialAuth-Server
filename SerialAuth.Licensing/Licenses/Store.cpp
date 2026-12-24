// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Licensing/Licenses/Store.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Database/Queries/Parameters.hpp"
#include "SerialAuth.Database/Queries/Result.hpp"
#include "SerialAuth.Database/Queries/Statement.hpp"
#include "SerialAuth.Encoding/UUID.hpp"
#include "SerialAuth.Licensing/Checks/Request.hpp"
#include "SerialAuth.Licensing/Licenses/Key.hpp"
#include "SerialAuth.Licensing/Licenses/License.hpp"

namespace SerialAuth::Licensing::Licenses
{
    namespace
    {
        constexpr Database::Queries::Statement FindLicenses
        {
            .name = "find",
            .text = "SELECT number, license_id, expires_at, is_bound FROM find_licenses($1, $2, $3)"
        };

        constexpr Database::Queries::Statement ActivateLicense
        {
            .name = "activate",
            .text = "SELECT activate_license($1, $2)"
        };

        constexpr std::array Statements{FindLicenses, ActivateLicense};

        std::optional<std::chrono::sys_seconds> ReadTime(const std::optional<std::uint64_t>& value)
        {
            constexpr std::chrono::sys_days Epoch = std::chrono::January / 1 / 2000;

            if (!value)
            {
                return std::nullopt;
            }

            const std::chrono::microseconds elapsed(static_cast<std::int64_t>(*value));
            return Epoch + std::chrono::floor<std::chrono::seconds>(elapsed);
        }
    }

    Store::Store(Crypto::Hmac hmac)
        : m_hmac(std::move(hmac))
        , m_connection(Statements)
    {}

    std::optional<std::vector<License>> Store::Find(std::span<const Checks::Request> requests)
    {
        std::vector<Encoding::UUID::Bytes> apps;
        std::vector<Crypto::Hmac::Hash> keys;
        std::vector<Crypto::Hmac::Hash> devices;

        for (const Checks::Request& request : requests)
        {
            std::string message = Key::Normalize(request.key);
            const std::optional<Crypto::Hmac::Hash> key = m_hmac.Compute(message);

            message += request.hardwareID;
            const std::optional<Crypto::Hmac::Hash> device = m_hmac.Compute(message);

            if (!key || !device)
            {
                return std::nullopt;
            }

            apps.push_back(request.app);
            keys.push_back(*key);
            devices.push_back(*device);
        }

        Database::Queries::Parameters parameters;

        parameters.Add(apps);
        parameters.Add(keys);
        parameters.Add(devices);

        const std::optional<Database::Queries::Result> result = m_connection.Execute(FindLicenses, parameters);

        if (!result)
        {
            return std::nullopt;
        }

        std::vector<License> licenses;

        for (const auto& [number, licenseID, expires, isBound] : result->rows)
        {
            licenses.push_back
            ({
                .position = number.value_or(1) - 1,
                .id = licenseID.value_or(0),
                .isBound = isBound == 1,
                .expires = ReadTime(expires)
            });
        }

        return licenses;
    }

    bool Store::Activate(License& license, const Checks::Request& request)
    {
        const std::string message = Key::Normalize(request.key) + std::string(request.hardwareID);
        const std::optional<Crypto::Hmac::Hash> device = m_hmac.Compute(message);

        if (!device)
        {
            return false;
        }

        Database::Queries::Parameters parameters;

        parameters.Add(license.id);
        parameters.Add(*device);

        const std::optional<Database::Queries::Result> result = m_connection.Execute(ActivateLicense, parameters);

        if (!result || result->rows.size() != 1)
        {
            return false;
        }

        license.expires = ReadTime(result->rows[0][0]);
        return true;
    }
}