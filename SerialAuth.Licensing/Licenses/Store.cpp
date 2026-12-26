// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Licensing/Licenses/Store.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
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

        constexpr Database::Queries::Statement ActivateLicenses
        {
            .name = "activate",
            .text = "SELECT activate_license(unnest($1::bigint[]), unnest($2::uuid[]))"
        };

        constexpr std::string_view Role = "serialauth";
        constexpr std::array Statements{FindLicenses, ActivateLicenses};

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
        , m_connection(Role, Statements)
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

        for (const Database::Queries::Result::Row& row : result->rows)
        {
            const auto [number, licenseID, expires, isBound] = result->Numbers(row);
            const std::size_t position = number.value_or(0) - 1;

            if (position >= requests.size())
            {
                return std::nullopt;
            }

            licenses.push_back
            ({
                .position = position,
                .id = licenseID.value_or(0),
                .isBound = isBound == 1,
                .expires = ReadTime(expires)
            });
        }

        return licenses;
    }

    bool Store::Activate(std::span<License> licenses, std::span<const Checks::Request> requests)
    {
        std::ranges::stable_sort(licenses, {}, &License::id);

        std::vector<std::uint64_t> ids;
        std::vector<Crypto::Hmac::Hash> devices;

        for (const License& license : licenses)
        {
            const Checks::Request& request = requests[license.position];
            const std::string message = Key::Normalize(request.key) + std::string(request.hardwareID);
            const std::optional<Crypto::Hmac::Hash> device = m_hmac.Compute(message);

            if (!device)
            {
                return false;
            }

            ids.push_back(license.id);
            devices.push_back(*device);
        }

        Database::Queries::Parameters parameters;

        parameters.Add(ids);
        parameters.Add(devices);

        const std::optional<Database::Queries::Result> result = m_connection.Execute(ActivateLicenses, parameters);

        if (!result || result->rows.size() != licenses.size())
        {
            return false;
        }

        for (std::size_t index = 0; index < licenses.size(); ++index)
        {
            licenses[index].expires = ReadTime(result->Numbers(result->rows[index])[0]);
        }

        return true;
    }
}