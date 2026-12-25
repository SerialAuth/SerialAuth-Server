// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Licensing/Checker.hpp"

#include <algorithm>
#include <chrono>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "SerialAuth.Crypto/Hmac.hpp"
#include "SerialAuth.Licensing/Checks/Request.hpp"
#include "SerialAuth.Licensing/Checks/Response.hpp"
#include "SerialAuth.Licensing/Checks/Status.hpp"
#include "SerialAuth.Licensing/Licenses/License.hpp"

namespace SerialAuth::Licensing
{
    Checker::Checker(Crypto::Hmac hmac)
        : m_store(std::move(hmac))
    {}

    std::vector<Checks::Response> Checker::Check(std::span<const Checks::Request> requests)
    {
        std::optional<std::vector<Licenses::License>> licenses = m_store.Find(requests);
        const std::string_view status = licenses ? Checks::Status::Invalid : Checks::Status::Unavailable;
        std::vector<Checks::Response> responses(requests.size(), {.status = status, .expires = std::nullopt});

        if (!licenses)
        {
            return responses;
        }

        const std::chrono::system_clock::time_point start = std::chrono::system_clock::now();

        const auto isDecided = [start](const Licenses::License& license)
        {
            return license.expires && (license.isBound || *license.expires <= start);
        };

        const std::span<Licenses::License> pending(std::ranges::stable_partition(*licenses, isDecided));
        const bool isAvailable = pending.empty() || m_store.Activate(pending, requests);
        const std::chrono::system_clock::time_point now = std::chrono::system_clock::now();

        for (const Licenses::License& license : *licenses)
        {
            Checks::Response& response = responses[license.position];
            response.time = now;

            if (!isAvailable && !isDecided(license))
            {
                response.status = Checks::Status::Unavailable;
                continue;
            }

            if (license.expires && *license.expires <= now)
            {
                response.status = Checks::Status::Expired;
                continue;
            }

            response.status = license.expires ? Checks::Status::Valid : Checks::Status::DeviceLimit;
            response.expires = license.expires;
        }

        return responses;
    }
}