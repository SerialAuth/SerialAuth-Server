// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Licensing/Checks/Request.hpp"

#include <cstddef>
#include <optional>
#include <span>
#include <string_view>

#include "SerialAuth.Encoding/UUID.hpp"
#include "SerialAuth.JSON/Reader.hpp"

namespace SerialAuth::Licensing::Checks
{
    namespace
    {
        constexpr std::size_t HardwareLimit = 256;
        constexpr std::size_t NonceMinimum = 16;
    }

    std::optional<Request> Request::Parse(std::span<char> json)
    {
        Request request{};
        std::string_view app;
        std::string_view nonce;

        const bool isRead = JSON::Reader(json).ReadObject
        ({
            {"app", app},
            {"key", request.key},
            {"hwid", request.hardwareID},
            {"nonce", nonce}
        });

        const std::optional<Encoding::UUID::Bytes> appID = Encoding::UUID::Parse(app);
        const bool isHardwareValid = !request.hardwareID.empty() && request.hardwareID.size() <= HardwareLimit;
        const bool isNonceValid = nonce.size() >= NonceMinimum;

        if (!isRead || !appID || !isHardwareValid || !isNonceValid)
        {
            return std::nullopt;
        }

        request.app = *appID;
        return request;
    }
}