// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Licensing/Checks/Response.hpp"

#include <chrono>
#include <optional>
#include <string>
#include <string_view>

#include "SerialAuth.Encoding/Timestamp.hpp"
#include "SerialAuth.JSON/Writer.hpp"

namespace SerialAuth::Licensing::Checks
{
    namespace
    {
        constexpr std::string_view Algorithm = "ES256";
    }

    std::string Response::Format(std::string_view keyID) const
    {
        std::optional<std::string> expiry;

        if (expires)
        {
            expiry = Encoding::Timestamp::Format(*expires);
        }

        return JSON::Writer::WriteObject
        ({
            {"status", status},
            {"expires", expiry},
            {"time", Encoding::Timestamp::Format(std::chrono::floor<std::chrono::seconds>(time))},
            {"alg", Algorithm},
            {"kid", keyID}
        });
    }
}