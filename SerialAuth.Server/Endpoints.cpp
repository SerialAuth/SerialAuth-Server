// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Server/Endpoints.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include "SerialAuth.Encoding/Hex.hpp"
#include "SerialAuth.HTTP/Request.hpp"
#include "SerialAuth.HTTP/Response.hpp"
#include "SerialAuth.Licensing/Checker.hpp"

namespace SerialAuth::Server
{
    namespace
    {
        constexpr std::string_view JSONContentType = "Content-Type: application/json\r\n";

        constexpr HTTP::Response BadRequest{.status = "400 Bad Request", .headers = "", .body = ""};
        constexpr HTTP::Response Status{.status = "200 OK", .headers = JSONContentType, .body = R"({"status": "ok"})"};
        constexpr HTTP::Response NotFound{.status = "404 Not Found", .headers = "", .body = ""};
    }

    Endpoints::Endpoints(Licensing::Checker checker)
        : m_checker(std::move(checker))
    {}

    HTTP::Response Endpoints::Handle(const HTTP::Request& request, std::span<char> body)
    {
        if (request.method == "POST" && request.target == "/v1/check")
        {
            m_body.clear();
            const std::optional<std::array<std::uint8_t, 64>> signature = m_checker.Check(body, m_body);

            if (!signature)
            {
                return BadRequest;
            }

            m_headers.assign(JSONContentType);
            m_headers.append("Signature: ");
            Encoding::Hex::Append(m_headers, *signature);
            m_headers.append("\r\n");
            return { .status = "200 OK", .headers = m_headers, .body = m_body };
        }

        if (request.method == "GET" && request.target == "/status")
        {
            return Status;
        }

        return NotFound;
    }
}