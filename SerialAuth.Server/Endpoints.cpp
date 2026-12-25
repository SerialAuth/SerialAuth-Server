// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Server/Endpoints.hpp"

#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "SerialAuth.Crypto/Signer.hpp"
#include "SerialAuth.Encoding/Hex.hpp"
#include "SerialAuth.HTTP/Messages/Exchange.hpp"
#include "SerialAuth.HTTP/Messages/Response.hpp"
#include "SerialAuth.HTTP/Messages/Status.hpp"
#include "SerialAuth.Licensing/Checks/Request.hpp"
#include "SerialAuth.Licensing/Checks/Response.hpp"
#include "SerialAuth.Server/Credentials.hpp"

namespace SerialAuth::Server
{
    Endpoints::Endpoints(Credentials credentials)
        : m_checker(std::move(credentials.hmac))
        , m_signer(std::move(credentials.signer))
        , m_keyID(Encoding::Hex::Encode(m_signer.KeyID()))
    {}

    void Endpoints::Handle(std::span<HTTP::Messages::Exchange> exchanges)
    {
        std::vector<std::string> messages;
        std::vector<Licensing::Checks::Request> checks;
        std::vector<HTTP::Messages::Response*> responses;

        for (auto& [request, response] : exchanges)
        {
            if (request.method == "GET" && request.target == "/status")
            {
                response.status = HTTP::Messages::Status::Success;
                response.headers = {{"Content-Type", "application/json"}};
                response.body = R"({"status": "ok"})";
            }

            if (request.method != "POST" || request.target != "/v1/check")
            {
                continue;
            }

            std::string message(request.target);
            message.append("\n").append(request.body.begin(), request.body.end()).append("\n");

            const std::optional<Licensing::Checks::Request> check = Licensing::Checks::Request::Parse(request.body);

            if (!check)
            {
                response.status = HTTP::Messages::Status::BadRequest;
                continue;
            }

            messages.push_back(std::move(message));
            checks.push_back(*check);
            responses.push_back(&response);
        }

        if (checks.empty())
        {
            return;
        }

        const std::vector<Licensing::Checks::Response> results = m_checker.Check(checks);

        for (std::size_t index = 0; index < results.size(); ++index)
        {
            HTTP::Messages::Response& response = *responses[index];
            std::string body = results[index].Format(m_keyID);
            const std::optional<Crypto::Signer::Signature> signature = m_signer.Sign(messages[index] + body);

            if (!signature)
            {
                response.status = HTTP::Messages::Status::InternalError;
                continue;
            }

            response.status = HTTP::Messages::Status::Success;
            response.headers = {{"Content-Type", "application/json"}, {"Signature", Encoding::Hex::Encode(*signature)}};
            response.body = std::move(body);
        }
    }
}