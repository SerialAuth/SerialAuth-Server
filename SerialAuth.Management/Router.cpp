// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Management/Router.hpp"

#include <span>

#include "SerialAuth.HTTP/Messages/Exchange.hpp"
#include "SerialAuth.HTTP/Messages/Status.hpp"

namespace SerialAuth::Management
{
    void Router::Handle(std::span<HTTP::Messages::Exchange> exchanges)
    {
        for (auto& [request, response] : exchanges)
        {
            if (request.method == "GET" && request.target == "/api/status")
            {
                response.status = HTTP::Messages::Status::Success;
                response.headers = {{"Content-Type", "application/json"}};
                response.body = R"({"status": "ok"})";
            }
        }
    }
}