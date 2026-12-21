// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Connection.hpp"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

#include "SerialAuth.HTTP/Request.hpp"

namespace SerialAuth::HTTP
{
    namespace
    {
        constexpr std::size_t HeadLimit = 16384;

        constexpr std::string_view Status =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 15\r\n"
            "\r\n"
            "{\"status\":\"ok\"}";

        constexpr std::string_view StatusClosing =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 15\r\n"
            "Connection: close\r\n"
            "\r\n"
            "{\"status\":\"ok\"}";

        constexpr std::string_view NotFound =
            "HTTP/1.1 404 Not Found\r\n"
            "Content-Length: 0\r\n"
            "\r\n";

        constexpr std::string_view NotFoundClosing =
            "HTTP/1.1 404 Not Found\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n"
            "\r\n";

        constexpr std::string_view BadRequest =
            "HTTP/1.1 400 Bad Request\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n"
            "\r\n";

        constexpr std::string_view LengthRequired =
            "HTTP/1.1 411 Length Required\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n"
            "\r\n";

        constexpr std::string_view HeadTooLarge =
            "HTTP/1.1 431 Request Header Fields Too Large\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n"
            "\r\n";
    }

    bool Connection::Receive(std::string_view input, std::string& output)
    {
        const bool isBuffered = !m_pending.empty();

        if (isBuffered)
        {
            input = m_pending.append(input);
        }

        while (true)
        {
            const std::size_t skipped = std::min(m_bodyLeft, input.size());
            input.remove_prefix(skipped);
            m_bodyLeft -= skipped;

            if (m_bodyLeft > 0)
            {
                break;
            }

            const std::size_t headEnd = input.find("\r\n\r\n");
            const std::size_t headSize = headEnd == std::string_view::npos ? input.size() : headEnd;

            if (headSize >= HeadLimit)
            {
                output.append(HeadTooLarge);
                return false;
            }

            if (headEnd == std::string_view::npos)
            {
                break;
            }

            const std::optional<Request> request = Request::Parse(input.substr(0, headEnd + 4));
            input.remove_prefix(headEnd + 4);

            if (!request)
            {
                output.append(BadRequest);
                return false;
            }

            if (request->hasTransferEncoding)
            {
                output.append(LengthRequired);
                return false;
            }

            const bool isStatusRequest = request->method == "GET" && request->target == "/status";

            if (!request->isKeptAlive)
            {
                output.append(isStatusRequest ? StatusClosing : NotFoundClosing);
                return false;
            }

            output.append(isStatusRequest ? Status : NotFound);
            m_bodyLeft = request->contentLength;
        }

        if (isBuffered)
        {
            m_pending.erase(0, m_pending.size() - input.size());
        }
        else
        {
            m_pending.assign(input);
        }

        return true;
    }
}