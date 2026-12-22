// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Connection.hpp"

#include <array>
#include <charconv>
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.HTTP/Request.hpp"
#include "SerialAuth.HTTP/Response.hpp"

namespace SerialAuth::HTTP
{
    namespace
    {
        constexpr std::size_t HeadLimit = 16384;
        constexpr std::size_t BodyLimit = 4096;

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

        constexpr std::string_view ContentTooLarge =
            "HTTP/1.1 413 Content Too Large\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n"
            "\r\n";

        constexpr std::string_view HeadTooLarge =
            "HTTP/1.1 431 Request Header Fields Too Large\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n"
            "\r\n";
    }

    bool Connection::Receive(std::span<char> input, Handler& handler, std::string& output)
    {
        const bool isBuffered = !m_pending.empty();

        if (isBuffered)
        {
            m_pending.append(input.data(), input.size());
            input = m_pending;
        }

        while (true)
        {
            const std::string_view text(input.data(), input.size());
            const std::size_t headEnd = text.find("\r\n\r\n");
            const std::size_t headSize = headEnd == std::string_view::npos ? text.size() : headEnd + 4;

            if (headSize > HeadLimit)
            {
                output.append(HeadTooLarge);
                return false;
            }

            if (headEnd == std::string_view::npos)
            {
                break;
            }

            const std::optional<Request> request = Request::Parse(text.substr(0, headSize));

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

            if (request->contentLength > BodyLimit)
            {
                output.append(ContentTooLarge);
                return false;
            }

            if (input.size() - headSize < request->contentLength)
            {
                break;
            }

            const Response response = handler.Handle(*request, input.subspan(headSize, request->contentLength));
            input = input.subspan(headSize + request->contentLength);
            std::array<char, 20> length{};
            const std::to_chars_result written = std::to_chars
            (
                length.data(),
                length.data() + length.size(),
                response.body.size()
            );
            output.append("HTTP/1.1 ");
            output.append(response.status);
            output.append("\r\n");
            output.append(response.headers);
            output.append("Content-Length: ");
            output.append(length.data(), written.ptr);
            output.append(request->isKeptAlive ? "\r\n\r\n" : "\r\nConnection: close\r\n\r\n");
            output.append(response.body);

            if (!request->isKeptAlive)
            {
                return false;
            }
        }

        if (isBuffered)
        {
            m_pending.erase(0, m_pending.size() - input.size());
        }
        else
        {
            m_pending.assign(input.data(), input.size());
        }

        return true;
    }
}