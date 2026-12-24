// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Messages/Exchange.hpp"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <span>
#include <string_view>

#include "SerialAuth.HTTP/Messages/Request.hpp"
#include "SerialAuth.HTTP/Messages/Status.hpp"

namespace SerialAuth::HTTP::Messages
{
    namespace
    {
        constexpr std::size_t HeadLimit = 16384;
        constexpr std::size_t BodyLimit = 4096;
    }

    std::optional<Exchange> Exchange::Read(std::span<char>& input)
    {
        const std::string_view head(input.data(), std::min(input.size(), HeadLimit));
        std::string_view rest = head;

        const std::optional<Request> request = Request::Parse(rest);
        Exchange exchange;

        if (!request)
        {
            const bool isComplete = head.find("\r\n\r\n") != std::string_view::npos;

            if (!isComplete && head.size() < HeadLimit)
            {
                return std::nullopt;
            }

            exchange.response.status = isComplete ? Status::BadRequest : Status::HeadTooLarge;
            return exchange;
        }

        if (request->hasTransferEncoding)
        {
            exchange.response.status = Status::LengthRequired;
            return exchange;
        }

        if (request->contentLength > BodyLimit)
        {
            exchange.response.status = Status::ContentTooLarge;
            return exchange;
        }

        const std::size_t headSize = head.size() - rest.size();
        const std::size_t size = headSize + request->contentLength;

        if (input.size() < size)
        {
            return std::nullopt;
        }

        exchange.request = *request;
        exchange.request.body = input.subspan(headSize, request->contentLength);

        input = input.subspan(size);
        return exchange;
    }
}