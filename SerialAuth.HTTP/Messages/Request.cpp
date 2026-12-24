// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Messages/Request.hpp"

#include <algorithm>
#include <charconv>
#include <optional>
#include <string_view>
#include <system_error>

#include "SerialAuth.HTTP/Messages/Field.hpp"

namespace SerialAuth::HTTP::Messages
{
    namespace
    {
        constexpr std::string_view Version = " HTTP/1.1\r\n";
    }

    std::optional<Request> Request::Parse(std::string_view& input)
    {
        const auto isVisible = [](char symbol) { return symbol > ' ' && symbol <= '~'; };
        Request request;

        request.method = std::string_view(input.begin(), std::ranges::find_if_not(input, isVisible));
        input.remove_prefix(request.method.size());

        if (request.method.empty() || !input.starts_with(' '))
        {
            return std::nullopt;
        }

        input.remove_prefix(1);

        request.target = std::string_view(input.begin(), std::ranges::find_if_not(input, isVisible));
        input.remove_prefix(request.target.size());

        if (request.target.empty() || !input.starts_with(Version))
        {
            return std::nullopt;
        }

        input.remove_prefix(Version.size());
        request.isKeptAlive = true;
        bool hasContentLength = false;

        while (!input.starts_with("\r\n"))
        {
            const std::optional<Field> field = Field::Parse(input);

            if (!field)
            {
                return std::nullopt;
            }

            if (field->Is("content-length"))
            {
                const std::string_view digits = field->value;
                const auto [end, error] = std::from_chars(digits.begin(), digits.end(), request.contentLength);

                if (hasContentLength || error != std::errc() || end != digits.end())
                {
                    return std::nullopt;
                }

                hasContentLength = true;
            }
            else if (field->Is("transfer-encoding"))
            {
                request.hasTransferEncoding = true;
            }
            else if (field->Is("connection") && field->value != "keep-alive")
            {
                request.isKeptAlive = false;
            }
        }

        input.remove_prefix(2);
        return request;
    }
}