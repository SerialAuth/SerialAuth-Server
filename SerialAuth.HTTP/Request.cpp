// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Request.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <optional>
#include <string_view>
#include <system_error>

namespace SerialAuth::HTTP
{
    namespace
    {
        bool EqualsIgnoreCase(std::string_view text, std::string_view lowercase)
        {
            return std::ranges::equal
            (
                text,
                lowercase,
                [](char left, char right) { return (left >= 'A' && left <= 'Z' ? left + ('a' - 'A') : left) == right; }
            );
        }
    }

    std::optional<Request> Request::Parse(std::string_view head)
    {
        const std::size_t lineEnd = head.find("\r\n");
        const std::string_view line = head.substr(0, lineEnd);
        const std::size_t methodEnd = line.find(' ');
        const std::size_t targetEnd = line.rfind(' ');

        if (
            lineEnd == std::string_view::npos
            || methodEnd == std::string_view::npos
            || methodEnd == 0
            || targetEnd <= methodEnd + 1
            || line.substr(targetEnd + 1) != "HTTP/1.1"
           )
        {
            return std::nullopt;
        }

        Request request
        {
            .method = line.substr(0, methodEnd),
            .target = line.substr(methodEnd + 1, targetEnd - methodEnd - 1)
        };

        if (request.target.find(' ') != std::string_view::npos)
        {
            return std::nullopt;
        }

        bool hasLength = false;
        std::size_t position = lineEnd + 2;

        while (true)
        {
            const std::size_t end = head.find("\r\n", position);

            if (end == std::string_view::npos)
            {
                return std::nullopt;
            }

            if (end == position)
            {
                return request;
            }

            const std::string_view field = head.substr(position, end - position);
            const std::size_t colon = field.find(':');
            const std::string_view name = field.substr(0, colon);

            if (colon == std::string_view::npos || colon == 0 || name.find_first_of(" \t") != std::string_view::npos)
            {
                return std::nullopt;
            }

            std::string_view value = field.substr(colon + 1);

            while (value.starts_with(' ') || value.starts_with('\t'))
            {
                value.remove_prefix(1);
            }

            while (value.ends_with(' ') || value.ends_with('\t'))
            {
                value.remove_suffix(1);
            }

            if (EqualsIgnoreCase(name, "content-length"))
            {
                std::size_t length = 0;
                const auto [parsed, error] = std::from_chars(value.begin(), value.end(), length);

                if (error != std::errc() || parsed != value.end() || (hasLength && length != request.contentLength))
                {
                    return std::nullopt;
                }

                request.contentLength = length;
                hasLength = true;
            }
            else if (EqualsIgnoreCase(name, "transfer-encoding"))
            {
                request.hasTransferEncoding = true;
            }
            else if (EqualsIgnoreCase(name, "connection") && EqualsIgnoreCase(value, "close"))
            {
                request.isKeptAlive = false;
            }

            position = end + 2;
        }
    }
}