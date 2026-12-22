// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <span>

#include "SerialAuth.HTTP/Request.hpp"
#include "SerialAuth.HTTP/Response.hpp"

namespace SerialAuth::HTTP
{
    class Handler
    {
    public:
        Handler() = default;
        Handler(const Handler&) = delete;
        Handler(Handler&&) = delete;
        Handler& operator=(const Handler&) = delete;
        Handler& operator=(Handler&&) = delete;
        virtual ~Handler() = default;

        virtual Response Handle(const Request& request, std::span<char> body) = 0;
    };
}