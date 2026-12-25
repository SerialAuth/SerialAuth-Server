// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <span>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.HTTP/Messages/Exchange.hpp"

namespace SerialAuth::Management
{
    class Router final : public HTTP::Handler
    {
    public:
        void Handle(std::span<HTTP::Messages::Exchange> exchanges) override;
    };
}