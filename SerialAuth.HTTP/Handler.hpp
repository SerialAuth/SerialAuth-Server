// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <span>

#include "SerialAuth.HTTP/Messages/Exchange.hpp"

namespace SerialAuth::HTTP
{
    class Handler
    {
    public:
        virtual ~Handler() = default;

        virtual void Handle(std::span<Messages::Exchange> exchanges) = 0;
    };
}