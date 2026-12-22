// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <span>
#include <string>

#include "SerialAuth.HTTP/Handler.hpp"

namespace SerialAuth::HTTP
{
    class Connection
    {
    public:
        bool Receive(std::span<char> input, Handler& handler, std::string& output);

    private:
        std::string m_pending;
    };
}