// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace SerialAuth::HTTP
{
    class Connection
    {
    public:
        bool Receive(std::string_view input, std::string& output);

    private:
        std::string m_pending;
        std::size_t m_bodyLeft = 0;
    };
}