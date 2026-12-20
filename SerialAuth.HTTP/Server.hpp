// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <thread>
#include <vector>

namespace SerialAuth::HTTP
{
    class Server
    {
    public:
        explicit Server(int listener);

    private:
        std::vector<std::jthread> m_workers;
    };
}