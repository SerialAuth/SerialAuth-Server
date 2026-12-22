// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <memory>
#include <thread>
#include <vector>

#include "SerialAuth.HTTP/Handler.hpp"

namespace SerialAuth::HTTP
{
    class Server
    {
    public:
        Server(int listener, std::vector<std::unique_ptr<Handler>> handlers);

    private:
        std::vector<std::unique_ptr<Handler>> m_handlers;
        std::vector<std::jthread> m_workers;
    };
}