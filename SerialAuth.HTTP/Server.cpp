// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Server.hpp"

#include <functional>
#include <memory>
#include <span>
#include <thread>
#include <vector>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.HTTP/Network/Worker.hpp"
#include "SerialAuth.System/Descriptor.hpp"

namespace SerialAuth::HTTP
{
    void Server::Run
    (
        const System::Descriptor& listener,
        const System::Descriptor& shutdown,
        std::span<const std::unique_ptr<Handler>> handlers
    )
    {
        std::vector<std::jthread> workers;

        for (const std::unique_ptr<Handler>& handler : handlers)
        {
            workers.emplace_back
            (
                Network::Worker::Run,
                std::cref(listener),
                std::cref(shutdown),
                std::ref(*handler),
                handlers.size()
            );
        }
    }
}