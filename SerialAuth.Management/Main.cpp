// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include <memory>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.HTTP/Service.hpp"
#include "SerialAuth.Management/Router.hpp"
#include "SerialAuth.System/Descriptor.hpp"

int main()
{
    using namespace SerialAuth;

    const auto createRouter = [](const System::Descriptor&) -> std::unique_ptr<HTTP::Handler>
    {
        return std::make_unique<Management::Router>();
    };

    return HTTP::Service::Run(createRouter);
}