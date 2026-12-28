// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include <memory>
#include <optional>
#include <utility>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.HTTP/Service.hpp"
#include "SerialAuth.Logging/Level.hpp"
#include "SerialAuth.Logging/Log.hpp"
#include "SerialAuth.Server/Credentials.hpp"
#include "SerialAuth.Server/Endpoints.hpp"
#include "SerialAuth.System/Descriptor.hpp"

int main()
{
    using namespace SerialAuth;

    const auto createEndpoints = [](const System::Descriptor&) -> std::unique_ptr<HTTP::Handler>
    {
        std::optional<Server::Credentials> credentials = Server::Credentials::Load();

        if (!credentials)
        {
            Logging::Log::Write(Logging::Level::Error, "failed to read license credentials");
            return nullptr;
        }

        return std::make_unique<Server::Endpoints>(std::move(*credentials));
    };

    return HTTP::Service::Run(createEndpoints);
}