// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <optional>
#include <span>
#include <string_view>

#include "SerialAuth.Database/Queries/Parameters.hpp"
#include "SerialAuth.Database/Queries/Result.hpp"
#include "SerialAuth.Database/Queries/Statement.hpp"
#include "SerialAuth.System/Descriptor.hpp"

namespace SerialAuth::Database
{
    class Connection
    {
    public:
        explicit Connection(std::span<const Queries::Statement> statements);

        std::optional<Queries::Result> Execute
        (
            const Queries::Statement& statement,
            const Queries::Parameters& parameters
        );

    private:
        bool Open();
        bool Send(std::string_view messages) const;
        std::optional<Queries::Result> Receive() const;

        std::span<const Queries::Statement> m_statements;
        System::Descriptor m_socket{-1};
    };
}