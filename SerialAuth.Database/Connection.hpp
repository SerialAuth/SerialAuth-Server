// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <optional>

namespace SerialAuth::Database
{
    class Connection
    {
    public:
        static std::optional<Connection> Open();

        Connection(const Connection&) = delete;
        Connection(Connection&& other) noexcept;
        Connection& operator=(const Connection&) = delete;
        Connection& operator=(Connection&&) = delete;
        ~Connection();

    private:
        explicit Connection(int socket);

        int m_socket = -1;
    };
}