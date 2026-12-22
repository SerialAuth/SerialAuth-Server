// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstddef>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "SerialAuth.Database/Result.hpp"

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

        std::optional<Result> Execute(std::string_view statement, std::initializer_list<std::string_view> parameters);
        bool Execute(std::string_view statement, std::initializer_list<std::string_view> parameters, Result& result);

    private:
        explicit Connection(int socket);

        std::optional<std::string_view> ReadMessage();

        int m_socket = -1;
        std::string m_request;
        std::string m_received;
        std::size_t m_consumed = 0;
        std::vector<std::string> m_statements;
    };
}