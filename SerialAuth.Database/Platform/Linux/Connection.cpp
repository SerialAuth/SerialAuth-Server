// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Database/Connection.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

#include <netinet/in.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

namespace SerialAuth::Database
{
    namespace
    {
        constexpr std::string_view SocketPath = "/run/postgresql/.s.PGSQL.5432";
        constexpr std::string_view DatabaseName = "serialauth";
        constexpr std::uint32_t ProtocolVersion = 3 << 16;
        constexpr std::size_t HeaderSize = sizeof(char) + sizeof(std::uint32_t);
        constexpr std::uint32_t MessageLimit = 65536;
        constexpr char Authentication = 'R';
        constexpr char ErrorResponse = 'E';
        constexpr char ReadyForQuery = 'Z';
        constexpr std::string_view AuthenticationOk{"\0\0\0\0", 4};
        constexpr std::array<char, 5> Terminate{'X', 0, 0, 0, 4};
    }

    Connection::Connection(int socket)
        : m_socket(socket)
    {}

    Connection::Connection(Connection&& other) noexcept
        : m_socket(std::exchange(other.m_socket, -1))
    {}

    Connection::~Connection()
    {
        if (m_socket >= 0)
        {
            std::ignore = send(m_socket, Terminate.data(), Terminate.size(), MSG_NOSIGNAL);
            close(m_socket);
        }
    }

    std::optional<Connection> Connection::Open()
    {
        std::array<char, 4096> userBuffer{};
        passwd user{};
        passwd* found = nullptr;

        if (getpwuid_r(geteuid(), &user, userBuffer.data(), userBuffer.size(), &found) != 0 || found == nullptr)
        {
            return std::nullopt;
        }

        Connection connection(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        sockaddr_un address{.sun_family = AF_UNIX, .sun_path = {}};
        std::ranges::copy(SocketPath, std::begin(address.sun_path));

        if (
            connection.m_socket < 0
            || connect(connection.m_socket, std::bit_cast<const sockaddr*>(&address), sizeof(address)) != 0
           )
        {
            return std::nullopt;
        }

        std::array<std::uint32_t, 2> header{};
        std::string startup(sizeof(header), '\0');
        const std::array<std::string_view, 4> parameters{"user", user.pw_name, "database", DatabaseName};

        for (const std::string_view parameter : parameters)
        {
            startup.append(parameter);
            startup.push_back('\0');
        }

        startup.push_back('\0');
        header = {htonl(static_cast<std::uint32_t>(startup.size())), htonl(ProtocolVersion)};
        std::memcpy(startup.data(), header.data(), sizeof(header));
        const ssize_t sent = send(connection.m_socket, startup.data(), startup.size(), MSG_NOSIGNAL);

        if (sent != static_cast<ssize_t>(startup.size()))
        {
            return std::nullopt;
        }

        std::string received;
        std::array<char, 4096> buffer{};

        while (true)
        {
            const ssize_t count = recv(connection.m_socket, buffer.data(), buffer.size(), 0);

            if (count <= 0)
            {
                return std::nullopt;
            }

            received.append(buffer.data(), static_cast<std::size_t>(count));
            std::string_view pending = received;

            while (pending.size() >= HeaderSize)
            {
                const char type = pending.front();
                std::uint32_t length = 0;
                std::memcpy(&length, pending.substr(sizeof(type)).data(), sizeof(length));
                length = ntohl(length);

                if (length < sizeof(length) || length > MessageLimit)
                {
                    return std::nullopt;
                }

                const std::size_t messageSize = sizeof(type) + length;

                if (pending.size() < messageSize)
                {
                    break;
                }

                const std::string_view body = pending.substr(HeaderSize, messageSize - HeaderSize);

                if (type == ErrorResponse || (type == Authentication && body != AuthenticationOk))
                {
                    return std::nullopt;
                }

                if (type == ReadyForQuery)
                {
                    return connection;
                }

                pending.remove_prefix(messageSize);
            }

            received.erase(0, received.size() - pending.size());
        }
    }
}