// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Database/Connection.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include <netinet/in.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include "SerialAuth.Database/Result.hpp"

namespace SerialAuth::Database
{
    namespace
    {
        constexpr std::string_view SocketPath = "/run/postgresql/.s.PGSQL.5432";
        constexpr std::string_view DatabaseName = "serialauth";
        constexpr std::uint32_t ProtocolVersion = 3 << 16;
        constexpr std::size_t HeaderSize = sizeof(char) + sizeof(std::uint32_t);
        constexpr std::uint32_t MessageLimit = 1024 * 1024;
        constexpr std::size_t ReceiveSize = 65536;
        constexpr char Authentication = 'R';
        constexpr char DataRow = 'D';
        constexpr char ParseComplete = '1';
        constexpr char ErrorResponse = 'E';
        constexpr char ReadyForQuery = 'Z';
        constexpr char Parse = 'P';
        constexpr char Bind = 'B';
        constexpr std::string_view AuthenticationOk{"\0\0\0\0", 4};
        constexpr std::string_view Unnamed{"\0", 1};
        constexpr std::uint16_t InferredTypes = 0;
        constexpr std::uint16_t AllText = 0;
        constexpr std::array<char, 10> ExecuteAll{'E', 0, 0, 0, 9, 0, 0, 0, 0, 0};
        constexpr std::array<char, 5> Sync{'S', 0, 0, 0, 4};
        constexpr std::array<char, 5> Terminate{'X', 0, 0, 0, 4};

        void AppendNumber(std::string& output, std::uint16_t number)
        {
            const auto bytes = std::bit_cast<std::array<char, sizeof(number)>>(htons(number));
            output.append(bytes.data(), bytes.size());
        }

        void AppendNumber(std::string& output, std::uint32_t number)
        {
            const auto bytes = std::bit_cast<std::array<char, sizeof(number)>>(htonl(number));
            output.append(bytes.data(), bytes.size());
        }

        void AppendMessage(std::string& output, char type, std::string_view body)
        {
            output.push_back(type);
            AppendNumber(output, static_cast<std::uint32_t>(sizeof(std::uint32_t) + body.size()));
            output.append(body);
        }
    }

    Connection::Connection(int socket)
        : m_socket(socket)
    {}

    Connection::Connection(Connection&& other) noexcept
        : m_socket(std::exchange(other.m_socket, -1))
        , m_received(std::move(other.m_received))
        , m_consumed(other.m_consumed)
        , m_statements(std::move(other.m_statements))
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

        while (true)
        {
            const std::optional<std::string_view> message = connection.ReadMessage();

            if (!message)
            {
                return std::nullopt;
            }

            const char type = message->front();
            const std::string_view body = message->substr(HeaderSize);

            if (type == ErrorResponse || (type == Authentication && body != AuthenticationOk))
            {
                return std::nullopt;
            }

            if (type == ReadyForQuery)
            {
                return connection;
            }
        }
    }

    std::optional<Result> Connection::Execute
    (
        std::string_view statement,
        std::initializer_list<std::string_view> parameters
    )
    {
        const auto prepared = std::ranges::find(m_statements, statement);
        const std::string name = std::to_string(std::distance(m_statements.begin(), prepared));
        std::string request;
        std::string body;

        if (prepared == m_statements.end())
        {
            body.append(name);
            body.push_back('\0');
            body.append(statement);
            body.push_back('\0');
            AppendNumber(body, InferredTypes);
            AppendMessage(request, Parse, body);
            body.clear();
        }

        body.append(Unnamed);
        body.append(name);
        body.push_back('\0');
        AppendNumber(body, AllText);
        AppendNumber(body, static_cast<std::uint16_t>(parameters.size()));

        for (const std::string_view parameter : parameters)
        {
            AppendNumber(body, static_cast<std::uint32_t>(parameter.size()));
            body.append(parameter);
        }

        AppendNumber(body, AllText);
        AppendMessage(request, Bind, body);
        request.append(ExecuteAll.data(), ExecuteAll.size());
        request.append(Sync.data(), Sync.size());
        const ssize_t sent = send(m_socket, request.data(), request.size(), MSG_NOSIGNAL);

        if (sent != static_cast<ssize_t>(request.size()))
        {
            return std::nullopt;
        }

        Result result;
        bool isFailed = false;

        while (true)
        {
            const std::optional<std::string_view> message = ReadMessage();

            if (!message)
            {
                return std::nullopt;
            }

            const char type = message->front();

            if (type == ReadyForQuery)
            {
                break;
            }

            if (type == ParseComplete)
            {
                m_statements.emplace_back(statement);
            }

            if (type == ErrorResponse || (type == DataRow && !result.AddRow(message->substr(HeaderSize))))
            {
                isFailed = true;
            }
        }

        if (isFailed)
        {
            return std::nullopt;
        }

        return result;
    }

    std::optional<std::string_view> Connection::ReadMessage()
    {
        while (true)
        {
            const std::string_view pending = std::string_view(m_received).substr(m_consumed);

            if (pending.size() >= HeaderSize)
            {
                std::uint32_t length = 0;
                std::memcpy(&length, pending.substr(sizeof(char)).data(), sizeof(length));
                length = ntohl(length);

                if (length < sizeof(length) || length > MessageLimit)
                {
                    return std::nullopt;
                }

                const std::size_t messageSize = sizeof(char) + length;

                if (pending.size() >= messageSize)
                {
                    m_consumed += messageSize;
                    return pending.substr(0, messageSize);
                }
            }

            m_received.erase(0, m_consumed);
            m_consumed = 0;
            static thread_local std::array<char, ReceiveSize> buffer{};
            const ssize_t count = recv(m_socket, buffer.data(), buffer.size(), 0);

            if (count <= 0)
            {
                return std::nullopt;
            }

            m_received.append(buffer.data(), static_cast<std::size_t>(count));
        }
    }
}