// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Database/Connection.hpp"

#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>

#include "SerialAuth.Database/Protocol/Message.hpp"
#include "SerialAuth.Database/Protocol/Number.hpp"
#include "SerialAuth.Database/Queries/Parameters.hpp"
#include "SerialAuth.Database/Queries/Result.hpp"
#include "SerialAuth.Database/Queries/Statement.hpp"
#include "SerialAuth.Logging/Level.hpp"
#include "SerialAuth.Logging/Log.hpp"
#include "SerialAuth.System/Descriptor.hpp"

namespace SerialAuth::Database
{
    namespace
    {
        constexpr sockaddr_un Address{.sun_family = AF_UNIX, .sun_path = "/run/postgresql/.s.PGSQL.5432"};
        constexpr std::size_t ChunkSize = 4096;
        constexpr std::size_t MessageLimit = 65536;

        constexpr timeval SendTimeout{.tv_sec = 1, .tv_usec = 0};
        constexpr int OpenTimeout = 1000;
        constexpr int QueryTimeout = 5000;
        constexpr std::chrono::seconds RetryDelay(1);

        constexpr std::uint32_t ProtocolVersion = 3U << 16U;
        constexpr std::size_t CountSize = 2;
        constexpr std::size_t LengthSize = 4;

        constexpr char ParseMessage = 'P';
        constexpr char BindMessage = 'B';
        constexpr char ExecuteMessage = 'E';
        constexpr char SyncMessage = 'S';

        constexpr char RowMessage = 'D';
        constexpr char ErrorMessage = 'E';
        constexpr char ReadyMessage = 'Z';
        constexpr char ErrorText = 'M';
    }

    Connection::Connection(std::string_view role, std::span<const Queries::Statement> statements)
        : m_role(role)
        , m_statements(statements)
    {}

    std::optional<Queries::Result> Connection::Execute
    (
        const Queries::Statement& statement,
        const Queries::Parameters& parameters
    )
    {
        const std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();

        if (start < m_retryTime)
        {
            return std::nullopt;
        }

        const std::string count = Protocol::Number::Encode(parameters.count, CountSize);
        const std::string binary{'\0', '\1', '\0', '\1'};
        const std::string allRows(5, '\0');

        const std::string bind = '\0' + std::string(statement.name) + '\0' + binary + count + parameters.data + binary;

        const std::string messages = Protocol::Message::Encode(BindMessage, bind)
                                   + Protocol::Message::Encode(ExecuteMessage, allRows)
                                   + Protocol::Message::Encode(SyncMessage, "");

        const bool isSent = Send(messages) || (Open() && Send(messages));
        std::optional<Queries::Result> result = isSent ? Receive(QueryTimeout) : std::nullopt;

        if (!isSent)
        {
            const std::chrono::steady_clock::time_point end = std::chrono::steady_clock::now();
            const bool hasTimedOut = end - start >= std::chrono::milliseconds(OpenTimeout);

            m_retryTime = hasTimedOut ? end + RetryDelay : end;
        }

        if (!result)
        {
            Logging::Log::Write(Logging::Level::Error, "database query failed");
            m_socket = System::Descriptor(-1);
        }

        return result;
    }

    bool Connection::Open()
    {
        m_socket = System::Descriptor(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        setsockopt(m_socket.number, SOL_SOCKET, SO_SNDTIMEO, &SendTimeout, sizeof(SendTimeout));

        if (connect(m_socket.number, std::bit_cast<const sockaddr*>(&Address), sizeof(Address)) != 0)
        {
            return false;
        }

        const std::array<std::string_view, 12> settings
        {
            "user", m_role,
            "database", "serialauth",
            "TimeZone", "UTC",
            "plan_cache_mode", "force_generic_plan",
            "enable_seqscan", "off",
            "statement_timeout", "4s"
        };

        std::string startup = Protocol::Number::Encode(ProtocolVersion, LengthSize);

        for (const std::string_view setting : settings)
        {
            startup += std::string(setting) + '\0';
        }

        startup += '\0';
        const std::string length = Protocol::Number::Encode(LengthSize + startup.size(), LengthSize);

        std::string prepare;

        for (const Queries::Statement& statement : m_statements)
        {
            const std::string types = Protocol::Number::Encode(0, CountSize);
            const std::string parse = std::string(statement.name) + '\0' + std::string(statement.text) + '\0' + types;
            prepare += Protocol::Message::Encode(ParseMessage, parse);
        }

        prepare += Protocol::Message::Encode(SyncMessage, "");
        return Send(length + startup) && Receive(OpenTimeout) && Send(prepare) && Receive(OpenTimeout);
    }

    bool Connection::Send(std::string_view messages) const
    {
        const ssize_t sent = send(m_socket.number, messages.data(), messages.size(), MSG_NOSIGNAL);
        return std::cmp_equal(sent, messages.size());
    }

    std::optional<Queries::Result> Connection::Receive(int timeout) const
    {
        Queries::Result result;
        std::size_t position = 0;

        while (true)
        {
            std::string_view rest = std::string_view(result.data).substr(position);
            const std::optional<Protocol::Message> message = Protocol::Message::Decode(rest);

            if (!message)
            {
                std::array<char, ChunkSize> chunk{};
                pollfd answer{.fd = m_socket.number, .events = POLLIN, .revents = 0};

                const bool isReady = poll(&answer, 1, timeout) > 0;
                const ssize_t size = isReady ? recv(m_socket.number, chunk.data(), chunk.size(), 0) : -1;

                if (size <= 0 || rest.size() > MessageLimit)
                {
                    return std::nullopt;
                }

                result.data.append(chunk.data(), static_cast<std::size_t>(size));
                continue;
            }

            position = result.data.size() - rest.size();

            if (message->type == ReadyMessage)
            {
                return result;
            }

            if (message->type == RowMessage && !result.Add(position - message->body.size(), message->body.size()))
            {
                return std::nullopt;
            }

            if (message->type == ErrorMessage)
            {
                for (const auto field : std::views::split(message->body, '\0'))
                {
                    const std::string_view text(field.begin(), field.end());

                    if (text.starts_with(ErrorText))
                    {
                        Logging::Log::Write(Logging::Level::Error, text.substr(1));
                    }
                }

                return std::nullopt;
            }
        }
    }
}