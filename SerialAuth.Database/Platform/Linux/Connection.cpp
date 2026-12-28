// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Database/Connection.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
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

        constexpr std::chrono::seconds OpenTimeout(1);
        constexpr std::chrono::seconds QueryTimeout(5);
        constexpr std::chrono::seconds RetryDelay(1);

        constexpr int SendTimeout = 1000;
        constexpr int Patience = 2;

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
        Send(statement, parameters);
        std::optional<Queries::Result> result = Receive();

        while (IsWaiting())
        {
            const std::chrono::steady_clock::duration left = m_deadline - std::chrono::steady_clock::now();
            const std::int64_t timeout = std::chrono::ceil<std::chrono::milliseconds>(left).count();

            pollfd answer{.fd = m_socket.number, .events = POLLIN, .revents = 0};
            poll(&answer, 1, static_cast<int>(std::max<std::int64_t>(timeout, 0)));

            result = Receive();
        }

        return result;
    }

    void Connection::Send(const Queries::Statement& statement, const Queries::Parameters& parameters)
    {
        const std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();

        if (now < m_retryTime)
        {
            return;
        }

        const std::string count = Protocol::Number::Encode(parameters.count, CountSize);
        const std::string binary{'\0', '\1', '\0', '\1'};
        const std::string allRows(5, '\0');

        const std::string bind = '\0' + std::string(statement.name) + '\0' + binary + count + parameters.data + binary;

        const std::string messages = Protocol::Message::Encode(BindMessage, bind)
                                   + Protocol::Message::Encode(ExecuteMessage, allRows)
                                   + Protocol::Message::Encode(SyncMessage, "");

        m_answer = Queries::Result();
        m_position = 0;

        if (Write(messages))
        {
            m_pending = 1;
            m_deadline = now + QueryTimeout;
        }
        else if (Open())
        {
            m_queued += messages;
            m_pending = 3;
            m_deadline = now + OpenTimeout;
        }
        else
        {
            Fail();
            return;
        }

        pollfd answer{.fd = m_socket.number, .events = POLLIN, .revents = 0};
        poll(&answer, 1, Patience);
    }

    std::optional<Queries::Result> Connection::Receive()
    {
        if (m_pending == 0)
        {
            return std::nullopt;
        }

        while (true)
        {
            std::string_view rest = std::string_view(m_answer.data).substr(m_position);
            const std::optional<Protocol::Message> message = Protocol::Message::Decode(rest);

            if (!message)
            {
                std::array<char, ChunkSize> chunk{};
                const ssize_t size = recv(m_socket.number, chunk.data(), chunk.size(), 0);

                if (size > 0 && rest.size() <= MessageLimit)
                {
                    m_answer.data.append(chunk.data(), static_cast<std::size_t>(size));
                    continue;
                }

                const std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
                const bool isEmpty = size < 0 && errno == EAGAIN;

                if (isEmpty && now >= m_deadline)
                {
                    m_retryTime = now + RetryDelay;
                }

                if (!isEmpty || now >= m_deadline)
                {
                    break;
                }

                return std::nullopt;
            }

            m_position = m_answer.data.size() - rest.size();

            if (message->type == ReadyMessage)
            {
                const bool isWritten = m_queued.empty() || Write(m_queued);

                m_queued.clear();
                --m_pending;

                if (!isWritten)
                {
                    break;
                }

                if (m_pending == 0)
                {
                    return std::exchange(m_answer, Queries::Result());
                }

                m_deadline = std::chrono::steady_clock::now() + (m_pending > 1 ? OpenTimeout : QueryTimeout);
            }

            if (message->type == RowMessage && !m_answer.Add(m_position - message->body.size(), message->body.size()))
            {
                break;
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

                break;
            }
        }

        Fail();
        return std::nullopt;
    }

    bool Connection::IsWaiting() const
    {
        return m_pending > 0;
    }

    bool Connection::Open()
    {
        m_socket = System::Descriptor(socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));

        const bool isOpen = connect(m_socket.number, std::bit_cast<const sockaddr*>(&Address), sizeof(Address)) == 0;

        if (!isOpen && errno == EAGAIN)
        {
            m_retryTime = std::chrono::steady_clock::now() + RetryDelay;
        }

        if (!isOpen)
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

        m_queued.clear();

        for (const Queries::Statement& statement : m_statements)
        {
            const std::string types = Protocol::Number::Encode(0, CountSize);
            const std::string parse = std::string(statement.name) + '\0' + std::string(statement.text) + '\0' + types;
            m_queued += Protocol::Message::Encode(ParseMessage, parse);
        }

        m_queued += Protocol::Message::Encode(SyncMessage, "");
        return Write(length + startup);
    }

    bool Connection::Write(std::string_view messages)
    {
        while (true)
        {
            const ssize_t sent = send(m_socket.number, messages.data(), messages.size(), MSG_NOSIGNAL);

            if (std::cmp_equal(sent, messages.size()))
            {
                return true;
            }

            if (sent < 0 && errno != EAGAIN)
            {
                return false;
            }

            messages.remove_prefix(static_cast<std::size_t>(std::max<ssize_t>(sent, 0)));
            pollfd room{.fd = m_socket.number, .events = POLLOUT, .revents = 0};

            if (poll(&room, 1, SendTimeout) <= 0)
            {
                m_retryTime = std::chrono::steady_clock::now() + RetryDelay;
                return false;
            }
        }
    }

    void Connection::Fail()
    {
        Logging::Log::Write(Logging::Level::Error, "database query failed");

        m_socket = System::Descriptor(-1);
        m_pending = 0;
    }
}