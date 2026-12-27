// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Network/Connection.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <sys/socket.h>
#include <sys/types.h>

#include "SerialAuth.HTTP/Messages/Exchange.hpp"
#include "SerialAuth.System/Descriptor.hpp"

namespace SerialAuth::HTTP::Network
{
    namespace
    {
        constexpr std::size_t ChunkSize = 4096;
        constexpr std::chrono::minutes Timeout(3);
        constexpr std::chrono::seconds DrainTimeout(5);
    }

    Connection::Connection(System::Descriptor socket)
        : m_socket(std::move(socket))
    {}

    void Connection::Receive(std::vector<Messages::Exchange>& exchanges)
    {
        std::array<char, ChunkSize> chunk{};
        const ssize_t size = recv(m_socket.number, chunk.data(), chunk.size(), 0);
        const bool isOver = size == 0 || (size < 0 && errno != EAGAIN);

        if (isOver)
        {
            m_isOpen = false;
            m_isDraining = false;
        }

        if (size <= 0 || m_isDraining)
        {
            return;
        }

        m_input.erase(0, m_consumed);
        m_input.append(chunk.data(), static_cast<std::size_t>(size));
        std::span<char> rest(m_input);

        while (m_isOpen)
        {
            std::optional<Messages::Exchange> exchange = Messages::Exchange::Read(rest);

            if (!exchange)
            {
                break;
            }

            m_isOpen = exchange->request.isKeptAlive;
            m_lastRequest = std::chrono::steady_clock::now();
            exchanges.push_back(std::move(*exchange));
        }

        m_consumed = m_input.size() - rest.size();
        m_isDraining = !m_isOpen && !rest.empty();
    }

    bool Connection::Send(std::span<const Messages::Exchange> exchanges) const
    {
        if (exchanges.empty())
        {
            return m_isOpen || m_isDraining;
        }

        std::string output;

        for (const Messages::Exchange& exchange : exchanges)
        {
            output += exchange.response.Format(exchange.request.isKeptAlive);
        }

        const ssize_t sent = send(m_socket.number, output.data(), output.size(), MSG_NOSIGNAL);

        if (m_isDraining)
        {
            shutdown(m_socket.number, SHUT_WR);
        }

        return std::cmp_equal(sent, output.size()) && (m_isOpen || m_isDraining);
    }

    bool Connection::IsExpired() const
    {
        return std::chrono::steady_clock::now() - m_lastRequest >= (m_isDraining ? DrainTimeout : Timeout);
    }

    bool Connection::IsOlderThan(const Connection& other) const
    {
        return m_lastRequest < other.m_lastRequest;
    }
}