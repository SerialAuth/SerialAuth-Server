// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Network/Worker.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>

#include "SerialAuth.HTTP/Handler.hpp"
#include "SerialAuth.HTTP/Messages/Exchange.hpp"
#include "SerialAuth.HTTP/Network/Connection.hpp"
#include "SerialAuth.Logging/Level.hpp"
#include "SerialAuth.Logging/Log.hpp"
#include "SerialAuth.System/Descriptor.hpp"

namespace SerialAuth::HTTP::Network
{
    namespace
    {
        constexpr int EventLimit = 64;
        constexpr int AcceptLimit = 4;
        constexpr rlim_t ConnectionLimit = 4096;
        constexpr int CleanupInterval = 10000;

        bool Watch(const System::Descriptor& poll, int number, std::uint32_t events)
        {
            epoll_event event{.events = events, .data = {.fd = number}};
            return epoll_ctl(poll.number, EPOLL_CTL_ADD, number, &event) == 0;
        }
    }

    void Worker::Run
    (
        const System::Descriptor& listener,
        const System::Descriptor& shutdown,
        const System::Descriptor& poll,
        Handler& handler,
        std::size_t workerCount
    )
    {
        if (!Watch(poll, listener.number, EPOLLIN | EPOLLEXCLUSIVE) || !Watch(poll, shutdown.number, EPOLLIN))
        {
            const std::string reason = std::generic_category().message(errno);
            Logging::Log::Write(Logging::Level::Error, "failed to start worker thread: " + reason);
            std::quick_exit(EXIT_FAILURE);
        }

        rlimit files{};
        getrlimit(RLIMIT_NOFILE, &files);
        const std::size_t connectionLimit = std::min(files.rlim_cur / workerCount * 3 / 4, ConnectionLimit);

        std::unordered_map<int, Connection> connections;
        std::array<epoll_event, EventLimit> events{};

        std::vector<Messages::Exchange> exchanges;
        std::vector<std::pair<int, std::size_t>> active;

        std::chrono::steady_clock::time_point lastCleanup = std::chrono::steady_clock::now();
        bool isRunning = true;

        while (isRunning)
        {
            const int count = std::max(epoll_wait(poll.number, events.data(), EventLimit, CleanupInterval), 0);
            exchanges.clear();
            active.clear();

            for (const epoll_event& event : std::span(events).first(static_cast<std::size_t>(count)))
            {
                const int number = event.data.fd;

                if (number == shutdown.number)
                {
                    isRunning = false;
                    continue;
                }

                const auto connection = connections.find(number);

                if (connection != connections.end())
                {
                    connection->second.Receive(exchanges);
                    active.emplace_back(number, exchanges.size());
                    continue;
                }

                if (number != listener.number)
                {
                    continue;
                }

                const int budget = std::min(count, AcceptLimit);

                for (int taken = 0; taken < budget && connections.size() <= connectionLimit; ++taken)
                {
                    const int client = accept4(listener.number, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);

                    if (client < 0 && errno != EAGAIN)
                    {
                        const std::string reason = std::generic_category().message(errno);
                        Logging::Log::Write(Logging::Level::Error, "failed to accept client connection: " + reason);
                        epoll_ctl(poll.number, EPOLL_CTL_DEL, listener.number, nullptr);
                    }

                    if (client < 0)
                    {
                        break;
                    }

                    connections.try_emplace(client, System::Descriptor(client));

                    if (!Watch(poll, client, EPOLLIN))
                    {
                        connections.erase(client);
                    }

                    if (taken == 0)
                    {
                        epoll_ctl(poll.number, EPOLL_CTL_DEL, listener.number, nullptr);
                        Watch(poll, listener.number, EPOLLIN | EPOLLEXCLUSIVE);
                    }
                }
            }

            handler.Handle(exchanges);
            std::size_t first = 0;

            for (const auto& [number, last] : active)
            {
                if (!connections.at(number).Send(std::span(exchanges).subspan(first, last - first)))
                {
                    connections.erase(number);
                    Watch(poll, listener.number, EPOLLIN | EPOLLEXCLUSIVE);
                }

                first = last;
            }

            if (connections.size() > connectionLimit)
            {
                const auto isOlder = [](const auto& left, const auto& right)
                {
                    return left.second.IsOlderThan(right.second);
                };

                connections.erase(std::ranges::min_element(connections, isOlder));
            }

            const std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();

            if (now - lastCleanup >= std::chrono::milliseconds(CleanupInterval))
            {
                std::erase_if(connections, [](const auto& entry) { return entry.second.IsExpired(); });
                Watch(poll, listener.number, EPOLLIN | EPOLLEXCLUSIVE);
                lastCleanup = now;
            }
        }
    }
}