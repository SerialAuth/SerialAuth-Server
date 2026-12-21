// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.HTTP/Server.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <ranges>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <unordered_map>

#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include "SerialAuth.HTTP/Connection.hpp"

namespace SerialAuth::HTTP
{
    namespace
    {
        void Work(const std::stop_token& stop, int listener)
        {
            const int poll = epoll_create1(EPOLL_CLOEXEC);
            const int wakeup = eventfd(0, EFD_CLOEXEC);
            const std::stop_callback wake(stop, [wakeup] { std::ignore = eventfd_write(wakeup, 1); });
            epoll_event listenerEvent{.events = EPOLLIN | EPOLLEXCLUSIVE, .data = {.fd = listener}};
            epoll_event wakeupEvent{.events = EPOLLIN, .data = {.fd = wakeup}};
            epoll_ctl(poll, EPOLL_CTL_ADD, listener, &listenerEvent);
            epoll_ctl(poll, EPOLL_CTL_ADD, wakeup, &wakeupEvent);
            std::unordered_map<int, Connection> connections;
            std::array<epoll_event, 64> events{};
            std::array<char, 4096> buffer{};
            std::string output;

            while (!stop.stop_requested())
            {
                const int count = epoll_wait(poll, events.data(), static_cast<int>(events.size()), -1);

                for (const epoll_event& event : std::span(events).first(static_cast<std::size_t>(std::max(count, 0))))
                {
                    const int descriptor = event.data.fd;

                    if (descriptor == wakeup)
                    {
                        continue;
                    }

                    if (descriptor == listener)
                    {
                        const int connection = accept4(listener, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);

                        if (connection >= 0)
                        {
                            epoll_event connectionEvent{.events = EPOLLIN, .data = {.fd = connection}};
                            epoll_ctl(poll, EPOLL_CTL_ADD, connection, &connectionEvent);
                            connections.try_emplace(connection);
                        }

                        continue;
                    }

                    const ssize_t received = read(descriptor, buffer.data(), buffer.size());

                    if (received < 0 && errno == EAGAIN)
                    {
                        continue;
                    }

                    output.clear();
                    const std::string_view input(buffer.data(), received > 0 ? static_cast<std::size_t>(received) : 0);
                    const bool isOpen = received > 0 && connections[descriptor].Receive(input, output);

                    if (!output.empty())
                    {
                        std::ignore = send(descriptor, output.data(), output.size(), MSG_NOSIGNAL);
                    }

                    if (!isOpen)
                    {
                        connections.erase(descriptor);
                        close(descriptor);
                    }
                }
            }

            for (const int connection : std::views::keys(connections))
            {
                close(connection);
            }

            close(wakeup);
            close(poll);
        }
    }

    Server::Server(int listener)
    {
        fcntl(listener, F_SETFL, fcntl(listener, F_GETFL) | O_NONBLOCK);
        const unsigned count = std::max(1U, std::thread::hardware_concurrency());

        for (unsigned index = 0; index < count; ++index)
        {
            m_workers.emplace_back(Work, listener);
        }
    }
}