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

namespace SerialAuth::HTTP
{
    namespace
    {
        constexpr std::size_t HeadLimit = 16384;

        constexpr std::string_view NotFound =
            "HTTP/1.1 404 Not Found\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n"
            "\r\n";

        constexpr std::string_view HeadTooLarge =
            "HTTP/1.1 431 Request Header Fields Too Large\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n"
            "\r\n";

        void Work(const std::stop_token& stop, int listener)
        {
            const int poll = epoll_create1(EPOLL_CLOEXEC);
            const int wakeup = eventfd(0, EFD_CLOEXEC);
            const std::stop_callback wake(stop, [wakeup] { std::ignore = eventfd_write(wakeup, 1); });
            epoll_event listenerEvent{.events = EPOLLIN | EPOLLEXCLUSIVE, .data = {.fd = listener}};
            epoll_event wakeupEvent{.events = EPOLLIN, .data = {.fd = wakeup}};
            epoll_ctl(poll, EPOLL_CTL_ADD, listener, &listenerEvent);
            epoll_ctl(poll, EPOLL_CTL_ADD, wakeup, &wakeupEvent);
            std::unordered_map<int, std::string> partialHeads;
            std::array<epoll_event, 64> events{};
            std::array<char, 4096> buffer{};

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
                        }

                        continue;
                    }

                    const ssize_t received = read(descriptor, buffer.data(), buffer.size());

                    if (received < 0 && errno == EAGAIN)
                    {
                        continue;
                    }

                    std::string_view head(buffer.data(), received > 0 ? static_cast<std::size_t>(received) : 0);
                    const auto partial = partialHeads.find(descriptor);

                    if (partial != partialHeads.end())
                    {
                        head = partial->second.append(head);
                    }

                    const bool isComplete = head.find("\r\n\r\n") != std::string_view::npos;

                    if (received > 0 && !isComplete && head.size() < HeadLimit)
                    {
                        if (partial == partialHeads.end())
                        {
                            partialHeads.emplace(descriptor, head);
                        }

                        continue;
                    }

                    if (received > 0)
                    {
                        const std::string_view answer = isComplete ? NotFound : HeadTooLarge;
                        std::ignore = send(descriptor, answer.data(), answer.size(), MSG_NOSIGNAL);
                    }

                    if (partial != partialHeads.end())
                    {
                        partialHeads.erase(partial);
                    }

                    close(descriptor);
                }
            }

            for (const int connection : std::views::keys(partialHeads))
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