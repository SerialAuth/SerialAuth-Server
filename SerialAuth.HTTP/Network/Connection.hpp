// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstddef>
#include <span>
#include <string>
#include <vector>

#include "SerialAuth.HTTP/Messages/Exchange.hpp"
#include "SerialAuth.System/Descriptor.hpp"

namespace SerialAuth::HTTP::Network
{
    class Connection
    {
    public:
        explicit Connection(System::Descriptor socket);

        void Receive(std::vector<Messages::Exchange>& exchanges);
        bool Send(std::span<const Messages::Exchange> exchanges) const;

    private:
        System::Descriptor m_socket;
        bool m_isOpen = true;

        std::string m_input;
        std::size_t m_consumed = 0;
    };
}