// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.System/Descriptor.hpp"

#include <utility>

#include <unistd.h>

namespace SerialAuth::System
{
    Descriptor::Descriptor(int value)
        : number(value)
    {}

    Descriptor::~Descriptor()
    {
        if (number >= 0)
        {
            close(number);
        }
    }

    Descriptor::Descriptor(Descriptor&& other) noexcept
        : number(std::exchange(other.number, -1))
    {}

    Descriptor& Descriptor::operator=(Descriptor&& other) noexcept
    {
        Descriptor moved(std::move(other));
        std::swap(number, moved.number);
        return *this;
    }
}