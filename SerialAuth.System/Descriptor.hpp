// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

namespace SerialAuth::System
{
    struct Descriptor
    {
        explicit Descriptor(int value);
        ~Descriptor();

        Descriptor(Descriptor&& other) noexcept;
        Descriptor& operator=(Descriptor&& other) noexcept;

        int number;
    };
}