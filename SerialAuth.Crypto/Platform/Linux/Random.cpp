// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Crypto/Random.hpp"

#include <cstdint>
#include <span>
#include <utility>

#include <sys/random.h>
#include <sys/types.h>

namespace SerialAuth::Crypto
{
    bool Random::Fill(std::span<std::uint8_t> bytes)
    {
        const ssize_t filled = getrandom(bytes.data(), bytes.size(), 0);
        return std::cmp_equal(filled, bytes.size());
    }
}