// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace SerialAuth::Crypto
{
    class Argon2id
    {
    public:
        using Tag = std::array<std::uint8_t, 32>;
        using Quad [[gnu::vector_size(32)]] = std::uint64_t;

        explicit Argon2id(std::uint32_t memory);

        std::optional<Tag> Derive
        (
            std::string_view password,
            std::span<const std::uint8_t> salt,
            std::uint32_t memory,
            std::uint32_t passes
        );

    private:
        std::vector<Quad> m_blocks;
    };
}