// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Crypto/Argon2id.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <span>
#include <string_view>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/types.h>

#include "SerialAuth.Crypto/Pointer.hpp"

namespace SerialAuth::Crypto
{
    namespace
    {
        constexpr std::size_t BlockSize = 1024;
        constexpr std::size_t BlockQuads = 32;
        constexpr std::size_t DigestSize = 64;

        constexpr std::uint32_t SliceCount = 4;
        constexpr std::uint32_t AddressCount = 128;
        constexpr std::uint64_t Low = 0xFFFFFFFF;

        constexpr std::uint32_t LaneCount = 1;
        constexpr std::uint32_t Version = 0x13;
        constexpr std::uint32_t Type = 2;

        using Quad = Argon2id::Quad;
        using Pair = std::array<Quad, 2>;
        using Block = std::array<Quad, BlockQuads>;

        template <typename TValue>
        std::span<const std::byte> Bytes(const TValue& value)
        {
            return std::as_bytes(std::span(&value, 1));
        }

        bool Digest
        (
            EVP_MD_CTX* context,
            std::initializer_list<std::span<const std::byte>> parts,
            std::span<std::byte> output
        )
        {
            std::size_t size = output.size();

            const std::array<OSSL_PARAM, 2> parameters
            {
                OSSL_PARAM_construct_size_t(OSSL_DIGEST_PARAM_SIZE, &size),
                OSSL_PARAM_construct_end()
            };

            bool isDone = EVP_DigestInit_ex2(context, nullptr, parameters.data()) == 1;

            for (const std::span<const std::byte> part : parts)
            {
                isDone = isDone && EVP_DigestUpdate(context, part.data(), part.size()) == 1;
            }

            auto* const target = std::bit_cast<std::uint8_t*>(output.data());
            return isDone && EVP_DigestFinal_ex(context, target, nullptr) == 1;
        }

        bool Expand
        (
            EVP_MD_CTX* context,
            std::span<const std::byte> seed,
            std::uint32_t index,
            std::span<std::byte> block
        )
        {
            const std::uint32_t size = BlockSize;
            const std::array<std::uint32_t, 2> place{index, 0};
            std::array<std::byte, DigestSize> value{};

            bool isDone = Digest(context, {Bytes(size), seed, Bytes(place)}, value);

            for (std::size_t offset = 0; offset < BlockSize - DigestSize; offset += DigestSize / 2)
            {
                std::ranges::copy(std::span(value).first(DigestSize / 2), block.subspan(offset).begin());
                isDone = isDone && Digest(context, {value}, value);
            }

            std::ranges::copy(value, block.last(DigestSize).begin());
            return isDone;
        }

        [[gnu::target("avx2")]]
        void Blend(Pair& x, const Pair& y)
        {
            for (std::size_t side = 0; side < x.size(); ++side)
            {
                x[side] += y[side] + ((x[side] & Low) * (y[side] & Low) * 2);
            }
        }

        [[gnu::target("avx2")]]
        void Turn(Pair& x, const Pair& y, int bits)
        {
            for (std::size_t side = 0; side < x.size(); ++side)
            {
                const Quad mixed = x[side] ^ y[side];
                x[side] = (mixed >> bits) | (mixed << (64 - bits));
            }
        }

        [[gnu::target("avx2")]]
        void Quarter(Pair& w, Pair& x, Pair& y, Pair& z)
        {
            Blend(w, x);
            Turn(z, w, 32);

            Blend(y, z);
            Turn(x, y, 24);

            Blend(w, x);
            Turn(z, w, 16);

            Blend(y, z);
            Turn(x, y, 63);
        }

        [[gnu::target("avx2")]]
        void Slant(Pair& x, Pair& y, Pair& z)
        {
            for (std::size_t side = 0; side < x.size(); ++side)
            {
                x[side] = __builtin_shufflevector(x[side], x[side], 1, 2, 3, 0);
                y[side] = __builtin_shufflevector(y[side], y[side], 2, 3, 0, 1);
                z[side] = __builtin_shufflevector(z[side], z[side], 3, 0, 1, 2);
            }
        }

        [[gnu::target("avx2")]]
        Quad Weave(const Quad& first, const Quad& second)
        {
            return __builtin_shufflevector(first, second, 1, 4, 3, 6);
        }

        [[gnu::target("avx2")]]
        void Cross(Pair& x, Pair& y, Pair& z)
        {
            x = {Weave(x[0], x[1]), Weave(x[1], x[0])};
            y = {y[1], y[0]};
            z = {Weave(z[1], z[0]), Weave(z[0], z[1])};
        }

        [[gnu::target("avx2")]]
        void Mix
        (
            std::span<Quad, BlockQuads> target,
            std::span<const Quad, BlockQuads> previous,
            std::span<const Quad, BlockQuads> reference,
            bool isKept
        )
        {
            Block state{};

            for (std::size_t row = 0; row < state.size(); row += 8)
            {
                std::array<Pair, 4> quads{};

                for (std::size_t index = 0; index < quads.size(); ++index)
                {
                    const std::size_t place = row + index;
                    quads[index] = {previous[place] ^ reference[place], previous[place + 4] ^ reference[place + 4]};
                }

                auto& [w, x, y, z] = quads;

                Quarter(w, x, y, z);
                Slant(x, y, z);

                Quarter(w, x, y, z);
                Slant(z, y, x);

                for (std::size_t index = 0; index < quads.size(); ++index)
                {
                    state[row + index] = quads[index][0];
                    state[row + index + 4] = quads[index][1];
                }
            }

            for (std::size_t column = 0; column < 4; ++column)
            {
                std::array<Pair, 4> quads{};

                for (std::size_t index = 0; index < quads.size(); ++index)
                {
                    const std::size_t place = column + (index * 8);
                    quads[index] = {state[place], state[place + 4]};
                }

                auto& [w, x, y, z] = quads;

                Quarter(w, x, y, z);
                Cross(x, y, z);

                Quarter(w, x, y, z);
                Cross(z, y, x);

                for (std::size_t index = 0; index < 2 * quads.size(); ++index)
                {
                    const std::size_t place = column + (index * 4);
                    const Quad mixed = quads[index / 2][index % 2] ^ previous[place] ^ reference[place];
                    target[place] = isKept ? mixed ^ target[place] : mixed;
                }
            }
        }

        [[gnu::target("avx2")]]
        void Fill(std::span<Quad> blocks, std::uint32_t segment, std::uint32_t passes)
        {
            const std::uint32_t length = segment * SliceCount;
            const Block zero{};
            Block addresses{};

            const auto block = [blocks](std::uint64_t position)
            {
                return blocks.subspan(position * BlockQuads).first<BlockQuads>();
            };

            for (std::uint32_t pass = 0; pass < passes; ++pass)
            {
                for (std::uint32_t slice = 0; slice < SliceCount; ++slice)
                {
                    const bool isIndependent = pass == 0 && slice < SliceCount / 2;
                    const std::uint32_t first = pass == 0 && slice == 0 ? 2 : 0;
                    const std::uint64_t start = pass == 0 ? 0 : (slice + 1) * segment;

                    for (std::uint32_t index = first; index < segment; ++index)
                    {
                        const std::uint32_t position = (slice * segment) + index;
                        const std::uint32_t previous = (position == 0 ? length : position) - 1;

                        if (isIndependent && (index == first || index % AddressCount == 0))
                        {
                            Block input{};
                            input[0] = Quad{pass, 0, slice, length};
                            input[1] = Quad{passes, Type, (index / AddressCount) + 1, 0};

                            Mix(addresses, zero, input, false);
                            Mix(addresses, zero, addresses, false);
                        }

                        const std::uint32_t word = index % AddressCount;
                        const std::uint64_t address = addresses[word / 4][word % 4];
                        const std::uint64_t low = (isIndependent ? address : block(previous)[0][0]) & Low;

                        const std::uint64_t area = pass == 0 ? position - 1 : length - segment + index - 1;
                        const std::uint64_t distance = (area * ((low * low) >> 32)) >> 32;
                        const std::uint64_t sum = start + area - 1 - distance;

                        Mix(block(position), block(previous), block(sum < length ? sum : sum - length), pass != 0);
                    }
                }
            }
        }
    }

    Argon2id::Argon2id(std::uint32_t memory)
        : m_blocks(static_cast<std::size_t>(memory / SliceCount) * SliceCount * BlockQuads)
    {}

    std::optional<Argon2id::Tag> Argon2id::Derive
    (
        std::string_view password,
        std::span<const std::uint8_t> salt,
        std::uint32_t memory,
        std::uint32_t passes
    )
    {
        const std::uint32_t segment = memory / SliceCount;
        const std::size_t count = static_cast<std::size_t>(segment) * SliceCount * BlockQuads;

        const Pointer<EVP_MD, EVP_MD_free> algorithm(EVP_MD_fetch(nullptr, "BLAKE2B-512", nullptr));
        const Pointer<EVP_MD_CTX, EVP_MD_CTX_free> context(EVP_MD_CTX_new());

        if (
            !__builtin_cpu_supports("avx2")
            || segment < 2
            || passes == 0
            || count > m_blocks.size()
            || context == nullptr
            || EVP_DigestInit_ex2(context.get(), algorithm.get(), nullptr) != 1
           )
        {
            return std::nullopt;
        }

        Tag tag{};
        const auto tagSize = static_cast<std::uint32_t>(tag.size());
        const std::array<std::uint32_t, 6> head{LaneCount, tagSize, memory, passes, Version, Type};

        const auto passwordSize = static_cast<std::uint32_t>(password.size());
        const auto saltSize = static_cast<std::uint32_t>(salt.size());
        const std::array<std::uint32_t, 2> nothing{};

        const std::span<Quad> blocks = std::span(m_blocks).first(count);
        const std::span<std::byte> bytes = std::as_writable_bytes(blocks);
        std::array<std::byte, DigestSize> seed{};

        const bool isSeeded = Digest
        (
            context.get(),
            {
                Bytes(head),
                Bytes(passwordSize),
                std::as_bytes(std::span(password)),
                Bytes(saltSize),
                std::as_bytes(salt),
                Bytes(nothing)
            },
            seed
        );

        const bool isStarted = isSeeded
                            && Expand(context.get(), seed, 0, bytes.first(BlockSize))
                            && Expand(context.get(), seed, 1, bytes.subspan(BlockSize, BlockSize));

        if (isStarted)
        {
            Fill(blocks, segment, passes);
        }

        const std::span<std::byte> output = std::as_writable_bytes(std::span(tag));
        const bool isDone = isStarted && Digest(context.get(), {Bytes(tagSize), bytes.last(BlockSize)}, output);

        std::ranges::fill(bytes, std::byte{});
        return isDone ? std::optional(tag) : std::nullopt;
    }
}