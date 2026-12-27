// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Crypto/Password.hpp"

#include <array>
#include <bit>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "SerialAuth.Crypto/Argon2id.hpp"
#include "SerialAuth.Crypto/Random.hpp"

namespace SerialAuth::Crypto
{
    namespace
    {
        constexpr std::uint32_t Memory = 19456;
        constexpr std::uint32_t Passes = 2;

        constexpr std::string_view MemoryLabel = "$argon2id$v=19$m=";
        constexpr std::string_view PassesLabel = ",t=";
        constexpr std::string_view SaltLabel = ",p=1$";

        constexpr std::size_t SaltSize = 16;
        constexpr std::size_t SaltLength = 22;
        constexpr std::string_view Padding = "==";

        std::string Encode(std::span<const std::uint8_t> bytes)
        {
            const std::size_t length = ((bytes.size() * 4) + 2) / 3;
            std::string text(length + Padding.size() + 1, '\0');

            EVP_EncodeBlock(std::bit_cast<std::uint8_t*>(text.data()), bytes.data(), static_cast<int>(bytes.size()));
            text.resize(length);

            return text;
        }

        std::optional<std::uint32_t> ReadCost(std::string_view& text, std::string_view label, std::uint32_t limit)
        {
            if (!text.starts_with(label))
            {
                return std::nullopt;
            }

            std::uint32_t cost = 0;
            text.remove_prefix(label.size());
            const auto [end, error] = std::from_chars(text.begin(), text.end(), cost);

            text = std::string_view(end, text.end());
            return error == std::errc() && cost <= limit ? std::optional(cost) : std::nullopt;
        }
    }

    Password::Password()
        : m_hasher(Memory)
    {}

    std::optional<std::string> Password::Hash(std::string_view password)
    {
        std::array<std::uint8_t, SaltSize> salt{};

        if (!Random::Fill(salt))
        {
            return std::nullopt;
        }

        return Compute(password, salt, Memory, Passes);
    }

    bool Password::Verify(std::string_view password, std::string_view hash)
    {
        std::string_view rest = hash;
        const std::optional<std::uint32_t> memory = ReadCost(rest, MemoryLabel, Memory);
        const std::optional<std::uint32_t> passes = ReadCost(rest, PassesLabel, Passes);

        if (!memory || !passes || !rest.starts_with(SaltLabel))
        {
            return false;
        }

        const std::string encoded = std::string(rest.substr(SaltLabel.size(), SaltLength)) + std::string(Padding);
        const auto* const source = std::bit_cast<const std::uint8_t*>(encoded.data());

        std::array<std::uint8_t, SaltSize + Padding.size()> decoded{};
        const int written = EVP_DecodeBlock(decoded.data(), source, static_cast<int>(encoded.size()));

        if (!std::cmp_equal(written, decoded.size()))
        {
            return false;
        }

        const std::span<const std::uint8_t> salt = std::span(decoded).first(SaltSize);
        const std::optional<std::string> expected = Compute(password, salt, *memory, *passes);

        return expected
            && expected->size() == hash.size()
            && CRYPTO_memcmp(expected->data(), hash.data(), hash.size()) == 0;
    }

    std::optional<std::string> Password::Compute
    (
        std::string_view password,
        std::span<const std::uint8_t> salt,
        std::uint32_t memory,
        std::uint32_t passes
    )
    {
        const std::optional<Argon2id::Tag> tag = m_hasher.Derive(password, salt, memory, passes);

        if (!tag)
        {
            return std::nullopt;
        }

        const std::string memoryCost = std::string(MemoryLabel) + std::to_string(memory);
        const std::string passesCost = std::string(PassesLabel) + std::to_string(passes);

        return memoryCost + passesCost + std::string(SaltLabel) + Encode(salt) + '$' + Encode(*tag);
    }
}