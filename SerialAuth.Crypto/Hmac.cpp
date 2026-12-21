// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Crypto/Hmac.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/types.h>

namespace SerialAuth::Crypto
{
    Hmac::Hmac(EVP_MAC_CTX* context)
        : m_context(context)
    {}

    Hmac::Hmac(Hmac&& other) noexcept
        : m_context(std::exchange(other.m_context, nullptr))
    {}

    Hmac::~Hmac()
    {
        EVP_MAC_CTX_free(m_context);
    }

    std::optional<Hmac> Hmac::Create(std::span<const std::uint8_t, 32> secret)
    {
        EVP_MAC* algorithm = EVP_MAC_fetch(nullptr, "HMAC", nullptr);

        if (algorithm == nullptr)
        {
            return std::nullopt;
        }

        Hmac hmac(EVP_MAC_CTX_new(algorithm));
        EVP_MAC_free(algorithm);
        std::array<char, 7> digest{"SHA256"};
        const std::array<OSSL_PARAM, 2> parameters
        {
            OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest.data(), 0),
            OSSL_PARAM_construct_end()
        };

        if (
            hmac.m_context == nullptr
            || EVP_MAC_init(hmac.m_context, secret.data(), secret.size(), parameters.data()) != 1
           )
        {
            return std::nullopt;
        }

        return hmac;
    }

    std::optional<std::array<std::uint8_t, 16>> Hmac::Compute(std::string_view message)
    {
        std::array<std::uint8_t, EVP_MAX_MD_SIZE> full{};
        std::size_t size = 0;

        if (
            m_context == nullptr
            || EVP_MAC_init(m_context, nullptr, 0, nullptr) != 1
            || EVP_MAC_update(m_context, std::bit_cast<const std::uint8_t*>(message.data()), message.size()) != 1
            || EVP_MAC_final(m_context, full.data(), &size, full.size()) != 1
           )
        {
            return std::nullopt;
        }

        std::array<std::uint8_t, 16> hash{};
        std::copy_n(full.begin(), hash.size(), hash.begin());
        return hash;
    }
}