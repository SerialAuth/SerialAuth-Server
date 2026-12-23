// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Crypto/Hmac.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/types.h>

#include "SerialAuth.Crypto/Pointer.hpp"

namespace SerialAuth::Crypto
{
    namespace
    {
        constexpr int KeySize = 32;
    }

    Hmac::Hmac(EVP_MAC_CTX* context)
        : m_context(context)
    {}

    std::optional<Hmac> Hmac::Load(const std::string& path)
    {
        const Pointer<BIO, BIO_free> file(BIO_new_file(path.c_str(), "rb"));
        const Pointer<EVP_MAC, EVP_MAC_free> algorithm(EVP_MAC_fetch(nullptr, "HMAC", nullptr));
        std::array<std::uint8_t, KeySize + 1> key{};

        if (file == nullptr || algorithm == nullptr || BIO_read(file.get(), key.data(), KeySize + 1) != KeySize)
        {
            return std::nullopt;
        }

        std::string digest = "SHA256";

        const std::array<OSSL_PARAM, 2> parameters
        {
            OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest.data(), 0),
            OSSL_PARAM_construct_end()
        };

        Hmac hmac(EVP_MAC_CTX_new(algorithm.get()));
        EVP_MAC_CTX* const context = hmac.m_context.get();
        const bool isReady = context != nullptr && EVP_MAC_init(context, key.data(), KeySize, parameters.data()) == 1;

        OPENSSL_cleanse(key.data(), key.size());
        return isReady ? std::optional(std::move(hmac)) : std::nullopt;
    }

    std::optional<Hmac::Hash> Hmac::Compute(std::string_view message)
    {
        EVP_MAC_CTX* const context = m_context.get();
        const auto* const data = std::bit_cast<const std::uint8_t*>(message.data());
        std::array<std::uint8_t, EVP_MAX_MD_SIZE> full{};

        if (
            EVP_MAC_init(context, nullptr, 0, nullptr) != 1
            || EVP_MAC_update(context, data, message.size()) != 1
            || EVP_MAC_final(context, full.data(), nullptr, full.size()) != 1
           )
        {
            return std::nullopt;
        }

        Hash hash{};
        std::copy_n(full.begin(), hash.size(), hash.begin());
        return hash;
    }
}