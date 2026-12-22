// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Crypto/Signer.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/types.h>

namespace SerialAuth::Crypto
{
    namespace
    {
        constexpr int HalfSize = 32;
        constexpr std::size_t EncodedLimit = 72;
    }

    Signer::Signer(EVP_PKEY_CTX* context)
        : m_context(context)
    {}

    Signer::Signer(Signer&& other) noexcept
        : m_context(std::exchange(other.m_context, nullptr))
    {}

    Signer::~Signer()
    {
        EVP_PKEY_CTX_free(m_context);
    }

    std::optional<Signer> Signer::Create(std::span<const std::uint8_t, 32> secret)
    {
        static_assert(std::endian::native == std::endian::little);
        std::array<std::uint8_t, 32> littleEndian{};
        std::ranges::reverse_copy(secret, littleEndian.begin());
        std::array<char, 11> group{"prime256v1"};
        std::array<OSSL_PARAM, 3> keyParameters
        {
            OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group.data(), 0),
            OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, littleEndian.data(), littleEndian.size()),
            OSSL_PARAM_construct_end()
        };
        EVP_PKEY_CTX* keyContext = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
        EVP_PKEY* key = nullptr;
        const bool isKey = keyContext != nullptr
                           && EVP_PKEY_fromdata_init(keyContext) == 1
                           && EVP_PKEY_fromdata(keyContext, &key, EVP_PKEY_KEYPAIR, keyParameters.data()) == 1;
        EVP_PKEY_CTX_free(keyContext);
        OPENSSL_cleanse(littleEndian.data(), littleEndian.size());
        Signer signer(isKey ? EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr) : nullptr);
        EVP_PKEY_free(key);
        unsigned int deterministic = 1;
        std::array<char, 7> digest{"SHA256"};
        const std::array<OSSL_PARAM, 3> signParameters
        {
            OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, &deterministic),
            OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, digest.data(), 0),
            OSSL_PARAM_construct_end()
        };

        if (
            signer.m_context == nullptr
            || EVP_PKEY_private_check(signer.m_context) != 1
            || EVP_PKEY_sign_init_ex(signer.m_context, signParameters.data()) != 1
           )
        {
            return std::nullopt;
        }

        return signer;
    }

    std::optional<std::array<std::uint8_t, 64>> Signer::Sign(std::string_view message)
    {
        std::array<std::uint8_t, 32> hash{};
        std::array<std::uint8_t, EncodedLimit> encoded{};
        std::size_t size = encoded.size();

        if (
            m_context == nullptr
            || EVP_Digest(message.data(), message.size(), hash.data(), nullptr, EVP_sha256(), nullptr) != 1
            || EVP_PKEY_sign(m_context, encoded.data(), &size, hash.data(), hash.size()) != 1
           )
        {
            return std::nullopt;
        }

        const unsigned char* cursor = encoded.data();
        ECDSA_SIG* signature = d2i_ECDSA_SIG(nullptr, &cursor, static_cast<long>(size));

        if (signature == nullptr)
        {
            return std::nullopt;
        }

        std::array<std::uint8_t, 64> raw{};
        const bool isWritten = BN_bn2binpad(ECDSA_SIG_get0_r(signature), raw.data(), HalfSize) > 0
                               && BN_bn2binpad(ECDSA_SIG_get0_s(signature), raw.data() + HalfSize, HalfSize) > 0;
        ECDSA_SIG_free(signature);

        if (!isWritten)
        {
            return std::nullopt;
        }

        return raw;
    }
}