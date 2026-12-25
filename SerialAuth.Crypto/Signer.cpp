// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Crypto/Signer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/types.h>

#include "SerialAuth.Crypto/Pointer.hpp"

namespace SerialAuth::Crypto
{
    namespace
    {
        constexpr int HalfSize = 32;
        constexpr std::size_t EncodedLimit = 72;
        constexpr std::size_t KeyIDSize = 8;
    }

    Signer::Signer(EVP_PKEY_CTX* context)
        : m_context(context)
    {}

    std::optional<Signer> Signer::Load(const std::string& path)
    {
        const Pointer<BIO, BIO_free> file(BIO_new_file(path.c_str(), "r"));

        if (file == nullptr)
        {
            return std::nullopt;
        }

        std::string empty;
        const Pointer<EVP_PKEY, EVP_PKEY_free> key(PEM_read_bio_PrivateKey(file.get(), nullptr, nullptr, empty.data()));
        std::array<char, 16> curve{};

        if (key == nullptr || EVP_PKEY_get_group_name(key.get(), curve.data(), curve.size(), nullptr) != 1)
        {
            return std::nullopt;
        }

        if (std::string_view(curve.data()) != "prime256v1")
        {
            return std::nullopt;
        }

        std::string digest = "SHA256";
        unsigned int deterministic = 1;

        const std::array<OSSL_PARAM, 3> parameters
        {
            OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, digest.data(), 0),
            OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, &deterministic),
            OSSL_PARAM_construct_end()
        };

        Signer signer(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr));
        EVP_PKEY_CTX* const context = signer.m_context.get();

        const bool isValid = context != nullptr && EVP_PKEY_check(context) == 1;
        const bool isReady = isValid && EVP_PKEY_sign_init_ex(context, parameters.data()) == 1;

        const bool hasPublicKey = EVP_PKEY_get_octet_string_param
        (
            key.get(),
            OSSL_PKEY_PARAM_PUB_KEY,
            signer.m_publicKey.data(),
            signer.m_publicKey.size(),
            nullptr
        ) == 1;

        return isReady && hasPublicKey ? std::optional(std::move(signer)) : std::nullopt;
    }

    std::optional<Signer::Signature> Signer::Sign(std::string_view message)
    {
        std::array<std::uint8_t, 32> hash{};
        std::array<std::uint8_t, EncodedLimit> encoded{};
        std::size_t size = encoded.size();

        if (EVP_Digest(message.data(), message.size(), hash.data(), nullptr, EVP_sha256(), nullptr) != 1)
        {
            return std::nullopt;
        }

        if (EVP_PKEY_sign(m_context.get(), encoded.data(), &size, hash.data(), hash.size()) != 1)
        {
            return std::nullopt;
        }

        const std::uint8_t* start = encoded.data();
        const Pointer<ECDSA_SIG, ECDSA_SIG_free> decoded(d2i_ECDSA_SIG(nullptr, &start, static_cast<long>(size)));

        if (decoded == nullptr)
        {
            return std::nullopt;
        }

        Signature signature{};
        BN_bn2binpad(ECDSA_SIG_get0_r(decoded.get()), signature.data(), HalfSize);
        BN_bn2binpad(ECDSA_SIG_get0_s(decoded.get()), &signature[HalfSize], HalfSize);

        return signature;
    }

    std::span<const std::uint8_t> Signer::KeyID() const
    {
        return std::span(m_publicKey).first(KeyIDSize);
    }
}