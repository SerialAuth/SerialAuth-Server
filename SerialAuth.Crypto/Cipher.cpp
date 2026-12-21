// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Crypto/Cipher.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/types.h>

namespace SerialAuth::Crypto
{
    namespace
    {
        constexpr std::size_t NonceSize = 12;
        constexpr std::size_t TagSize = 16;
        constexpr int Encrypting = 1;
        constexpr int Decrypting = 0;

        std::span<const std::uint8_t> Bytes(std::string_view text)
        {
            return { std::bit_cast<const std::uint8_t*>(text.data()), text.size() };
        }

        bool Update(EVP_CIPHER_CTX* context, std::uint8_t* output, std::span<const std::uint8_t> input)
        {
            if (input.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
            {
                return false;
            }

            int written = 0;
            return EVP_CipherUpdate(context, output, &written, input.data(), static_cast<int>(input.size())) == 1;
        }
    }

    Cipher::Cipher(EVP_CIPHER_CTX* context)
        : m_context(context)
    {}

    Cipher::Cipher(Cipher&& other) noexcept
        : m_context(std::exchange(other.m_context, nullptr))
    {}

    Cipher::~Cipher()
    {
        EVP_CIPHER_CTX_free(m_context);
    }

    std::optional<Cipher> Cipher::Create(std::span<const std::uint8_t, 32> secret)
    {
        EVP_CIPHER* algorithm = EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr);
        Cipher cipher(EVP_CIPHER_CTX_new());
        int result = 0;

        if (algorithm != nullptr && cipher.m_context != nullptr)
        {
            result = EVP_CipherInit_ex2(cipher.m_context, algorithm, secret.data(), nullptr, Encrypting, nullptr);
        }

        EVP_CIPHER_free(algorithm);

        if (result != 1)
        {
            return std::nullopt;
        }

        return cipher;
    }

    std::optional<std::vector<std::uint8_t>> Cipher::Encrypt
    (
        std::string_view plaintext,
        std::string_view associatedData
    )
    {
        std::vector<std::uint8_t> ciphertext(NonceSize + plaintext.size() + TagSize);
        const std::span<std::uint8_t> nonce = std::span{ciphertext}.first(NonceSize);
        const std::span<std::uint8_t> body = std::span{ciphertext}.subspan(NonceSize, plaintext.size());
        const std::span<std::uint8_t> tag = std::span{ciphertext}.last(TagSize);
        std::array<std::uint8_t, EVP_MAX_BLOCK_LENGTH> rest{};
        int written = 0;

        if (
            m_context == nullptr
            || RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1
            || EVP_CipherInit_ex2(m_context, nullptr, nullptr, nonce.data(), Encrypting, nullptr) != 1
            || !Update(m_context, nullptr, Bytes(associatedData))
            || !Update(m_context, body.data(), Bytes(plaintext))
            || EVP_CipherFinal_ex(m_context, rest.data(), &written) != 1
            || EVP_CIPHER_CTX_ctrl(m_context, EVP_CTRL_AEAD_GET_TAG, static_cast<int>(tag.size()), tag.data()) != 1
           )
        {
            return std::nullopt;
        }

        return ciphertext;
    }

    std::optional<std::string> Cipher::Decrypt
    (
        std::span<const std::uint8_t> ciphertext,
        std::string_view associatedData
    )
    {
        if (m_context == nullptr || ciphertext.size() < NonceSize + TagSize)
        {
            return std::nullopt;
        }

        const std::span<const std::uint8_t> nonce = ciphertext.first(NonceSize);
        const std::span<const std::uint8_t> body = ciphertext.first(ciphertext.size() - TagSize).subspan(NonceSize);
        std::array<std::uint8_t, TagSize> tag{};
        std::ranges::copy(ciphertext.last(TagSize), tag.begin());
        std::string plaintext(body.size(), '\0');
        std::array<std::uint8_t, EVP_MAX_BLOCK_LENGTH> rest{};
        int written = 0;

        if (
            EVP_CipherInit_ex2(m_context, nullptr, nullptr, nonce.data(), Decrypting, nullptr) != 1
            || EVP_CIPHER_CTX_ctrl(m_context, EVP_CTRL_AEAD_SET_TAG, static_cast<int>(tag.size()), tag.data()) != 1
            || !Update(m_context, nullptr, Bytes(associatedData))
            || !Update(m_context, std::bit_cast<std::uint8_t*>(plaintext.data()), body)
            || EVP_CipherFinal_ex(m_context, rest.data(), &written) != 1
           )
        {
            return std::nullopt;
        }

        return plaintext;
    }
}