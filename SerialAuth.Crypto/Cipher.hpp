// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <openssl/types.h>

namespace SerialAuth::Crypto
{
    class Cipher
    {
    public:
        static std::optional<Cipher> Create(std::span<const std::uint8_t, 32> secret);

        Cipher(const Cipher&) = delete;
        Cipher(Cipher&& other) noexcept;
        Cipher& operator=(const Cipher&) = delete;
        Cipher& operator=(Cipher&&) = delete;
        ~Cipher();

        std::optional<std::vector<std::uint8_t>> Encrypt(std::string_view plaintext, std::string_view associatedData);
        std::optional<std::string> Decrypt(std::span<const std::uint8_t> ciphertext, std::string_view associatedData);

    private:
        explicit Cipher(EVP_CIPHER_CTX* context);

        EVP_CIPHER_CTX* m_context = nullptr;
    };
}