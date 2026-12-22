// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Server/Credentials.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace SerialAuth::Server
{
    std::optional<std::array<std::uint8_t, 32>> Credentials::Read(std::string_view name)
    {
        const char* const directory = std::getenv("CREDENTIALS_DIRECTORY");

        if (directory == nullptr)
        {
            return std::nullopt;
        }

        std::string path(directory);
        path.push_back('/');
        path.append(name);
        const int file = open(path.c_str(), O_RDONLY | O_CLOEXEC);

        if (file < 0)
        {
            return std::nullopt;
        }

        std::array<std::uint8_t, 32> secret{};
        struct stat status{};
        const bool isRead = fstat(file, &status) == 0
                            && status.st_size == static_cast<off_t>(secret.size())
                            && read(file, secret.data(), secret.size()) == static_cast<ssize_t>(secret.size());
        close(file);

        if (!isRead)
        {
            return std::nullopt;
        }

        return secret;
    }
}