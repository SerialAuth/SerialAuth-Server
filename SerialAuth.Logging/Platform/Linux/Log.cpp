// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Logging/Log.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <span>
#include <string_view>
#include <tuple>

#include <linux/limits.h>
#include <unistd.h>

#include "SerialAuth.Logging/Level.hpp"

namespace SerialAuth::Logging
{
    void Log::Write(Level level, std::string_view message)
    {
        static thread_local std::array<char, PIPE_BUF> line{};
        const std::array<char, 3> prefix{'<', static_cast<char>('0' + static_cast<int>(level)), '>'};
        std::ranges::copy(prefix, line.begin());

        const std::span<char> text = std::span{line}.subspan(prefix.size());
        const std::size_t size = message.copy(text.data(), text.size() - 1);
        text[size] = '\n';

        std::ignore = write(STDERR_FILENO, line.data(), prefix.size() + size + 1);
    }
}