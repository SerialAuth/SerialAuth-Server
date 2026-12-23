// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Logging/Log.hpp"

#include <cstdio>
#include <string>
#include <string_view>
#include <tuple>

#include "SerialAuth.Logging/Level.hpp"

namespace SerialAuth::Logging
{
    void Log::Write(Level level, std::string_view message)
    {
        const std::string prefix{'<', static_cast<char>(level), '>'};
        const std::string line = prefix + std::string(message) + '\n';

        std::ignore = std::fwrite(line.data(), 1, line.size(), stderr);
    }
}