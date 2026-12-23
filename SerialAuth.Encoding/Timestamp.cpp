// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Encoding/Timestamp.hpp"

#include <chrono>
#include <cstdint>
#include <string>

namespace SerialAuth::Encoding
{
    namespace
    {
        std::string TwoDigits(std::int64_t value)
        {
            return { static_cast<char>('0' + (value / 10)), static_cast<char>('0' + (value % 10)) };
        }
    }

    std::string Timestamp::Format(std::chrono::sys_seconds time)
    {
        const std::chrono::sys_days midnight = std::chrono::floor<std::chrono::days>(time);
        const std::chrono::year_month_day date(midnight);
        const std::chrono::hh_mm_ss clock(time - midnight);

        const std::string year = std::to_string(static_cast<int>(date.year()));
        const std::string month = TwoDigits(static_cast<unsigned>(date.month()));
        const std::string day = TwoDigits(static_cast<unsigned>(date.day()));

        const std::string hours = TwoDigits(clock.hours().count());
        const std::string minutes = TwoDigits(clock.minutes().count());
        const std::string seconds = TwoDigits(clock.seconds().count());

        return year + "-" + month + "-" + day + "T" + hours + ":" + minutes + ":" + seconds + "Z";
    }
}